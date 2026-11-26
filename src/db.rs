//! SQLite (SQLCipher) storage.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;

use crate::crypto;

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE settings (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE otps (
    id INTEGER PRIMARY KEY,
    purpose TEXT NOT NULL,          -- 'login' | 'guest'
    email TEXT NOT NULL,
    context_id TEXT,
    code_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX otps_email ON otps(email, purpose);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,             -- 'user' | 'guest'
    email TEXT NOT NULL,
    context_id TEXT,
    role TEXT,                      -- guests: 'recipient' | 'notify'
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE contexts (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,             -- 'share' | 'invite'
    owner_email TEXT NOT NULL,
    recipient_email TEXT NOT NULL,
    notify_email TEXT,
    lang TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    access_until INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    e2e INTEGER NOT NULL,
    key_check TEXT,
    key_delivery TEXT,              -- 'email' | 'manual'
    max_files INTEGER,
    quota_bytes INTEGER,
    max_downloads INTEGER,
    allow_download INTEGER NOT NULL DEFAULT 0,
    allow_delete INTEGER NOT NULL DEFAULT 0,
    allow_replace INTEGER NOT NULL DEFAULT 0,
    allowed_extensions TEXT NOT NULL,
    filename_regex TEXT NOT NULL,
    owner_lang TEXT NOT NULL DEFAULT 'en',
    notify_pending_since INTEGER,
    notified_at INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX contexts_owner ON contexts(owner_email);
CREATE TABLE files (
    id TEXT PRIMARY KEY,            -- also the blob name
    context_id TEXT NOT NULL REFERENCES contexts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    size INTEGER NOT NULL,          -- stored size (ciphertext size for e2e)
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    sha256 TEXT NOT NULL,           -- of the stored bytes, verified on upload
    e2e INTEGER NOT NULL,
    e2e_salt TEXT,
    e2e_meta TEXT,
    e2e_chunk_size INTEGER,
    blob_encrypted INTEGER NOT NULL,
    uploaded_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    validation TEXT NOT NULL,       -- none|skipped_e2e|pending|running|passed|failed|error
    validation_output TEXT,
    validated_at INTEGER,
    download_count INTEGER NOT NULL DEFAULT 0,
    notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX files_context ON files(context_id);
CREATE TABLE uploads (
    id TEXT PRIMARY KEY,
    context_id TEXT NOT NULL REFERENCES contexts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    size INTEGER NOT NULL,
    content_type TEXT NOT NULL,
    chunk_size INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL,
    received BLOB NOT NULL,
    e2e INTEGER NOT NULL,
    e2e_salt TEXT,
    e2e_chunk_size INTEGER,
    replaces TEXT,
    uploaded_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE download_tickets (
    token_hash TEXT PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    unsafe_dl INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    context_id TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"#];

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

impl Db {
    pub fn open(path: &Path, key: Option<&[u8; 32]>) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening database {}", path.display()))?;
        if let Some(k) = key {
            conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex::encode(k)))?;
        }
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .context("cannot read database (wrong master key, or an unencrypted database with a key / vice versa?)")?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY; PRAGMA secure_delete = ON; PRAGMA busy_timeout = 5000;",
        )?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        for (i, m) in MIGRATIONS.iter().enumerate().skip(version as usize) {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(m)?;
            tx.execute_batch(&format!("PRAGMA user_version = {}", i + 1))?;
            tx.commit()?;
            tracing::info!("applied database migration {}", i + 1);
        }
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    /// Run a closure with the connection on the blocking thread pool.
    pub async fn call<R, F>(&self, f: F) -> Result<R>
    where
        R: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<R> + Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut c)
        })
        .await?
    }

    /// Server wide random secret used to hash tokens and OTPs.
    pub async fn server_secret(&self) -> Result<Vec<u8>> {
        self.call(|c| {
            if let Some(v) = c.query_row("SELECT v FROM settings WHERE k='hmac_key'", [], |r| r.get::<_, Vec<u8>>(0)).optional()? {
                return Ok(v);
            }
            let v = crypto::random_bytes::<32>().to_vec();
            c.execute("INSERT INTO settings(k, v) VALUES ('hmac_key', ?1)", params![v])?;
            Ok(v)
        })
        .await
    }

    pub async fn audit(&self, actor: &str, context_id: Option<&str>, action: &str, detail: &str) {
        let (a, c, ac, d) = (actor.to_string(), context_id.map(str::to_string), action.to_string(), detail.to_string());
        let r = self
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO audit(at, actor, context_id, action, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![now(), a, c, ac, d],
                )?;
                Ok(())
            })
            .await;
        if let Err(e) = r {
            tracing::error!("audit log write failed: {e:#}");
        }
        tracing::info!(actor, context = context_id.unwrap_or("-"), action, detail, "audit");
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Ctx {
    pub id: String,
    pub code: String,
    pub kind: String,
    pub owner_email: String,
    pub recipient_email: String,
    pub notify_email: Option<String>,
    pub lang: String,
    pub title: String,
    pub message: String,
    pub created_at: i64,
    pub access_until: i64,
    pub expires_at: i64,
    pub e2e: bool,
    pub key_check: Option<String>,
    pub key_delivery: Option<String>,
    pub max_files: Option<i64>,
    pub quota_bytes: Option<i64>,
    pub max_downloads: Option<i64>,
    pub allow_download: bool,
    pub allow_delete: bool,
    pub allow_replace: bool,
    pub allowed_extensions: String,
    pub filename_regex: String,
    pub revoked: bool,
    pub owner_lang: String,
    pub notified_at: Option<i64>,
}

pub const CTX_COLS: &str = "id, code, kind, owner_email, recipient_email, notify_email, lang, title, message, created_at, \
    access_until, expires_at, e2e, key_check, key_delivery, max_files, quota_bytes, max_downloads, allow_download, \
    allow_delete, allow_replace, allowed_extensions, filename_regex, revoked, owner_lang, notified_at";

impl Ctx {
    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            code: r.get(1)?,
            kind: r.get(2)?,
            owner_email: r.get(3)?,
            recipient_email: r.get(4)?,
            notify_email: r.get(5)?,
            lang: r.get(6)?,
            title: r.get(7)?,
            message: r.get(8)?,
            created_at: r.get(9)?,
            access_until: r.get(10)?,
            expires_at: r.get(11)?,
            e2e: r.get(12)?,
            key_check: r.get(13)?,
            key_delivery: r.get(14)?,
            max_files: r.get(15)?,
            quota_bytes: r.get(16)?,
            max_downloads: r.get(17)?,
            allow_download: r.get(18)?,
            allow_delete: r.get(19)?,
            allow_replace: r.get(20)?,
            allowed_extensions: r.get(21)?,
            filename_regex: r.get(22)?,
            revoked: r.get(23)?,
            owner_lang: r.get(24)?,
            notified_at: r.get(25)?,
        })
    }

    pub fn is_invite(&self) -> bool {
        self.kind == "invite"
    }

    /// Whether external parties currently have access.
    pub fn guest_access_open(&self) -> bool {
        !self.revoked && now() < self.access_until && now() < self.expires_at
    }

    pub fn by_code(c: &Connection, code: &str) -> rusqlite::Result<Option<Self>> {
        c.query_row(&format!("SELECT {CTX_COLS} FROM contexts WHERE code = ?1"), [code], Self::from_row).optional()
    }

    pub fn notify_target(&self) -> &str {
        self.notify_email.as_deref().unwrap_or(&self.owner_email)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRow {
    pub id: String,
    pub context_id: String,
    pub name: String,
    pub size: i64,
    pub content_type: String,
    pub sha256: String,
    pub e2e: bool,
    pub e2e_salt: Option<String>,
    pub e2e_meta: Option<String>,
    pub e2e_chunk_size: Option<i64>,
    #[serde(skip)]
    pub blob_encrypted: bool,
    pub uploaded_by: String,
    pub created_at: i64,
    pub validation: String,
    pub validation_output: Option<String>,
    pub download_count: i64,
}

pub const FILE_COLS: &str = "id, context_id, name, size, content_type, sha256, e2e, e2e_salt, e2e_meta, e2e_chunk_size, \
    blob_encrypted, uploaded_by, created_at, validation, validation_output, download_count";

impl FileRow {
    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            context_id: r.get(1)?,
            name: r.get(2)?,
            size: r.get(3)?,
            content_type: r.get(4)?,
            sha256: r.get(5)?,
            e2e: r.get(6)?,
            e2e_salt: r.get(7)?,
            e2e_meta: r.get(8)?,
            e2e_chunk_size: r.get(9)?,
            blob_encrypted: r.get(10)?,
            uploaded_by: r.get(11)?,
            created_at: r.get(12)?,
            validation: r.get(13)?,
            validation_output: r.get(14)?,
            download_count: r.get(15)?,
        })
    }

    pub fn list(c: &Connection, context_id: &str) -> rusqlite::Result<Vec<Self>> {
        let mut st = c.prepare(&format!("SELECT {FILE_COLS} FROM files WHERE context_id = ?1 ORDER BY created_at, name"))?;
        st.query_map([context_id], Self::from_row)?.collect()
    }

    pub fn get(c: &Connection, id: &str) -> rusqlite::Result<Option<Self>> {
        c.query_row(&format!("SELECT {FILE_COLS} FROM files WHERE id = ?1"), [id], Self::from_row).optional()
    }

    /// Downloadable without the "unsafe" path.
    pub fn is_safe(&self) -> bool {
        matches!(self.validation.as_str(), "none" | "skipped_e2e" | "passed")
    }
}
