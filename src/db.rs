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

const MIGRATIONS: &[&str] = &[
    r#"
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
"#,
    // 2: "contexts" are called "lockers" (foreign keys are rewritten by SQLite).
    r#"
ALTER TABLE contexts RENAME TO lockers;
ALTER TABLE files RENAME COLUMN context_id TO locker_id;
ALTER TABLE uploads RENAME COLUMN context_id TO locker_id;
ALTER TABLE otps RENAME COLUMN context_id TO locker_id;
ALTER TABLE sessions RENAME COLUMN context_id TO locker_id;
ALTER TABLE audit RENAME COLUMN context_id TO locker_id;
DROP INDEX contexts_owner;
CREATE INDEX lockers_owner ON lockers(owner_email);
DROP INDEX files_context;
CREATE INDEX files_locker ON files(locker_id);
"#,
    // 3: shares may allow the recipient to upload files back (collaboration).
    r#"
ALTER TABLE lockers ADD COLUMN allow_upload INTEGER NOT NULL DEFAULT 0;
"#,
    // 4: more than one external party per locker; download limits per recipient.
    r#"
CREATE TABLE recipients (
    locker_id TEXT NOT NULL REFERENCES lockers(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    notified_at INTEGER,
    PRIMARY KEY (locker_id, email)
);
INSERT INTO recipients(locker_id, email, notified_at) SELECT id, recipient_email, notified_at FROM lockers;
CREATE TABLE downloads (
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (file_id, email)
);
-- Existing counts were all made by the single recipient (or the owner): attribute them to the recipient.
INSERT INTO downloads(file_id, email, count)
    SELECT f.id, l.recipient_email, f.download_count FROM files f JOIN lockers l ON l.id = f.locker_id WHERE f.download_count > 0;
ALTER TABLE lockers DROP COLUMN recipient_email;
ALTER TABLE lockers DROP COLUMN notified_at;
"#,
    // 5: a locker may let anyone with the code in without email verification.
    r#"
ALTER TABLE lockers ADD COLUMN require_verification INTEGER NOT NULL DEFAULT 1;
"#,
];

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

    pub async fn audit(&self, actor: &str, locker_id: Option<&str>, action: &str, detail: &str) {
        let (a, c, ac, d) = (actor.to_string(), locker_id.map(str::to_string), action.to_string(), detail.to_string());
        let r = self
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO audit(at, actor, locker_id, action, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![now(), a, c, ac, d],
                )?;
                Ok(())
            })
            .await;
        if let Err(e) = r {
            tracing::error!("audit log write failed: {e:#}");
        }
        tracing::info!(actor, locker = locker_id.unwrap_or("-"), action, detail, "audit");
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Recipient {
    pub email: String,
    pub notified_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Locker {
    pub id: String,
    pub code: String,
    pub kind: String,
    pub owner_email: String,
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
    /// Shares: the recipients may upload files into the locker too.
    pub allow_upload: bool,
    /// External parties verify their email address (OTP) before they get in. When off,
    /// everyone with the code is one shared anonymous recipient.
    pub require_verification: bool,
    /// External parties (filled by `load_recipients`).
    pub recipients: Vec<Recipient>,
}

pub const LOCKER_COLS: &str = "id, code, kind, owner_email, notify_email, lang, title, message, created_at, access_until, \
    expires_at, e2e, key_check, key_delivery, max_files, quota_bytes, max_downloads, allow_download, allow_delete, allow_replace, \
    allowed_extensions, filename_regex, revoked, owner_lang, allow_upload, require_verification";
/// Number of columns in LOCKER_COLS (extra selected columns follow at this index).
pub const LOCKER_NCOLS: usize = 26;

impl Locker {
    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            code: r.get(1)?,
            kind: r.get(2)?,
            owner_email: r.get(3)?,
            notify_email: r.get(4)?,
            lang: r.get(5)?,
            title: r.get(6)?,
            message: r.get(7)?,
            created_at: r.get(8)?,
            access_until: r.get(9)?,
            expires_at: r.get(10)?,
            e2e: r.get(11)?,
            key_check: r.get(12)?,
            key_delivery: r.get(13)?,
            max_files: r.get(14)?,
            quota_bytes: r.get(15)?,
            max_downloads: r.get(16)?,
            allow_download: r.get(17)?,
            allow_delete: r.get(18)?,
            allow_replace: r.get(19)?,
            allowed_extensions: r.get(20)?,
            filename_regex: r.get(21)?,
            revoked: r.get(22)?,
            owner_lang: r.get(23)?,
            allow_upload: r.get(24)?,
            require_verification: r.get(25)?,
            recipients: Vec::new(),
        })
    }

    pub fn is_invite(&self) -> bool {
        self.kind == "invite"
    }

    /// Whether external parties currently have access.
    pub fn guest_access_open(&self) -> bool {
        !self.revoked && now() < self.access_until && now() < self.expires_at
    }

    pub fn load_recipients(&mut self, c: &Connection) -> rusqlite::Result<()> {
        let mut st = c.prepare("SELECT email, notified_at FROM recipients WHERE locker_id = ?1 ORDER BY rowid")?;
        self.recipients =
            st.query_map([&self.id], |r| Ok(Recipient { email: r.get(0)?, notified_at: r.get(1)? }))?.collect::<Result<_, _>>()?;
        Ok(())
    }

    pub fn is_recipient(&self, email: &str) -> bool {
        self.recipients.iter().any(|r| r.email == email)
    }

    pub fn recipient_emails(&self) -> Vec<String> {
        self.recipients.iter().map(|r| r.email.clone()).collect()
    }

    pub fn by_code(c: &Connection, code: &str) -> rusqlite::Result<Option<Self>> {
        let mut l = c.query_row(&format!("SELECT {LOCKER_COLS} FROM lockers WHERE code = ?1"), [code], Self::from_row).optional()?;
        if let Some(l) = l.as_mut() {
            l.load_recipients(c)?;
        }
        Ok(l)
    }

    pub fn notify_target(&self) -> &str {
        self.notify_email.as_deref().unwrap_or(&self.owner_email)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRow {
    pub id: String,
    pub locker_id: String,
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

pub const FILE_COLS: &str = "id, locker_id, name, size, content_type, sha256, e2e, e2e_salt, e2e_meta, e2e_chunk_size, \
    blob_encrypted, uploaded_by, created_at, validation, validation_output, download_count";

impl FileRow {
    pub fn from_row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            locker_id: r.get(1)?,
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

    pub fn list(c: &Connection, locker_id: &str) -> rusqlite::Result<Vec<Self>> {
        let mut st = c.prepare(&format!("SELECT {FILE_COLS} FROM files WHERE locker_id = ?1 ORDER BY created_at, name"))?;
        st.query_map([locker_id], Self::from_row)?.collect()
    }

    pub fn get(c: &Connection, id: &str) -> rusqlite::Result<Option<Self>> {
        c.query_row(&format!("SELECT {FILE_COLS} FROM files WHERE id = ?1"), [id], Self::from_row).optional()
    }

    /// Downloadable without the "unsafe" path.
    pub fn is_safe(&self) -> bool {
        matches!(self.validation.as_str(), "none" | "skipped_e2e" | "passed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A database created by schema version 1 (with "contexts") upgrades in place.
    #[test]
    fn migrate_from_v1() {
        let path = std::env::temp_dir().join(format!("koffer-migrate-{}.db", uuid::Uuid::new_v4()));
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(MIGRATIONS[0]).unwrap();
            c.execute_batch(
                "PRAGMA user_version = 1;
                 INSERT INTO contexts(id, code, kind, owner_email, recipient_email, lang, created_at, access_until, expires_at, e2e,
                     allowed_extensions, filename_regex) VALUES ('c1', 'AAAA-BBBB-CCCC-DDDD', 'share', 'a@x.org', 'b@y.org', 'en', 1, 2, 3, 0, '*', '');
                 INSERT INTO files(id, context_id, name, size, sha256, e2e, blob_encrypted, uploaded_by, created_at, validation)
                     VALUES ('f1', 'c1', 'x.txt', 1, 'aa', 0, 1, 'a@x.org', 1, 'none');",
            )
            .unwrap();
        }
        let db = Db::open(&path, None).unwrap();
        let c = db.conn.lock().unwrap();
        assert_eq!(c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), MIGRATIONS.len() as i64);
        let l = Locker::by_code(&c, "AAAA-BBBB-CCCC-DDDD").unwrap().unwrap();
        assert_eq!(FileRow::list(&c, &l.id).unwrap().len(), 1);
        assert_eq!(l.recipient_emails(), vec!["b@y.org".to_string()]);
        assert!(l.require_verification, "existing lockers keep requiring verification");
        // The foreign key follows the renamed table: deleting the locker cascades.
        c.execute("DELETE FROM lockers WHERE id = 'c1'", []).unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        drop(c);
        std::fs::remove_file(&path).ok();
    }
}
