//! Sharing lockers: shares (owner -> external) and invites (external -> owner).

use std::sync::Arc;

use axum::Json;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::crypto::{self, normalize_code};
use crate::db::{FileRow, LOCKER_COLS, LOCKER_NCOLS, Locker, now};
use crate::policy::{ExtensionList, compile_user_regex, normalize_email};
use crate::web::*;

#[derive(Debug, Clone)]
pub enum Role {
    Owner(String),
    Recipient(String),
    Notify(String),
}

impl Role {
    pub fn name(&self) -> &'static str {
        match self {
            Role::Owner(_) => "owner",
            Role::Recipient(_) => "recipient",
            Role::Notify(_) => "notify",
        }
    }
    pub fn email(&self) -> &str {
        match self {
            Role::Owner(e) | Role::Recipient(e) | Role::Notify(e) => e,
        }
    }
    pub fn is_owner(&self) -> bool {
        matches!(self, Role::Owner(_))
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct Perms {
    pub upload: bool,
    pub download: bool,
    pub delete: bool,
    pub replace: bool,
    pub manage: bool,
}

pub fn perms(locker: &Locker, role: &Role) -> Perms {
    let open = locker.guest_access_open();
    let none = Perms { upload: false, download: false, delete: false, replace: false, manage: false };
    match (role, locker.is_invite()) {
        (Role::Owner(_), invite) => Perms { upload: !invite, download: true, delete: true, replace: !invite, manage: true },
        (_, _) if !open => none,
        // Collaboration: the recipient may add files (and manage their own uploads).
        (Role::Recipient(_), false) => {
            Perms { download: true, upload: locker.allow_upload, delete: locker.allow_upload, replace: locker.allow_upload, manage: false }
        }
        (Role::Recipient(_), true) => Perms {
            upload: true,
            download: locker.allow_download,
            delete: locker.allow_delete,
            replace: locker.allow_replace,
            manage: false,
        },
        (Role::Notify(_), true) => Perms { download: true, ..none },
        (Role::Notify(_), false) => none,
    }
}

/// Determine the role of the current requester for a locker.
pub async fn resolve_role(st: &Arc<AppState>, headers: &HeaderMap, locker: &Locker) -> ApiResult<Option<Role>> {
    if let Some(email) = user(st, headers).await?
        && email == locker.owner_email
    {
        return Ok(Some(Role::Owner(email)));
    }
    if let Some(Principal::Guest { email, locker_id, role }) = guest(st, headers).await?
        && locker_id == locker.id
        && locker.guest_access_open()
        // An anonymous session ends as soon as the locker requires verification (again).
        && !(email == crate::api_auth::ANONYMOUS && verification_required(st, locker))
    {
        return Ok(Some(match role.as_str() {
            "notify" => Role::Notify(email),
            _ => Role::Recipient(email),
        }));
    }
    Ok(None)
}

/// Whether external parties of this locker must verify their email address.
pub fn verification_required(st: &AppState, locker: &Locker) -> bool {
    st.cfg.args.require_recipient_verification && locker.require_verification
}

pub async fn load_by_code(st: &Arc<AppState>, code: &str) -> ApiResult<Locker> {
    let code = normalize_code(code).ok_or_else(not_found)?;
    st.db.call(move |c| Ok(Locker::by_code(c, &code)?)).await?.ok_or_else(not_found)
}

/// Load a locker and the role of the requester, failing if they have none.
pub async fn locker_with_role(st: &Arc<AppState>, headers: &HeaderMap, code: &str) -> ApiResult<(Locker, Role)> {
    let locker = load_by_code(st, code).await?;
    if now() >= locker.expires_at {
        return Err(not_found());
    }
    let role = resolve_role(st, headers, &locker)
        .await?
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "verify_required", "verification required"))?;
    Ok((locker, role))
}

pub struct Usage {
    pub files: i64,
    pub bytes: i64,
}

/// Files and bytes uploaded (or being uploaded) by others than the owner: what
/// the quota and maximum number of files apply to.
pub fn usage(c: &rusqlite::Connection, locker_id: &str, owner: &str) -> rusqlite::Result<Usage> {
    c.query_row(
        "SELECT (SELECT count(*) FROM files WHERE locker_id = ?1 AND uploaded_by != ?2)
                  + (SELECT count(*) FROM uploads WHERE locker_id = ?1 AND uploaded_by != ?2),
                (SELECT coalesce(sum(size),0) FROM files WHERE locker_id = ?1 AND uploaded_by != ?2)
                  + (SELECT coalesce(sum(size),0) FROM uploads WHERE locker_id = ?1 AND uploaded_by != ?2)",
        params![locker_id, owner],
        |r| Ok(Usage { files: r.get(0)?, bytes: r.get(1)? }),
    )
}

pub async fn locker_view(st: &Arc<AppState>, locker: &Locker, role: &Role) -> ApiResult<Value> {
    let id = locker.id.clone();
    let (owner, viewer) = (locker.owner_email.clone(), role.email().to_string());
    let (files, usage, mine) = st
        .db
        .call(move |c| {
            // How often the viewer downloaded each file (limits are per recipient).
            let mine: std::collections::HashMap<String, i64> = c
                .prepare(
                    "SELECT d.file_id, d.count FROM downloads d JOIN files f ON f.id = d.file_id WHERE f.locker_id = ?1 AND d.email = ?2",
                )?
                .query_map(params![id, viewer], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            Ok((FileRow::list(c, &id)?, usage(c, &id, &owner)?, mine))
        })
        .await?;
    let p = perms(locker, role);
    let files: Vec<Value> = files
        .iter()
        .map(|f| {
            let mut v = json!({
                "id": f.id, "name": f.name, "size": f.size, "content_type": f.content_type, "sha256": f.sha256,
                "e2e": f.e2e, "e2e_salt": f.e2e_salt, "e2e_meta": f.e2e_meta, "e2e_chunk_size": f.e2e_chunk_size,
                "created_at": f.created_at, "validation": f.validation, "safe": f.is_safe(),
                "uploaded_by": f.uploaded_by, "download_count": f.download_count,
            });
            if role.is_owner() {
                v["validation_output"] = json!(f.validation_output);
            }
            if let Some(max) = locker.max_downloads
                && !role.is_owner()
            {
                v["downloads_left"] = json!((max - mine.get(&f.id).copied().unwrap_or(0)).max(0));
            }
            v
        })
        .collect();
    let mut v = json!({
        "role": role.name(),
        "email": role.email(),
        "code": locker.code,
        "kind": locker.kind,
        "title": locker.title,
        "message": locker.message,
        "owner_email": locker.owner_email,
        "created_at": locker.created_at,
        "access_until": locker.access_until,
        "expires_at": locker.expires_at,
        "access_open": locker.guest_access_open(),
        "e2e": locker.e2e,
        "key_check": locker.key_check,
        "allow_upload": locker.allow_upload,
        "perms": p,
        "validation_enabled": st.validation_enabled(),
        "limits": {
            "max_files": locker.max_files, "quota_bytes": locker.quota_bytes, "max_downloads": locker.max_downloads,
            "used_files": usage.files, "used_bytes": usage.bytes,
            "max_file_size": st.cfg.args.max_file_size, "chunk_size": st.cfg.args.chunk_size,
            "extensions": locker.allowed_extensions, "extensions_global": st.cfg.ext_global.to_config_string(),
            "filename_regex": locker.filename_regex, "filename_regex_global": st.cfg.args.filename_regex_global,
        },
        "files": files,
    });
    if role.is_owner() {
        let o = v.as_object_mut().unwrap();
        o.insert("recipients".into(), json!(locker.recipients));
        o.insert("notify_email".into(), json!(locker.notify_email));
        o.insert("lang".into(), json!(locker.lang));
        o.insert("key_delivery".into(), json!(locker.key_delivery));
        o.insert("allow_download".into(), json!(locker.allow_download));
        o.insert("allow_delete".into(), json!(locker.allow_delete));
        o.insert("allow_replace".into(), json!(locker.allow_replace));
        o.insert("revoked".into(), json!(locker.revoked));
        o.insert("require_verification".into(), json!(verification_required(st, locker)));
        o.insert("pending_recipients".into(), json!(pending(locker)));
    }
    Ok(v)
}

pub async fn view(st: St, headers: HeaderMap, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (locker, role) = locker_with_role(&st, &headers, &code).await?;
    Ok(Json(locker_view(&st, &locker, &role).await?))
}

pub async fn list(st: St, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let st = st.0;
    let email = require_user(&st, &headers).await?;
    let rows = st
        .db
        .call(move |c| {
            let mut s = c.prepare(&format!(
                "SELECT {LOCKER_COLS}, (SELECT count(*) FROM files f WHERE f.locker_id = lockers.id),
                        (SELECT coalesce(sum(size),0) FROM files f WHERE f.locker_id = lockers.id)
                 FROM lockers WHERE owner_email = ?1 ORDER BY created_at DESC"
            ))?;
            let mut rows = s
                .query_map([email], |r| Ok((Locker::from_row(r)?, r.get::<_, i64>(LOCKER_NCOLS)?, r.get::<_, i64>(LOCKER_NCOLS + 1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (l, _, _) in rows.iter_mut() {
                l.load_recipients(c)?;
            }
            Ok(rows)
        })
        .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(c, n, bytes)| {
            json!({
                "code": c.code, "kind": c.kind, "title": c.title, "recipients": c.recipient_emails(),
                "created_at": c.created_at, "access_until": c.access_until, "expires_at": c.expires_at,
                "e2e": c.e2e, "revoked": c.revoked, "access_open": c.guest_access_open(),
                "file_count": n, "bytes": bytes, "pending_recipients": pending(&c).len(),
            })
        })
        .collect();
    Ok(Json(json!({"lockers": items})))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LockerInput {
    kind: Option<String>,
    /// Single recipient (shorthand for `recipients: [..]`).
    recipient_email: Option<String>,
    recipients: Option<Vec<String>>,
    /// Updates: change the set of recipients.
    add_recipients: Option<Vec<String>>,
    remove_recipients: Option<Vec<String>>,
    notify_email: Option<String>,
    lang: Option<String>,
    owner_lang: Option<String>,
    title: Option<String>,
    message: Option<String>,
    access_until: Option<i64>,
    expires_at: Option<i64>,
    e2e: Option<bool>,
    key_check: Option<String>,
    key_delivery: Option<String>,
    max_files: Option<i64>,
    quota_bytes: Option<i64>,
    max_downloads: Option<i64>,
    allow_download: Option<bool>,
    allow_delete: Option<bool>,
    allow_replace: Option<bool>,
    allow_upload: Option<bool>,
    /// Off: anyone with the code opens the locker as one shared anonymous recipient.
    require_verification: Option<bool>,
    allowed_extensions: Option<String>,
    filename_regex: Option<String>,
    revoked: Option<bool>,
    /// Only used to put the key in the email; never stored.
    key: Option<String>,
    /// The owner was warned that the key email is not DANE protected and chose to send anyway.
    accept_insecure_key_delivery: Option<bool>,
    /// Send the invitation/share email right away.
    send: Option<bool>,
}

const SLACK: i64 = 600;

fn check_until(ts: i64, max: std::time::Duration, what: &'static str) -> ApiResult<i64> {
    let limit = now() + max.as_secs() as i64;
    if ts <= now() {
        return Err(bad("invalid_period", format!("{what} must be in the future")));
    }
    if ts > limit + SLACK {
        return Err(bad("period_too_long", format!("{what} exceeds the configured maximum")));
    }
    Ok(ts.min(limit))
}

fn bounded(v: i64, max: i64, what: &'static str) -> ApiResult<i64> {
    if v < 1 || v > max {
        return Err(bad("invalid_limit", format!("{what} must be between 1 and {max}")));
    }
    Ok(v)
}

fn clean_text(s: &str, max: usize) -> ApiResult<String> {
    if s.chars().count() > max {
        return Err(bad("too_long", format!("text longer than {max} characters")));
    }
    Ok(s.chars().filter(|c| !c.is_control() || *c == '\n').collect::<String>().trim().to_string())
}

fn check_notify(st: &AppState, owner: &str, v: &str) -> ApiResult<Option<String>> {
    if v.trim().is_empty() {
        return Ok(None);
    }
    let e = normalize_email(v).ok_or_else(|| bad("invalid_email", "invalid notification address"))?;
    if e == owner {
        return Ok(None);
    }
    if !st.cfg.allowed_notify_targets.matches(&e) {
        return Err(bad("notify_not_allowed", "this notification address is not allowed"));
    }
    Ok(Some(e))
}

fn check_require_verification(st: &AppState, v: bool) -> ApiResult<bool> {
    if !v && !st.cfg.args.allow_unverified_lockers {
        return Err(bad("verification_mandatory", "email verification cannot be turned off on this server"));
    }
    Ok(v)
}

fn check_extensions(st: &AppState, v: &str) -> ApiResult<String> {
    let l = ExtensionList::parse(v);
    if let (Some(mine), Some(global)) = (&l.0, &st.cfg.ext_global.0)
        && mine.is_disjoint(global)
    {
        return Err(bad("extensions_not_allowed", "none of these extensions is allowed by the global policy"));
    }
    Ok(l.to_config_string())
}

pub fn key_check_of(key: &str) -> Option<String> {
    let raw = URL_SAFE_NO_PAD.decode(key.trim()).ok().filter(|k| k.len() == 32)?;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&raw).ok()?;
    m.update(b"koffer-key-check-v1");
    Some(URL_SAFE_NO_PAD.encode(m.finalize().into_bytes()))
}

pub async fn create(st: St, headers: HeaderMap, Json(inp): Json<LockerInput>) -> ApiResult<Response> {
    let st = st.0;
    let owner = require_user(&st, &headers).await?;
    let a = &st.cfg.args;
    let kind = match inp.kind.as_deref() {
        Some("share") => "share",
        Some("invite") => "invite",
        _ => return Err(bad("invalid_kind", "kind must be share or invite")),
    };
    let mut wanted: Vec<String> = inp.recipients.clone().unwrap_or_default();
    wanted.extend(inp.recipient_email.clone());
    let recipients = check_recipients(&st, &owner, &[], &wanted)?;
    if recipients.is_empty() {
        return Err(bad("invalid_email", "at least one recipient is required"));
    }
    let notify = if kind == "invite" { check_notify(&st, &owner, inp.notify_email.as_deref().unwrap_or(""))? } else { None };
    let lang = st.i18n.lang(inp.lang.as_deref().unwrap_or("")).to_string();
    let owner_lang = st.i18n.lang(inp.owner_lang.as_deref().unwrap_or("")).to_string();
    let title = clean_text(inp.title.as_deref().unwrap_or(""), 200)?;
    let message = clean_text(inp.message.as_deref().unwrap_or(""), 4000)?;
    let expires_at = check_until(inp.expires_at.unwrap_or(now() + a.retention_default.as_secs() as i64), a.retention_max, "retention")?;
    let access_until =
        check_until(inp.access_until.unwrap_or(now() + a.access_default.as_secs() as i64), a.access_max, "access period")?.min(expires_at);
    let e2e = inp.e2e.unwrap_or(a.e2e_default);
    let (key_check, key_delivery) = if e2e {
        let kc = inp.key_check.clone().filter(|k| k.len() == 43 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        let kc = kc.ok_or_else(|| bad("invalid_key", "missing or invalid key check value"))?;
        let kd = match inp.key_delivery.as_deref() {
            Some("manual") => "manual",
            _ => "email",
        };
        (Some(kc), Some(kd))
    } else {
        (None, None)
    };
    let (mut max_files, mut quota) = (None, None);
    let max_downloads = Some(bounded(inp.max_downloads.unwrap_or(a.downloads_default), a.downloads_max, "max downloads")?);
    let (mut allow_download, mut allow_delete, mut allow_replace) = (false, false, false);
    let allow_upload = kind == "share" && inp.allow_upload.unwrap_or(false);
    if kind == "invite" || allow_upload {
        max_files = Some(bounded(inp.max_files.unwrap_or(a.invite_default_max_files), a.invite_max_max_files, "max files")?);
        quota = Some(bounded(inp.quota_bytes.unwrap_or(a.invite_default_quota), a.invite_max_quota, "quota")?);
    }
    if kind == "invite" {
        allow_download = inp.allow_download.unwrap_or(false);
        allow_delete = inp.allow_delete.unwrap_or(false);
        allow_replace = inp.allow_replace.unwrap_or(false);
    }
    let require_verification = check_require_verification(&st, inp.require_verification.unwrap_or(true))?;
    let exts = check_extensions(&st, inp.allowed_extensions.as_deref().unwrap_or(&a.allowed_extensions_default))?;
    let regex = inp.filename_regex.clone().unwrap_or_else(|| a.filename_regex_default.clone());
    compile_user_regex(&regex).map_err(|m| bad("invalid_regex", m))?;
    if e2e && key_delivery == Some("email") && inp.send.unwrap_or(false) {
        let key = inp.key.as_deref().unwrap_or("");
        if key_check_of(key).as_deref() != key_check.as_deref() {
            return Err(bad("invalid_key", "key does not match key check"));
        }
        check_key_mail(&st, &recipients, inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }

    let id = uuid::Uuid::new_v4().to_string();
    let mut code = String::new();
    for _ in 0..5 {
        code = crypto::sharing_code();
        let (id, code, kind, owner, recipients, notify, lang, owner_lang, title, message) = (
            id.clone(),
            code.clone(),
            kind,
            owner.clone(),
            recipients.clone(),
            notify.clone(),
            lang.clone(),
            owner_lang.clone(),
            title.clone(),
            message.clone(),
        );
        let (key_check, exts, regex) = (key_check.clone(), exts.clone(), regex.clone());
        let r = st
            .db
            .call(move |c| {
                let tx = c.transaction()?;
                tx.execute(
                    "INSERT INTO lockers(id, code, kind, owner_email, notify_email, lang, owner_lang, title, message,
                        created_at, access_until, expires_at, e2e, key_check, key_delivery, max_files, quota_bytes, max_downloads,
                        allow_download, allow_delete, allow_replace, allowed_extensions, filename_regex, allow_upload,
                        require_verification)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)",
                    params![
                        id,
                        code,
                        kind,
                        owner,
                        notify,
                        lang,
                        owner_lang,
                        title,
                        message,
                        now(),
                        access_until,
                        expires_at,
                        e2e,
                        key_check,
                        key_delivery,
                        max_files,
                        quota,
                        max_downloads,
                        allow_download,
                        allow_delete,
                        allow_replace,
                        exts,
                        regex,
                        allow_upload,
                        require_verification
                    ],
                )?;
                for r in &recipients {
                    tx.execute("INSERT INTO recipients(locker_id, email) VALUES (?1, ?2)", params![id, r])?;
                }
                tx.commit()?;
                Ok(())
            })
            .await;
        match r {
            Ok(_) => break,
            Err(e) if e.to_string().contains("UNIQUE") => continue,
            Err(e) => return Err(e.into()),
        }
    }
    st.db
        .audit(
            &owner,
            Some(&id),
            &format!("create_{kind}"),
            &format!(
                "recipients={} e2e={e2e} allow_upload={allow_upload} require_verification={require_verification}",
                recipients.join(",")
            ),
        )
        .await;
    let locker = load_by_code(&st, &code).await?;
    if inp.send.unwrap_or(false) {
        let all = locker.recipient_emails();
        send_recipient_mail(&st, &locker, &all, inp.key.as_deref(), inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }
    let locker = load_by_code(&st, &code).await?;
    let view = locker_view(&st, &locker, &Role::Owner(owner)).await?;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn owned(st: &Arc<AppState>, headers: &HeaderMap, code: &str) -> ApiResult<(Locker, String)> {
    let owner = require_user(st, headers).await?;
    let locker = load_by_code(st, code).await?;
    if locker.owner_email != owner {
        return Err(not_found());
    }
    Ok((locker, owner))
}

pub async fn get_owned(st: St, headers: HeaderMap, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (locker, owner) = owned(&st, &headers, &code).await?;
    Ok(Json(locker_view(&st, &locker, &Role::Owner(owner)).await?))
}

pub async fn update(st: St, headers: HeaderMap, Path(code): Path<String>, Json(inp): Json<LockerInput>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (mut locker, owner) = owned(&st, &headers, &code).await?;
    let a = &st.cfg.args;
    if inp.kind.is_some() || inp.recipient_email.is_some() || inp.recipients.is_some() || inp.e2e.is_some() || inp.key_check.is_some() {
        return Err(bad("immutable", "kind, recipient and encryption cannot be changed"));
    }
    let mut changes = Vec::new();
    if let Some(v) = inp.expires_at {
        locker.expires_at = check_until(v, a.retention_max, "retention")?;
        changes.push(format!("expires_at={v}"));
    }
    if let Some(v) = inp.access_until {
        locker.access_until = check_until(v, a.access_max, "access period")?;
        changes.push(format!("access_until={v}"));
    }
    locker.access_until = locker.access_until.min(locker.expires_at);
    if let Some(v) = &inp.title {
        locker.title = clean_text(v, 200)?;
    }
    if let Some(v) = &inp.message {
        locker.message = clean_text(v, 4000)?;
    }
    if let Some(v) = &inp.lang {
        locker.lang = st.i18n.lang(v).to_string();
    }
    // Recipients: removals first, then additions (checked against policy and the maximum).
    let current = locker.recipient_emails();
    let remove: Vec<String> = inp
        .remove_recipients
        .clone()
        .unwrap_or_default()
        .iter()
        .filter_map(|e| normalize_email(e))
        .filter(|e| current.contains(e))
        .collect();
    let kept: Vec<String> = current.iter().filter(|e| !remove.contains(e)).cloned().collect();
    let added = check_recipients(&st, &owner, &kept, &inp.add_recipients.clone().unwrap_or_default())?;
    if kept.len() + added.len() == 0 {
        return Err(bad("invalid_email", "at least one recipient is required"));
    }
    if !remove.is_empty() {
        changes.push(format!("removed={}", remove.join(",")));
    }
    if !added.is_empty() {
        changes.push(format!("added={}", added.join(",")));
    }
    if let Some(v) = inp.revoked {
        locker.revoked = v;
        changes.push(format!("revoked={v}"));
    }
    if !locker.is_invite()
        && let Some(v) = inp.allow_upload
    {
        locker.allow_upload = v;
        changes.push(format!("allow_upload={v}"));
        if v {
            locker.max_files.get_or_insert(a.invite_default_max_files);
            locker.quota_bytes.get_or_insert(a.invite_default_quota);
        }
    }
    if locker.is_invite() || locker.allow_upload {
        if let Some(v) = inp.max_files {
            locker.max_files = Some(bounded(v, a.invite_max_max_files, "max files")?);
        }
        if let Some(v) = inp.quota_bytes {
            locker.quota_bytes = Some(bounded(v, a.invite_max_quota, "quota")?);
        }
    }
    if locker.is_invite() {
        if let Some(v) = &inp.notify_email {
            locker.notify_email = check_notify(&st, &owner, v)?;
        }
        locker.allow_download = inp.allow_download.unwrap_or(locker.allow_download);
        locker.allow_delete = inp.allow_delete.unwrap_or(locker.allow_delete);
        locker.allow_replace = inp.allow_replace.unwrap_or(locker.allow_replace);
    }
    if let Some(v) = inp.require_verification {
        locker.require_verification = check_require_verification(&st, v)?;
        changes.push(format!("require_verification={v}"));
    }
    if let Some(v) = inp.max_downloads {
        locker.max_downloads = Some(bounded(v, a.downloads_max, "max downloads")?);
        changes.push(format!("max_downloads={v}"));
    }
    if let Some(v) = &inp.allowed_extensions {
        locker.allowed_extensions = check_extensions(&st, v)?;
    }
    if let Some(v) = &inp.filename_regex {
        compile_user_regex(v).map_err(|m| bad("invalid_regex", m))?;
        locker.filename_regex = v.clone();
    }
    if inp.send.unwrap_or(false) && locker.e2e && locker.key_delivery.as_deref() == Some("email") {
        // Check before saving so a warning does not leave a half applied update.
        let targets: Vec<String> = kept.iter().chain(&added).cloned().collect();
        check_key_mail(&st, &targets, inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }
    let c2 = locker.clone();
    st.db
        .call(move |c| {
            c.execute(
                "UPDATE lockers SET expires_at=?2, access_until=?3, title=?4, message=?5, lang=?6, revoked=?7, notify_email=?8,
                    max_files=?9, quota_bytes=?10, max_downloads=?11, allow_download=?12, allow_delete=?13, allow_replace=?14,
                    allowed_extensions=?15, filename_regex=?16, allow_upload=?17, require_verification=?18 WHERE id=?1",
                params![
                    c2.id,
                    c2.expires_at,
                    c2.access_until,
                    c2.title,
                    c2.message,
                    c2.lang,
                    c2.revoked,
                    c2.notify_email,
                    c2.max_files,
                    c2.quota_bytes,
                    c2.max_downloads,
                    c2.allow_download,
                    c2.allow_delete,
                    c2.allow_replace,
                    c2.allowed_extensions,
                    c2.filename_regex,
                    c2.allow_upload,
                    c2.require_verification
                ],
            )?;
            if c2.revoked {
                c.execute("DELETE FROM sessions WHERE locker_id = ?1", [&c2.id])?;
            }
            for e in &remove {
                // A removed recipient loses access immediately.
                c.execute("DELETE FROM recipients WHERE locker_id = ?1 AND email = ?2", params![c2.id, e])?;
                c.execute("DELETE FROM sessions WHERE locker_id = ?1 AND email = ?2", params![c2.id, e])?;
                c.execute("DELETE FROM otps WHERE locker_id = ?1 AND email = ?2", params![c2.id, e])?;
            }
            for e in &added {
                c.execute("INSERT INTO recipients(locker_id, email) VALUES (?1, ?2)", params![c2.id, e])?;
            }
            Ok(())
        })
        .await?;
    st.db.audit(&owner, Some(&locker.id), "update", &changes.join(" ")).await;
    let locker = load_by_code(&st, &code).await?;
    if inp.send.unwrap_or(false) {
        let all = locker.recipient_emails();
        send_recipient_mail(&st, &locker, &all, inp.key.as_deref(), inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }
    let locker = load_by_code(&st, &code).await?;
    Ok(Json(locker_view(&st, &locker, &Role::Owner(owner)).await?))
}

/// Remove a locker including all blobs and pending uploads.
pub async fn purge_locker(st: &AppState, id: &str) -> anyhow::Result<()> {
    let cid = id.to_string();
    let (files, uploads): (Vec<String>, Vec<String>) = st
        .db
        .call(move |c| {
            let f = c.prepare("SELECT id FROM files WHERE locker_id=?1")?.query_map([&cid], |r| r.get(0))?.collect::<Result<_, _>>()?;
            let u = c.prepare("SELECT id FROM uploads WHERE locker_id=?1")?.query_map([&cid], |r| r.get(0))?.collect::<Result<_, _>>()?;
            Ok((f, u))
        })
        .await?;
    for f in &files {
        remove_quiet(&st.blob_path(f)).await;
        remove_quiet(&st.validate_path(f)).await;
    }
    for u in &uploads {
        remove_quiet(&st.part_path(u)).await;
    }
    let cid = id.to_string();
    st.db.call(move |c| Ok(c.execute("DELETE FROM lockers WHERE id=?1", [cid])?)).await?;
    Ok(())
}

pub async fn remove_quiet(p: &std::path::Path) {
    if let Err(e) = tokio::fs::remove_file(p).await
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!("removing {}: {e}", p.display());
    }
}

pub async fn delete(st: St, headers: HeaderMap, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (locker, owner) = owned(&st, &headers, &code).await?;
    purge_locker(&st, &locker.id).await?;
    st.db.audit(&owner, Some(&locker.id), "delete_locker", "").await;
    Ok(Json(json!({"status": "deleted"})))
}

#[derive(Deserialize)]
pub struct NotifyInput {
    key: Option<String>,
    /// Recipients to email; default: those not notified yet (or all when everyone was).
    recipients: Option<Vec<String>>,
    #[serde(default)]
    accept_insecure_key_delivery: bool,
}

pub async fn notify_recipient(
    st: St,
    headers: HeaderMap,
    Path(code): Path<String>,
    Json(inp): Json<NotifyInput>,
) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (locker, owner) = owned(&st, &headers, &code).await?;
    if !locker.guest_access_open() {
        return Err(bad("access_closed", "access period is over or revoked; extend it first"));
    }
    let targets: Vec<String> = match &inp.recipients {
        Some(list) => {
            let list: Vec<String> = list.iter().filter_map(|e| normalize_email(e)).collect();
            if list.is_empty() || list.iter().any(|e| !locker.is_recipient(e)) {
                return Err(bad("invalid_email", "not a recipient of this locker"));
            }
            list
        }
        None if !pending(&locker).is_empty() => pending(&locker),
        None => locker.recipient_emails(),
    };
    send_recipient_mail(&st, &locker, &targets, inp.key.as_deref(), inp.accept_insecure_key_delivery).await?;
    let locker = load_by_code(&st, &code).await?;
    Ok(Json(locker_view(&st, &locker, &Role::Owner(owner)).await?))
}

#[derive(Deserialize)]
pub struct MailSecurityQuery {
    email: String,
}

/// How securely an email (with an encryption key) would reach this recipient.
pub async fn mail_security(
    st: St,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<MailSecurityQuery>,
) -> ApiResult<Json<crate::dane::Verdict>> {
    let st = st.0;
    let user = require_user(&st, &headers).await?;
    limit(&st, format!("mailsec:{user}"), 120, 600)?;
    let email = normalize_email(&q.email).ok_or_else(|| bad("invalid_email", "invalid email address"))?;
    Ok(Json(st.mailsec.check(&email, &st.cfg.allowed_users).await))
}

/// Refuse to email a key over a path that is not known to be secure, unless
/// the owner explicitly accepted the risk after being warned. Checks every recipient.
async fn check_key_mail(st: &Arc<AppState>, recipients: &[String], accepted: bool) -> ApiResult<Vec<(String, crate::dane::Verdict)>> {
    let mut out = Vec::new();
    for r in recipients {
        out.push((r.clone(), st.mailsec.check(r, &st.cfg.allowed_users).await));
    }
    let insecure: Vec<String> = out.iter().filter(|(_, v)| !v.is_secure()).map(|(r, v)| format!("{r}:{}", v.reason)).collect();
    if !insecure.is_empty() && !accepted {
        return Err(err(StatusCode::CONFLICT, "insecure_key_delivery", insecure.join(",")));
    }
    Ok(out)
}

/// Recipients that have not been emailed yet.
fn pending(locker: &Locker) -> Vec<String> {
    locker.recipients.iter().filter(|r| r.notified_at.is_none()).map(|r| r.email.clone()).collect()
}

/// Validate new recipient addresses: normalised, allowed by policy, no duplicates, not the owner,
/// and within the maximum together with `existing`.
fn check_recipients(st: &AppState, owner: &str, existing: &[String], new: &[String]) -> ApiResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in new {
        let e = normalize_email(raw).ok_or_else(|| bad("invalid_email", format!("invalid recipient address {raw:?}")))?;
        if !st.cfg.allowed_recipients.matches(&e) {
            return Err(bad("recipient_not_allowed", format!("recipient {e} is not allowed")));
        }
        if e != owner && !existing.contains(&e) && !out.contains(&e) {
            out.push(e);
        }
    }
    if existing.len() + out.len() > st.cfg.args.max_recipients {
        return Err(bad("too_many_recipients", format!("at most {} recipients", st.cfg.args.max_recipients)));
    }
    Ok(out)
}

pub fn fmt_time(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0).map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default()
}

pub fn fmt_size(b: i64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", units[i]) }
}

/// Email the locker (link, code and possibly the key) to the given recipients.
async fn send_recipient_mail(
    st: &Arc<AppState>,
    locker: &Locker,
    targets: &[String],
    key: Option<&str>,
    accept_insecure: bool,
) -> ApiResult<()> {
    let key_in_link = locker.e2e && locker.key_delivery.as_deref() == Some("email");
    let mut link = format!("{}/c/{}", st.cfg.base_url, locker.code);
    if key_in_link {
        let key = key.unwrap_or("");
        if key_check_of(key).as_deref() != locker.key_check.as_deref() {
            return Err(bad("invalid_key", "the encryption key is required to send the email"));
        }
        // All recipients are checked before anything is sent.
        for (r, v) in check_key_mail(st, targets, accept_insecure).await? {
            let detail = format!("recipient={r} status={:?} reason={} mx={}", v.status, v.reason, v.mx.join(","));
            let action = if v.is_secure() { "key_email" } else { "key_email_insecure_acknowledged" };
            st.db.audit(&locker.owner_email, Some(&locker.id), action, &detail).await;
        }
        link.push_str("#k=");
        link.push_str(key.trim());
    }
    let template = if locker.is_invite() { "invite" } else { "share" };
    for to in targets {
        let updated = locker.recipients.iter().any(|r| &r.email == to && r.notified_at.is_some());
        let vars = json!({
            "owner": locker.owner_email, "link": link, "code": locker.code, "base_url": st.cfg.base_url,
            "access_until": fmt_time(locker.access_until), "expires_at": fmt_time(locker.expires_at),
            "max_downloads": locker.max_downloads, "allow_download": locker.allow_download, "allow_upload": locker.allow_upload,
            "max_files": locker.max_files, "quota": locker.quota_bytes.map(fmt_size),
            "extensions": locker.allowed_extensions, "e2e": locker.e2e, "key_in_link": key_in_link,
            "message": locker.message, "title": locker.title, "updated": updated,
        });
        st.mailer.send(to, template, &locker.lang, vars).await.map_err(|e| {
            tracing::error!("sending {template} mail to {to} failed: {e:#}");
            err(StatusCode::BAD_GATEWAY, "mail_failed", format!("could not send email to {to}"))
        })?;
        let (id, email) = (locker.id.clone(), to.clone());
        st.db
            .call(
                move |c| Ok(c.execute("UPDATE recipients SET notified_at=?3 WHERE locker_id=?1 AND email=?2", params![id, email, now()])?),
            )
            .await?;
        st.db.audit(&locker.owner_email, Some(&locker.id), "notify_recipient", to).await;
    }
    Ok(())
}
