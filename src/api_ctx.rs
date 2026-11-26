//! Sharing contexts: shares (owner -> external) and invites (external -> owner).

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
use crate::db::{CTX_COLS, Ctx, FileRow, now};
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

pub fn perms(ctx: &Ctx, role: &Role) -> Perms {
    let open = ctx.guest_access_open();
    let none = Perms { upload: false, download: false, delete: false, replace: false, manage: false };
    match (role, ctx.is_invite()) {
        (Role::Owner(_), invite) => Perms { upload: !invite, download: true, delete: true, replace: !invite, manage: true },
        (_, _) if !open => none,
        (Role::Recipient(_), false) => Perms { download: true, ..none },
        (Role::Recipient(_), true) => {
            Perms { upload: true, download: ctx.allow_download, delete: ctx.allow_delete, replace: ctx.allow_replace, manage: false }
        }
        (Role::Notify(_), true) => Perms { download: true, ..none },
        (Role::Notify(_), false) => none,
    }
}

/// Determine the role of the current requester for a context.
pub async fn resolve_role(st: &Arc<AppState>, headers: &HeaderMap, ctx: &Ctx) -> ApiResult<Option<Role>> {
    if let Some(email) = user(st, headers).await?
        && email == ctx.owner_email
    {
        return Ok(Some(Role::Owner(email)));
    }
    if let Some(Principal::Guest { email, context_id, role }) = guest(st, headers).await?
        && context_id == ctx.id
        && ctx.guest_access_open()
    {
        return Ok(Some(match role.as_str() {
            "notify" => Role::Notify(email),
            _ => Role::Recipient(email),
        }));
    }
    Ok(None)
}

pub async fn load_by_code(st: &Arc<AppState>, code: &str) -> ApiResult<Ctx> {
    let code = normalize_code(code).ok_or_else(not_found)?;
    st.db.call(move |c| Ok(Ctx::by_code(c, &code)?)).await?.ok_or_else(not_found)
}

/// Load a context and the role of the requester, failing if they have none.
pub async fn ctx_with_role(st: &Arc<AppState>, headers: &HeaderMap, code: &str) -> ApiResult<(Ctx, Role)> {
    let ctx = load_by_code(st, code).await?;
    if now() >= ctx.expires_at {
        return Err(not_found());
    }
    let role =
        resolve_role(st, headers, &ctx).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "verify_required", "verification required"))?;
    Ok((ctx, role))
}

pub struct Usage {
    pub files: i64,
    pub bytes: i64,
}

pub fn usage(c: &rusqlite::Connection, ctx_id: &str) -> rusqlite::Result<Usage> {
    c.query_row(
        "SELECT (SELECT count(*) FROM files WHERE context_id = ?1) + (SELECT count(*) FROM uploads WHERE context_id = ?1),
                (SELECT coalesce(sum(size),0) FROM files WHERE context_id = ?1) + (SELECT coalesce(sum(size),0) FROM uploads WHERE context_id = ?1)",
        [ctx_id],
        |r| Ok(Usage { files: r.get(0)?, bytes: r.get(1)? }),
    )
}

pub async fn context_view(st: &Arc<AppState>, ctx: &Ctx, role: &Role) -> ApiResult<Value> {
    let id = ctx.id.clone();
    let (files, usage) = st.db.call(move |c| Ok((FileRow::list(c, &id)?, usage(c, &id)?))).await?;
    let p = perms(ctx, role);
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
            if let Some(max) = ctx.max_downloads {
                v["downloads_left"] = json!((max - f.download_count).max(0));
            }
            v
        })
        .collect();
    let mut v = json!({
        "role": role.name(),
        "email": role.email(),
        "code": ctx.code,
        "kind": ctx.kind,
        "title": ctx.title,
        "message": ctx.message,
        "owner_email": ctx.owner_email,
        "created_at": ctx.created_at,
        "access_until": ctx.access_until,
        "expires_at": ctx.expires_at,
        "access_open": ctx.guest_access_open(),
        "e2e": ctx.e2e,
        "key_check": ctx.key_check,
        "perms": p,
        "validation_enabled": st.validation_enabled(),
        "limits": {
            "max_files": ctx.max_files, "quota_bytes": ctx.quota_bytes, "max_downloads": ctx.max_downloads,
            "used_files": usage.files, "used_bytes": usage.bytes,
            "max_file_size": st.cfg.args.max_file_size, "chunk_size": st.cfg.args.chunk_size,
            "extensions": ctx.allowed_extensions, "extensions_global": st.cfg.ext_global.to_config_string(),
            "filename_regex": ctx.filename_regex, "filename_regex_global": st.cfg.args.filename_regex_global,
        },
        "files": files,
    });
    if role.is_owner() {
        let o = v.as_object_mut().unwrap();
        o.insert("recipient_email".into(), json!(ctx.recipient_email));
        o.insert("notify_email".into(), json!(ctx.notify_email));
        o.insert("lang".into(), json!(ctx.lang));
        o.insert("key_delivery".into(), json!(ctx.key_delivery));
        o.insert("allow_download".into(), json!(ctx.allow_download));
        o.insert("allow_delete".into(), json!(ctx.allow_delete));
        o.insert("allow_replace".into(), json!(ctx.allow_replace));
        o.insert("revoked".into(), json!(ctx.revoked));
        o.insert("notified_at".into(), json!(ctx.notified_at));
    }
    Ok(v)
}

pub async fn view(st: St, headers: HeaderMap, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (ctx, role) = ctx_with_role(&st, &headers, &code).await?;
    Ok(Json(context_view(&st, &ctx, &role).await?))
}

pub async fn list(st: St, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let st = st.0;
    let email = require_user(&st, &headers).await?;
    let rows = st
        .db
        .call(move |c| {
            let mut s = c.prepare(&format!(
                "SELECT {CTX_COLS}, (SELECT count(*) FROM files f WHERE f.context_id = contexts.id),
                        (SELECT coalesce(sum(size),0) FROM files f WHERE f.context_id = contexts.id)
                 FROM contexts WHERE owner_email = ?1 ORDER BY created_at DESC"
            ))?;
            let rows = s
                .query_map([email], |r| Ok((Ctx::from_row(r)?, r.get::<_, i64>(26)?, r.get::<_, i64>(27)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(c, n, bytes)| {
            json!({
                "code": c.code, "kind": c.kind, "title": c.title, "recipient_email": c.recipient_email,
                "created_at": c.created_at, "access_until": c.access_until, "expires_at": c.expires_at,
                "e2e": c.e2e, "revoked": c.revoked, "access_open": c.guest_access_open(),
                "file_count": n, "bytes": bytes, "notified_at": c.notified_at,
            })
        })
        .collect();
    Ok(Json(json!({"contexts": items})))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CtxInput {
    kind: Option<String>,
    recipient_email: Option<String>,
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
    m.update(b"ossfs-key-check-v1");
    Some(URL_SAFE_NO_PAD.encode(m.finalize().into_bytes()))
}

pub async fn create(st: St, headers: HeaderMap, Json(inp): Json<CtxInput>) -> ApiResult<Response> {
    let st = st.0;
    let owner = require_user(&st, &headers).await?;
    let a = &st.cfg.args;
    let kind = match inp.kind.as_deref() {
        Some("share") => "share",
        Some("invite") => "invite",
        _ => return Err(bad("invalid_kind", "kind must be share or invite")),
    };
    let recipient =
        normalize_email(inp.recipient_email.as_deref().unwrap_or("")).ok_or_else(|| bad("invalid_email", "invalid recipient address"))?;
    if !st.cfg.allowed_recipients.matches(&recipient) {
        return Err(bad("recipient_not_allowed", "this recipient address is not allowed"));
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
    if kind == "invite" {
        max_files = Some(bounded(inp.max_files.unwrap_or(a.invite_default_max_files), a.invite_max_max_files, "max files")?);
        quota = Some(bounded(inp.quota_bytes.unwrap_or(a.invite_default_quota), a.invite_max_quota, "quota")?);
        allow_download = inp.allow_download.unwrap_or(false);
        allow_delete = inp.allow_delete.unwrap_or(false);
        allow_replace = inp.allow_replace.unwrap_or(false);
    }
    let exts = check_extensions(&st, inp.allowed_extensions.as_deref().unwrap_or(&a.allowed_extensions_default))?;
    let regex = inp.filename_regex.clone().unwrap_or_else(|| a.filename_regex_default.clone());
    compile_user_regex(&regex).map_err(|m| bad("invalid_regex", m))?;
    if e2e && key_delivery == Some("email") && inp.send.unwrap_or(false) {
        let key = inp.key.as_deref().unwrap_or("");
        if key_check_of(key).as_deref() != key_check.as_deref() {
            return Err(bad("invalid_key", "key does not match key check"));
        }
        check_key_mail(&st, &recipient, inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }

    let id = uuid::Uuid::new_v4().to_string();
    let mut code = String::new();
    for _ in 0..5 {
        code = crypto::sharing_code();
        let (id, code, kind, owner, recipient, notify, lang, owner_lang, title, message) = (
            id.clone(),
            code.clone(),
            kind,
            owner.clone(),
            recipient.clone(),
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
                Ok(c.execute(
                    "INSERT INTO contexts(id, code, kind, owner_email, recipient_email, notify_email, lang, owner_lang, title, message,
                        created_at, access_until, expires_at, e2e, key_check, key_delivery, max_files, quota_bytes, max_downloads,
                        allow_download, allow_delete, allow_replace, allowed_extensions, filename_regex)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)",
                    params![
                        id,
                        code,
                        kind,
                        owner,
                        recipient,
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
                        regex
                    ],
                ))
            })
            .await;
        match r {
            Ok(_) => break,
            Err(e) if e.to_string().contains("UNIQUE") => continue,
            Err(e) => return Err(e.into()),
        }
    }
    st.db.audit(&owner, Some(&id), &format!("create_{kind}"), &format!("recipient={recipient} e2e={e2e}")).await;
    let ctx = load_by_code(&st, &code).await?;
    if inp.send.unwrap_or(false) {
        send_recipient_mail(&st, &ctx, inp.key.as_deref(), inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }
    let ctx = load_by_code(&st, &code).await?;
    let view = context_view(&st, &ctx, &Role::Owner(owner)).await?;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn owned(st: &Arc<AppState>, headers: &HeaderMap, code: &str) -> ApiResult<(Ctx, String)> {
    let owner = require_user(st, headers).await?;
    let ctx = load_by_code(st, code).await?;
    if ctx.owner_email != owner {
        return Err(not_found());
    }
    Ok((ctx, owner))
}

pub async fn get_owned(st: St, headers: HeaderMap, Path(code): Path<String>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (ctx, owner) = owned(&st, &headers, &code).await?;
    Ok(Json(context_view(&st, &ctx, &Role::Owner(owner)).await?))
}

pub async fn update(st: St, headers: HeaderMap, Path(code): Path<String>, Json(inp): Json<CtxInput>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (mut ctx, owner) = owned(&st, &headers, &code).await?;
    let a = &st.cfg.args;
    if inp.kind.is_some() || inp.recipient_email.is_some() || inp.e2e.is_some() || inp.key_check.is_some() {
        return Err(bad("immutable", "kind, recipient and encryption cannot be changed"));
    }
    let mut changes = Vec::new();
    if let Some(v) = inp.expires_at {
        ctx.expires_at = check_until(v, a.retention_max, "retention")?;
        changes.push(format!("expires_at={v}"));
    }
    if let Some(v) = inp.access_until {
        ctx.access_until = check_until(v, a.access_max, "access period")?;
        changes.push(format!("access_until={v}"));
    }
    ctx.access_until = ctx.access_until.min(ctx.expires_at);
    if let Some(v) = &inp.title {
        ctx.title = clean_text(v, 200)?;
    }
    if let Some(v) = &inp.message {
        ctx.message = clean_text(v, 4000)?;
    }
    if let Some(v) = &inp.lang {
        ctx.lang = st.i18n.lang(v).to_string();
    }
    if let Some(v) = inp.revoked {
        ctx.revoked = v;
        changes.push(format!("revoked={v}"));
    }
    if ctx.is_invite() {
        if let Some(v) = &inp.notify_email {
            ctx.notify_email = check_notify(&st, &owner, v)?;
        }
        if let Some(v) = inp.max_files {
            ctx.max_files = Some(bounded(v, a.invite_max_max_files, "max files")?);
        }
        if let Some(v) = inp.quota_bytes {
            ctx.quota_bytes = Some(bounded(v, a.invite_max_quota, "quota")?);
        }
        ctx.allow_download = inp.allow_download.unwrap_or(ctx.allow_download);
        ctx.allow_delete = inp.allow_delete.unwrap_or(ctx.allow_delete);
        ctx.allow_replace = inp.allow_replace.unwrap_or(ctx.allow_replace);
    }
    if let Some(v) = inp.max_downloads {
        ctx.max_downloads = Some(bounded(v, a.downloads_max, "max downloads")?);
        changes.push(format!("max_downloads={v}"));
    }
    if let Some(v) = &inp.allowed_extensions {
        ctx.allowed_extensions = check_extensions(&st, v)?;
    }
    if let Some(v) = &inp.filename_regex {
        compile_user_regex(v).map_err(|m| bad("invalid_regex", m))?;
        ctx.filename_regex = v.clone();
    }
    if inp.send.unwrap_or(false) && ctx.e2e && ctx.key_delivery.as_deref() == Some("email") {
        // Check before saving so a warning does not leave a half applied update.
        check_key_mail(&st, &ctx.recipient_email, inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }
    let c2 = ctx.clone();
    st.db
        .call(move |c| {
            c.execute(
                "UPDATE contexts SET expires_at=?2, access_until=?3, title=?4, message=?5, lang=?6, revoked=?7, notify_email=?8,
                    max_files=?9, quota_bytes=?10, max_downloads=?11, allow_download=?12, allow_delete=?13, allow_replace=?14,
                    allowed_extensions=?15, filename_regex=?16 WHERE id=?1",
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
                    c2.filename_regex
                ],
            )?;
            if c2.revoked {
                c.execute("DELETE FROM sessions WHERE context_id = ?1", [&c2.id])?;
            }
            Ok(())
        })
        .await?;
    st.db.audit(&owner, Some(&ctx.id), "update", &changes.join(" ")).await;
    if inp.send.unwrap_or(false) {
        send_recipient_mail(&st, &ctx, inp.key.as_deref(), inp.accept_insecure_key_delivery.unwrap_or(false)).await?;
    }
    let ctx = load_by_code(&st, &code).await?;
    Ok(Json(context_view(&st, &ctx, &Role::Owner(owner)).await?))
}

/// Remove a context including all blobs and pending uploads.
pub async fn purge_context(st: &AppState, id: &str) -> anyhow::Result<()> {
    let cid = id.to_string();
    let (files, uploads): (Vec<String>, Vec<String>) = st
        .db
        .call(move |c| {
            let f = c.prepare("SELECT id FROM files WHERE context_id=?1")?.query_map([&cid], |r| r.get(0))?.collect::<Result<_, _>>()?;
            let u = c.prepare("SELECT id FROM uploads WHERE context_id=?1")?.query_map([&cid], |r| r.get(0))?.collect::<Result<_, _>>()?;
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
    st.db.call(move |c| Ok(c.execute("DELETE FROM contexts WHERE id=?1", [cid])?)).await?;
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
    let (ctx, owner) = owned(&st, &headers, &code).await?;
    purge_context(&st, &ctx.id).await?;
    st.db.audit(&owner, Some(&ctx.id), "delete_context", "").await;
    Ok(Json(json!({"status": "deleted"})))
}

#[derive(Deserialize)]
pub struct NotifyInput {
    key: Option<String>,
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
    let (ctx, owner) = owned(&st, &headers, &code).await?;
    if !ctx.guest_access_open() {
        return Err(bad("access_closed", "access period is over or revoked; extend it first"));
    }
    send_recipient_mail(&st, &ctx, inp.key.as_deref(), inp.accept_insecure_key_delivery).await?;
    let ctx = load_by_code(&st, &code).await?;
    Ok(Json(context_view(&st, &ctx, &Role::Owner(owner)).await?))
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
/// the owner explicitly accepted the risk after being warned.
async fn check_key_mail(st: &Arc<AppState>, recipient: &str, accepted: bool) -> ApiResult<crate::dane::Verdict> {
    let v = st.mailsec.check(recipient, &st.cfg.allowed_users).await;
    if !v.is_secure() && !accepted {
        return Err(err(StatusCode::CONFLICT, "insecure_key_delivery", v.reason));
    }
    Ok(v)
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

async fn send_recipient_mail(st: &Arc<AppState>, ctx: &Ctx, key: Option<&str>, accept_insecure: bool) -> ApiResult<()> {
    let key_in_link = ctx.e2e && ctx.key_delivery.as_deref() == Some("email");
    let mut link = format!("{}/c/{}", st.cfg.base_url, ctx.code);
    if key_in_link {
        let key = key.unwrap_or("");
        if key_check_of(key).as_deref() != ctx.key_check.as_deref() {
            return Err(bad("invalid_key", "the encryption key is required to send the email"));
        }
        let v = check_key_mail(st, &ctx.recipient_email, accept_insecure).await?;
        let detail = format!("recipient={} status={:?} reason={} mx={}", ctx.recipient_email, v.status, v.reason, v.mx.join(","));
        let action = if v.is_secure() { "key_email" } else { "key_email_insecure_acknowledged" };
        st.db.audit(&ctx.owner_email, Some(&ctx.id), action, &detail).await;
        link.push_str("#k=");
        link.push_str(key.trim());
    }
    let vars = json!({
        "owner": ctx.owner_email, "link": link, "code": ctx.code, "base_url": st.cfg.base_url,
        "access_until": fmt_time(ctx.access_until), "expires_at": fmt_time(ctx.expires_at),
        "max_downloads": ctx.max_downloads, "allow_download": ctx.allow_download, "max_files": ctx.max_files, "quota": ctx.quota_bytes.map(fmt_size),
        "extensions": ctx.allowed_extensions, "e2e": ctx.e2e, "key_in_link": key_in_link,
        "message": ctx.message, "title": ctx.title, "updated": ctx.notified_at.is_some(),
    });
    let template = if ctx.is_invite() { "invite" } else { "share" };
    st.mailer.send(&ctx.recipient_email, template, &ctx.lang, vars).await.map_err(|e| {
        tracing::error!("sending {template} mail failed: {e:#}");
        err(StatusCode::BAD_GATEWAY, "mail_failed", "could not send email")
    })?;
    let id = ctx.id.clone();
    st.db.call(move |c| Ok(c.execute("UPDATE contexts SET notified_at=?2 WHERE id=?1", params![id, now()])?)).await?;
    st.db.audit(&ctx.owner_email, Some(&ctx.id), "notify_recipient", &ctx.recipient_email).await;
    Ok(())
}
