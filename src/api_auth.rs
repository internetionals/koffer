//! Passwordless (email OTP) login for authorized users and email verification
//! for external parties of a locker.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;

use crate::api_locker::{locker_view, resolve_role};
use crate::crypto::{self, normalize_code};
use crate::db::{Locker, now};
use crate::policy::normalize_email;
use crate::web::*;

const MAX_ATTEMPTS: i64 = 5;
/// Identity of guests of a locker without email verification: all code holders share it.
pub const ANONYMOUS: &str = "anonymous";

#[derive(Deserialize)]
pub struct OtpRequest {
    email: String,
    #[serde(default)]
    lang: String,
}

#[derive(Deserialize)]
pub struct OtpVerify {
    email: String,
    code: String,
}

async fn issue_otp(st: &Arc<AppState>, purpose: &'static str, email: &str, locker: Option<&Locker>, lang: &str) -> ApiResult<()> {
    let code = crypto::otp_code();
    let h = st.hash(&format!("otp:{purpose}"), &format!("{email}:{code}"));
    let expires = now() + st.cfg.args.otp_lifetime.as_secs() as i64;
    let (e, cid) = (email.to_string(), locker.map(|c| c.id.clone()));
    st.db
        .call(move |c| {
            // Only the newest code is valid.
            c.execute("DELETE FROM otps WHERE email = ?1 AND purpose = ?2 AND locker_id IS ?3", params![e, purpose, cid])?;
            c.execute(
                "INSERT INTO otps(purpose, email, locker_id, code_hash, created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6)",
                params![purpose, e, cid, h, now(), expires],
            )?;
            Ok(())
        })
        .await?;
    let minutes = st.cfg.args.otp_lifetime.as_secs().div_ceil(60);
    let (template, vars) = match locker {
        None => ("login_code", json!({"code": code, "minutes": minutes})),
        Some(locker) => ("guest_code", json!({"code": code, "minutes": minutes, "locker_code": locker.code})),
    };
    st.mailer.send(email, template, lang, vars).await.map_err(|e| {
        tracing::error!("sending OTP failed: {e:#}");
        err(StatusCode::BAD_GATEWAY, "mail_failed", "could not send email")
    })
}

/// Check an OTP. Returns true on success (and consumes it).
async fn check_otp(st: &Arc<AppState>, purpose: &'static str, email: &str, locker_id: Option<&str>, code: &str) -> ApiResult<bool> {
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    let h = st.hash(&format!("otp:{purpose}"), &format!("{email}:{code}"));
    let (e, cid) = (email.to_string(), locker_id.map(str::to_string));
    st.db
        .call(move |c| {
            let row: Option<(i64, String, i64)> = c
                .query_row(
                    "SELECT id, code_hash, attempts FROM otps WHERE email = ?1 AND purpose = ?2 AND locker_id IS ?3 AND expires_at > ?4
                     ORDER BY id DESC LIMIT 1",
                    params![e, purpose, cid, now()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((id, stored, attempts)) = row else { return Ok(false) };
            if attempts >= MAX_ATTEMPTS {
                c.execute("DELETE FROM otps WHERE id = ?1", [id])?;
                return Ok(false);
            }
            if crypto::ct_eq(&stored, &h) {
                c.execute("DELETE FROM otps WHERE id = ?1", [id])?;
                Ok(true)
            } else {
                c.execute("UPDATE otps SET attempts = attempts + 1 WHERE id = ?1", [id])?;
                Ok(false)
            }
        })
        .await
        .map_err(Into::into)
}

fn invalid_code() -> ApiError {
    bad("invalid_code", "the code is invalid or has expired")
}

pub async fn request_login(st: St, Extension(ip): Extension<ClientIp>, Json(req): Json<OtpRequest>) -> ApiResult<Response> {
    let st = st.0;
    limit(&st, format!("login-ip:{}", ip.0), 20, 3600)?;
    let email = normalize_email(&req.email).ok_or_else(|| bad("invalid_email", "invalid email address"))?;
    limit(&st, format!("login-email:{email}"), 5, 900)?;
    if st.cfg.allowed_users.matches(&email) {
        issue_otp(&st, "login", &email, None, &req.lang).await?;
        st.db.audit(&email, None, "login_requested", &ip.0.to_string()).await;
    } else {
        // Same response as for allowed addresses: do not reveal who may log in.
        tracing::info!(email, "login requested for address that is not allowed");
    }
    Ok((StatusCode::ACCEPTED, Json(json!({"status": "sent"}))).into_response())
}

pub async fn verify_login(st: St, Extension(ip): Extension<ClientIp>, Json(req): Json<OtpVerify>) -> ApiResult<Response> {
    let st = st.0;
    limit(&st, format!("verify-ip:{}", ip.0), 30, 900)?;
    let email = normalize_email(&req.email).ok_or_else(invalid_code)?;
    if !st.cfg.allowed_users.matches(&email) || !check_otp(&st, "login", &email, None, &req.code).await? {
        return Err(invalid_code());
    }
    let (token, expires) = create_session(&st, "user", &email, None).await?;
    st.db.audit(&email, None, "login", &ip.0.to_string()).await;
    let cookie = st.cookie(st.session_cookie(), &token, expires - now());
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({"email": email, "expires_at": expires}))).into_response())
}

pub async fn logout(st: St, headers: HeaderMap) -> ApiResult<Response> {
    let st = st.0;
    for name in [st.session_cookie(), st.guest_cookie()] {
        if let Some(tok) = get_cookie(&headers, name) {
            let h = st.hash("session", tok);
            st.db.call(move |c| Ok(c.execute("DELETE FROM sessions WHERE token_hash = ?1", [h])?)).await?;
        }
    }
    let mut resp = Json(json!({"status": "ok"})).into_response();
    for name in [st.session_cookie(), st.guest_cookie()] {
        resp.headers_mut().append(header::SET_COOKIE, st.cookie(name, "", 0));
    }
    Ok(resp)
}

pub async fn me(st: St, headers: HeaderMap) -> ApiResult<Response> {
    let st = st.0;
    let email = require_user(&st, &headers).await?;
    let a = &st.cfg.args;
    let tok = get_cookie(&headers, st.session_cookie()).unwrap_or_default();
    let h = st.hash("session", tok);
    let expires: i64 =
        st.db.call(move |c| Ok(c.query_row("SELECT expires_at FROM sessions WHERE token_hash = ?1", [h], |r| r.get(0))?)).await?;
    let secs = |d: std::time::Duration| d.as_secs() as i64;
    Ok(Json(json!({
        "email": email,
        "expires_at": expires,
        "policy": {
            "retention_default": secs(a.retention_default), "retention_max": secs(a.retention_max),
            "access_default": secs(a.access_default), "access_max": secs(a.access_max),
            "invite_default_max_files": a.invite_default_max_files, "invite_max_max_files": a.invite_max_max_files,
            "invite_default_quota": a.invite_default_quota, "invite_max_quota": a.invite_max_quota,
            "downloads_default": a.downloads_default, "downloads_max": a.downloads_max,
            "max_file_size": a.max_file_size, "chunk_size": a.chunk_size,
            "extensions_default": st.cfg.ext_default.to_config_string(),
            "extensions_global": st.cfg.ext_global.to_config_string(),
            "filename_regex_default": a.filename_regex_default,
            "filename_regex_global": a.filename_regex_global,
            "e2e_default": a.e2e_default,
            "validation_enabled": st.validation_enabled(),
            "require_recipient_verification": a.require_recipient_verification,
            // Whether the form offers "Require email verification" (on by default).
            "verification_optional": a.require_recipient_verification && a.allow_unverified_lockers,
        }
    }))
    .into_response())
}

async fn load_locker(st: &Arc<AppState>, ip: &ClientIp, code: &str) -> ApiResult<Locker> {
    limit(st, format!("code-ip:{}", ip.0), 60, 600)?;
    let code = normalize_code(code).ok_or_else(not_found)?;
    st.db.call(move |c| Ok(Locker::by_code(c, &code)?)).await?.ok_or_else(not_found)
}

/// Entering a code: either returns the locker (owner, already verified guest,
/// or verification disabled globally or for this locker) or asks for email verification.
pub async fn open_locker(st: St, headers: HeaderMap, Extension(ip): Extension<ClientIp>, Path(code): Path<String>) -> ApiResult<Response> {
    let st = st.0;
    let locker = load_locker(&st, &ip, &code).await?;
    if let Some(role) = resolve_role(&st, &headers, &locker).await? {
        return Ok(Json(locker_view(&st, &locker, &role).await?).into_response());
    }
    if !locker.guest_access_open() {
        return Err(not_found());
    }
    if st.cfg.args.require_recipient_verification && locker.require_verification {
        return Ok(Json(json!({"verify": true, "code": locker.code})).into_response());
    }
    // Without verification it is unknown which recipient this is: all code holders share one identity.
    let (token, expires) = create_session(&st, "guest", ANONYMOUS, Some((&locker.id, "recipient"))).await?;
    st.db.audit(ANONYMOUS, Some(&locker.id), "guest_open", &ip.0.to_string()).await;
    let role = crate::api_locker::Role::Recipient(ANONYMOUS.to_string());
    let view = locker_view(&st, &locker, &role).await?;
    Ok(([(header::SET_COOKIE, st.cookie(st.guest_cookie(), &token, expires - now()))], Json(view)).into_response())
}

fn guest_role_for(locker: &Locker, email: &str) -> Option<&'static str> {
    if locker.is_recipient(email) {
        Some("recipient")
    } else if locker.is_invite() && locker.notify_email.as_deref() == Some(email) {
        Some("notify")
    } else {
        None
    }
}

pub async fn request_guest_otp(
    st: St,
    Extension(ip): Extension<ClientIp>,
    Path(code): Path<String>,
    Json(req): Json<OtpRequest>,
) -> ApiResult<Response> {
    let st = st.0;
    let locker = load_locker(&st, &ip, &code).await?;
    if !locker.guest_access_open() {
        return Err(not_found());
    }
    let email = normalize_email(&req.email).ok_or_else(|| bad("invalid_email", "invalid email address"))?;
    limit(&st, format!("guest-otp:{}:{email}", locker.id), 5, 900)?;
    if guest_role_for(&locker, &email).is_some() {
        let lang = if req.lang.is_empty() { locker.lang.clone() } else { req.lang.clone() };
        issue_otp(&st, "guest", &email, Some(&locker), &lang).await?;
    }
    Ok((StatusCode::ACCEPTED, Json(json!({"status": "sent"}))).into_response())
}

pub async fn verify_guest_otp(
    st: St,
    Extension(ip): Extension<ClientIp>,
    Path(code): Path<String>,
    Json(req): Json<OtpVerify>,
) -> ApiResult<Response> {
    let st = st.0;
    limit(&st, format!("verify-ip:{}", ip.0), 30, 900)?;
    let locker = load_locker(&st, &ip, &code).await?;
    if !locker.guest_access_open() {
        return Err(not_found());
    }
    let email = normalize_email(&req.email).ok_or_else(invalid_code)?;
    let role = guest_role_for(&locker, &email).ok_or_else(invalid_code)?;
    if !check_otp(&st, "guest", &email, Some(&locker.id), &req.code).await? {
        return Err(invalid_code());
    }
    let (token, expires) = create_session(&st, "guest", &email, Some((&locker.id, role))).await?;
    st.db.audit(&email, Some(&locker.id), "guest_verified", &ip.0.to_string()).await;
    let r = if role == "notify" { crate::api_locker::Role::Notify(email) } else { crate::api_locker::Role::Recipient(email) };
    let view = locker_view(&st, &locker, &r).await?;
    Ok(([(header::SET_COOKIE, st.cookie(st.guest_cookie(), &token, expires - now()))], Json(view)).into_response())
}
