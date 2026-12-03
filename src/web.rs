//! HTTP server: router, security headers, sessions, static assets.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::json;

use crate::config::Config;
use crate::crypto::{self, Keys};
use crate::db::{Db, now};
use crate::mail::{I18n, Mailer};
use crate::{api_auth, api_files, api_locker};

pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub keys: Keys,
    pub mailer: Mailer,
    pub i18n: Arc<I18n>,
    pub secret: Vec<u8>,
    pub limiter: RateLimiter,
    pub validate_tx: tokio::sync::mpsc::UnboundedSender<String>,
    pub theme: Theme,
    pub mailsec: crate::dane::MailSecurity,
}

pub type St = State<Arc<AppState>>;

impl AppState {
    pub fn data(&self) -> &std::path::Path {
        &self.cfg.args.data_dir
    }
    pub fn blob_path(&self, id: &str) -> PathBuf {
        let shard = id.get(..2).unwrap_or("00");
        self.data().join("blobs").join(shard).join(id)
    }
    pub fn part_path(&self, upload_id: &str) -> PathBuf {
        self.data().join("tmp").join(format!("{upload_id}.part"))
    }
    pub fn validate_path(&self, file_id: &str) -> PathBuf {
        self.data().join("tmp").join(format!("validate-{file_id}"))
    }
    pub fn hash(&self, purpose: &str, value: &str) -> String {
        crypto::hmac_hex(&self.secret, &[purpose.as_bytes(), value.as_bytes()])
    }
    pub fn session_cookie(&self) -> &'static str {
        if self.cfg.args.cookie_secure { "__Host-koffer" } else { "koffer" }
    }
    pub fn guest_cookie(&self) -> &'static str {
        if self.cfg.args.cookie_secure { "__Host-koffer-guest" } else { "koffer-guest" }
    }
    pub fn cookie(&self, name: &str, value: &str, max_age: i64) -> HeaderValue {
        let secure = if self.cfg.args.cookie_secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")).expect("cookie")
    }
    pub fn validation_enabled(&self) -> bool {
        self.cfg.validate_command.is_some()
    }
}

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

pub type ApiResult<T> = Result<T, ApiError>;

pub fn err(status: StatusCode, code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError { status, code, message: message.into() }
}
pub fn bad(code: &'static str, message: impl Into<String>) -> ApiError {
    err(StatusCode::BAD_REQUEST, code, message)
}
pub fn forbidden() -> ApiError {
    err(StatusCode::FORBIDDEN, "forbidden", "not allowed")
}
pub fn not_found() -> ApiError {
    err(StatusCode::NOT_FOUND, "not_found", "not found or no longer available")
}
pub fn unauthorized() -> ApiError {
    err(StatusCode::UNAUTHORIZED, "unauthorized", "login required")
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("internal error: {e:#}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal error")
    }
}
impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        anyhow::Error::from(e).into()
    }
}
impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        anyhow::Error::from(e).into()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.code, "message": self.message}))).into_response()
    }
}

// ---------------------------------------------------------------- rate limiting

/// Fixed window counters keyed by an arbitrary string.
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self { buckets: Mutex::new(HashMap::new()) }
    }
    /// Returns false when the limit is exceeded.
    pub fn check(&self, key: &str, limit: u32, window: Duration) -> bool {
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if b.len() > 100_000 {
            b.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(3600));
        }
        let e = b.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) > window {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= limit
    }
    pub fn prune(&self) {
        let now = Instant::now();
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(3600));
    }
}

pub fn limit(st: &AppState, key: String, n: u32, window_secs: u64) -> ApiResult<()> {
    if st.limiter.check(&key, n, Duration::from_secs(window_secs)) {
        Ok(())
    } else {
        Err(err(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "too many requests, try again later"))
    }
}

#[derive(Clone, Copy)]
pub struct ClientIp(pub std::net::IpAddr);

async fn client_ip_mw(State(st): St, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let mut ip = peer.unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    if st.cfg.args.trust_proxy
        && let Some(fwd) = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok())
    {
        // Rightmost entry is the one appended by our own proxy.
        if let Some(last) = fwd.rsplit(',').next().and_then(|s| s.trim().parse().ok()) {
            ip = last;
        }
    }
    req.extensions_mut().insert(ClientIp(ip));
    next.run(req).await
}

// ---------------------------------------------------------------- sessions

#[derive(Debug, Clone)]
pub enum Principal {
    User { email: String },
    Guest { email: String, locker_id: String, role: String },
}

pub fn get_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

async fn session_lookup(st: &AppState, token: &str, kind: &'static str) -> ApiResult<Option<Principal>> {
    if token.len() > 100 {
        return Ok(None);
    }
    let h = st.hash("session", token);
    let row = st
        .db
        .call(move |c| {
            Ok(c.query_row(
                "SELECT email, locker_id, role FROM sessions WHERE token_hash = ?1 AND kind = ?2 AND expires_at > ?3",
                rusqlite::params![h, kind, now()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?)),
            )
            .ok())
        })
        .await?;
    Ok(row.map(|(email, locker, role)| match locker {
        Some(locker_id) => Principal::Guest { email, locker_id, role: role.unwrap_or_default() },
        None => Principal::User { email },
    }))
}

/// The logged in authorized user, if any.
pub async fn user(st: &AppState, headers: &HeaderMap) -> ApiResult<Option<String>> {
    let Some(tok) = get_cookie(headers, st.session_cookie()) else { return Ok(None) };
    Ok(match session_lookup(st, tok, "user").await? {
        // Re-check the allow list so that removing a pattern revokes sessions.
        Some(Principal::User { email }) if st.cfg.allowed_users.matches(&email) => Some(email),
        _ => None,
    })
}

pub async fn require_user(st: &AppState, headers: &HeaderMap) -> ApiResult<String> {
    user(st, headers).await?.ok_or_else(unauthorized)
}

pub async fn guest(st: &AppState, headers: &HeaderMap) -> ApiResult<Option<Principal>> {
    let Some(tok) = get_cookie(headers, st.guest_cookie()) else { return Ok(None) };
    session_lookup(st, tok, "guest").await
}

pub async fn create_session(st: &AppState, kind: &'static str, email: &str, locker: Option<(&str, &str)>) -> ApiResult<(String, i64)> {
    let token = crypto::random_token();
    let h = st.hash("session", &token);
    let lifetime = st.cfg.args.session_lifetime.as_secs() as i64;
    let expires = now() + lifetime;
    let (email, locker, role) = (email.to_string(), locker.map(|c| c.0.to_string()), locker.map(|c| c.1.to_string()));
    st.db
        .call(move |c| {
            c.execute(
                "INSERT INTO sessions(token_hash, kind, email, locker_id, role, created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![h, kind, email, locker, role, now(), expires],
            )?;
            Ok(())
        })
        .await?;
    Ok((token, expires))
}

// ---------------------------------------------------------------- security headers

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; \
    font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; \
    base-uri 'none'; require-trusted-types-for 'script'; trusted-types koffer-sw";

async fn security_headers(State(st): St, req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/") || req.uri().path().starts_with("/dl/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    };
    set(h, "content-security-policy", CSP);
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-embedder-policy", "require-corp");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(h, "x-robots-tag", "noindex, nofollow, noarchive");
    set(
        h,
        "permissions-policy",
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()",
    );
    if st.cfg.args.hsts {
        set(h, "strict-transport-security", "max-age=63072000; includeSubDomains");
    }
    if is_api {
        set(h, "cache-control", "no-store");
    }
    resp
}

/// Reject cross site state changing requests. Browsers cannot send the custom
/// header cross origin without a CORS preflight, which we never allow.
async fn csrf_guard(req: Request, next: Next) -> Response {
    let m = req.method();
    if m != Method::GET && m != Method::HEAD && m != Method::OPTIONS {
        let ok_header = req.headers().get("x-koffer").is_some_and(|v| v == "1");
        let site_ok = req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_none_or(|v| v == "same-origin" || v == "none");
        if !ok_header || !site_ok {
            return err(StatusCode::FORBIDDEN, "csrf", "cross site request rejected").into_response();
        }
    }
    next.run(req).await
}

// ---------------------------------------------------------------- static

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
const FAVICON: &str = include_str!("../web/favicon.svg");
const CRYPTO_JS: &str = include_str!("../web/crypto.js");
const SW_JS: &str = include_str!("../web/sw.js");

/// A hash of the favicon, in its URL in the page: that URL can be cached for good,
/// and a new icon shows at once (a new hash is a new URL, for browsers and CDNs).
static FAVICON_VERSION: LazyLock<String> = LazyLock::new(|| {
    use sha2::Digest;
    hex::encode(&sha2::Sha256::digest(FAVICON.as_bytes())[..6])
});
static INDEX: LazyLock<String> =
    LazyLock::new(|| INDEX_HTML.replace(r#"href="/favicon.svg""#, &format!(r#"href="/favicon.svg?v={}""#, *FAVICON_VERSION)));

pub struct Theme {
    pub logo: Option<(Vec<u8>, &'static str)>,
    pub css: Option<Vec<u8>>,
}

impl Theme {
    pub fn load(dir: Option<&std::path::Path>) -> anyhow::Result<Self> {
        let Some(dir) = dir else { return Ok(Self { logo: None, css: None }) };
        let mut logo = None;
        for (name, ct) in
            [("logo.svg", "image/svg+xml"), ("logo.png", "image/png"), ("logo.webp", "image/webp"), ("logo.jpg", "image/jpeg")]
        {
            let p = dir.join(name);
            if p.is_file() {
                logo = Some((std::fs::read(p)?, ct));
                break;
            }
        }
        let css = dir.join("custom.css");
        let css = if css.is_file() { Some(std::fs::read(css)?) } else { None };
        Ok(Self { logo, css })
    }
}

fn asset(ct: &'static str, body: impl Into<Body>, cache: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, cache)], body.into()).into_response()
}

async fn index() -> Response {
    asset("text/html; charset=utf-8", INDEX.as_str(), "no-cache")
}

async fn favicon(Query(q): Query<HashMap<String, String>>) -> Response {
    // Without the current version (an old page, or a browser asking on its own): briefly.
    let cache = if q.get("v") == Some(&*FAVICON_VERSION) { "public, max-age=31536000, immutable" } else { "public, max-age=3600" };
    asset("image/svg+xml", FAVICON, cache)
}

async fn i18n_json(State(st): St, Path(lang): Path<String>) -> Response {
    let lang = lang.trim_end_matches(".json");
    match st.i18n.json(lang) {
        Some(j) => asset("application/json", j, "no-cache"),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn theme_logo(State(st): St) -> Response {
    match &st.theme.logo {
        Some((b, ct)) => asset(ct, b.clone(), "public, max-age=3600"),
        None => asset("image/svg+xml", FAVICON, "public, max-age=3600"),
    }
}

async fn theme_css(State(st): St) -> Response {
    asset("text/css; charset=utf-8", st.theme.css.clone().unwrap_or_default(), "no-cache")
}

async fn public_config(State(st): St) -> Response {
    Json(json!({
        "site_name": st.cfg.args.site_name,
        "languages": st.i18n.langs.keys().collect::<Vec<_>>(),
        "default_lang": st.i18n.default,
        "custom_logo": st.theme.logo.is_some(),
    }))
    .into_response()
}

async fn healthz(State(st): St) -> Response {
    match st.db.call(|c| Ok(c.query_row("SELECT 1", [], |_| Ok(()))?)).await {
        Ok(()) => (StatusCode::OK, "ok").into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "db unavailable").into_response(),
    }
}

pub fn router(st: Arc<AppState>) -> Router {
    let chunk_limit = st.cfg.args.chunk_size as usize + 64 * 1024;
    let api = Router::new()
        .route("/config", get(public_config))
        .route("/auth/request", post(api_auth::request_login))
        .route("/auth/verify", post(api_auth::verify_login))
        .route("/auth/logout", post(api_auth::logout))
        .route("/me", get(api_auth::me))
        .route("/mail-security", get(api_locker::mail_security))
        .route("/lockers", get(api_locker::list).post(api_locker::create))
        .route("/lockers/{code}", get(api_locker::get_owned).patch(api_locker::update).delete(api_locker::delete))
        .route("/lockers/{code}/notify", post(api_locker::notify_recipient))
        .route("/c/{code}", get(api_locker::view))
        .route("/c/{code}/open", post(api_auth::open_locker))
        .route("/c/{code}/otp", post(api_auth::request_guest_otp))
        .route("/c/{code}/verify", post(api_auth::verify_guest_otp))
        .route("/c/{code}/uploads", post(api_files::create_upload))
        .route("/c/{code}/files/{file}", axum::routing::delete(api_files::delete_file))
        .route("/c/{code}/files/{file}/ticket", post(api_files::ticket))
        .route("/uploads/{id}", axum::routing::delete(api_files::abort_upload))
        .route("/uploads/{id}/complete", post(api_files::complete_upload))
        .route("/uploads/{id}/chunks/{index}", put(api_files::put_chunk).layer(DefaultBodyLimit::max(chunk_limit)))
        .fallback(|| async { not_found() })
        .layer(DefaultBodyLimit::max(256 * 1024));

    Router::new()
        .nest("/api", api)
        .route("/dl/{token}", get(api_files::download))
        .route("/healthz", get(healthz))
        .route("/", get(index))
        .route("/c/{*rest}", get(index))
        .route("/app", get(index))
        .route("/app/{*rest}", get(index))
        .route("/login", get(index))
        .route("/static/app.js", get(|| async { asset("text/javascript; charset=utf-8", APP_JS, "no-cache") }))
        .route("/static/crypto.js", get(|| async { asset("text/javascript; charset=utf-8", CRYPTO_JS, "no-cache") }))
        .route("/sw.js", get(|| async { asset("text/javascript; charset=utf-8", SW_JS, "no-cache") }))
        // Handled by the service worker; if it is not active, do nothing.
        .route("/sw-dl/{id}", get(|| async { StatusCode::NO_CONTENT }))
        .route("/static/app.css", get(|| async { asset("text/css; charset=utf-8", APP_CSS, "no-cache") }))
        .route("/favicon.svg", get(favicon))
        .route("/favicon.ico", get(|| async { StatusCode::NOT_FOUND }))
        .route("/robots.txt", get(|| async { asset("text/plain", "User-agent: *\nDisallow: /\n", "public, max-age=86400") }))
        .route("/theme/logo", get(theme_logo))
        .route("/theme/custom.css", get(theme_css))
        .route("/i18n/{lang}", get(i18n_json))
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .layer(middleware::from_fn(csrf_guard))
        .layer(middleware::from_fn_with_state(st.clone(), client_ip_mw))
        .layer(middleware::from_fn_with_state(st.clone(), security_headers))
        .with_state(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn favicon_url_carries_its_version() {
        assert_eq!(FAVICON_VERSION.len(), 12);
        assert!(INDEX.contains(&format!(r#"href="/favicon.svg?v={}""#, *FAVICON_VERSION)), "index.html links /favicon.svg");
    }
}
