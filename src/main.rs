mod api_auth;
mod api_files;
mod api_locker;
mod config;
mod crypto;
mod dane;
mod db;
mod jobs;
mod mail;
mod policy;
mod web;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::Engine;
use clap::Parser;

use config::{Cli, Command, Config};

fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_env("KOFFER_LOG").unwrap_or_else(|_| "info,lettre=warn".into());
    let fmt = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if std::env::var("KOFFER_LOG_FORMAT").is_ok_and(|v| v == "json") {
        fmt.json().init();
    } else {
        fmt.with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr())).init();
    }
    match cli.command {
        Some(Command::ExportTemplates { dir, force }) => mail::export(&dir, force),
        Some(Command::GenerateKey) => {
            println!("{}", base64::engine::general_purpose::STANDARD.encode(crypto::random_bytes::<32>()));
            Ok(())
        }
        Some(Command::Healthcheck { url }) => healthcheck(&url),
        None | Some(Command::Serve) => tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(serve(cli.serve)),
    }
}

/// Minimal HTTP/1.0 probe so the image does not need curl/wget.
fn healthcheck(url: &str) -> Result<()> {
    use std::io::{Read, Write};
    let rest = url.strip_prefix("http://").context("only http:// is supported")?;
    let (host, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
    let mut s = std::net::TcpStream::connect(host)?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    write!(s, "GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n")?;
    let mut buf = String::new();
    s.read_to_string(&mut buf)?;
    if buf.starts_with("HTTP/1.1 200") || buf.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        anyhow::bail!("unhealthy: {}", buf.lines().next().unwrap_or(""))
    }
}

async fn serve(args: config::ServeArgs) -> Result<()> {
    let cfg = Config::from_args(args)?;
    let data = cfg.args.data_dir.clone();
    for d in ["blobs", "tmp"] {
        std::fs::create_dir_all(data.join(d)).with_context(|| format!("creating {}", data.join(d).display()))?;
    }
    let keys = crypto::Keys::load(cfg.args.master_key_file.as_deref())?;
    if keys.db.is_none() {
        tracing::warn!("no master key configured: database and files are NOT encrypted at rest");
    }
    let db = db::Db::open(&data.join("koffer.db"), keys.db.as_deref())?;
    let secret = db.server_secret().await?;
    let i18n = Arc::new(mail::I18n::load(cfg.args.template_dir.as_deref(), &cfg.args.default_lang)?);
    let mailer = mail::Mailer::new(&cfg, i18n.clone())?;
    let theme = web::Theme::load(cfg.args.theme_dir.as_deref())?;
    let (validate_tx, validate_rx) = tokio::sync::mpsc::unbounded_channel();
    if let Some(cmd) = &cfg.validate_command {
        tracing::info!("upload validation enabled: {cmd:?}");
    }
    let listen = cfg.args.listen;
    let resolver = cfg.args.dns_resolver.clone().or_else(|| dane::MailSecurity::default_resolver().map(|a| a.to_string()));
    match &resolver {
        Some(r) => tracing::info!("DANE checks use resolver {r} (must validate DNSSEC)"),
        None => tracing::warn!("no DNS resolver available: DANE cannot be verified, key emails will always warn"),
    }
    let mailsec =
        dane::MailSecurity::new(resolver, policy::PatternList::parse(&cfg.args.secure_mail_domains), cfg.args.secure_allowed_user_domains);
    let st = Arc::new(web::AppState { cfg, db, keys, mailer, i18n, secret, limiter: web::RateLimiter::new(), validate_tx, theme, mailsec });
    jobs::sweep_tmp(&st).await?;
    tokio::spawn(jobs::validation_worker(st.clone(), validate_rx));
    tokio::spawn(jobs::cleanup_loop(st.clone()));

    let app = web::router(st.clone());
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    tracing::info!("listening on http://{listen}");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let ctrl_c = tokio::signal::ctrl_c();
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
            tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
            tracing::info!("shutting down");
        })
        .await?;
    Ok(())
}
