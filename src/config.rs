//! Configuration. Every option is available as a command line flag and as an
//! environment variable. Secrets are never accepted directly: only a path to a
//! file containing them (e.g. a container/kubernetes secret mount).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use regex::Regex;

use crate::policy::{ExtensionList, PatternList};

#[derive(Parser, Debug)]
#[command(name = "koffer", version, about = "Simple secure file transfer service")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    #[command(flatten)]
    pub serve: ServeArgs,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the service (default).
    Serve,
    /// Write the built-in email templates and translations to a directory so
    /// they can be customised and used with --template-dir.
    ExportTemplates {
        /// Target directory (must not contain the files already unless --force).
        dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Generate a random master key (base64) on stdout.
    GenerateKey,
    /// Probe the /healthz endpoint of a running instance (for container health checks).
    Healthcheck {
        #[arg(long, env = "KOFFER_HEALTHCHECK_URL", default_value = "http://127.0.0.1:8080/healthz")]
        url: String,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum SmtpTls {
    /// Plain SMTP (only for trusted internal relays).
    None,
    /// STARTTLS (required).
    Starttls,
    /// Implicit TLS (SMTPS, usually port 465).
    Tls,
}

#[derive(Args, Debug, Clone)]
pub struct ServeArgs {
    /// Address to listen on.
    #[arg(long, env = "KOFFER_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
    /// The only writable path: blobs, temporary uploads and the database live here.
    #[arg(long, env = "KOFFER_DATA_DIR", default_value = "/data")]
    pub data_dir: PathBuf,
    /// Public base URL used in emails, e.g. https://files.example.com
    #[arg(long, env = "KOFFER_BASE_URL", default_value = "http://localhost:8080")]
    pub base_url: String,
    /// Name shown in the UI and in emails.
    #[arg(long, env = "KOFFER_SITE_NAME", default_value = "Koffer")]
    pub site_name: String,

    /// File containing the master secret used for encryption at rest of the
    /// database and blobs (any length >= 32 bytes, or base64 of >= 32 bytes).
    /// Without it data is stored unencrypted (a warning is logged).
    #[arg(long, env = "KOFFER_MASTER_KEY_FILE")]
    pub master_key_file: Option<PathBuf>,

    /// Comma separated patterns of email addresses allowed to log in
    /// (e.g. "*@example.com,alice@partner.org"). Supports * and ?.
    #[arg(long, env = "KOFFER_ALLOWED_USERS", default_value = "")]
    pub allowed_users: String,
    /// Patterns restricting to whom files may be shared / invites may be sent.
    #[arg(long, env = "KOFFER_ALLOWED_RECIPIENTS", default_value = "*")]
    pub allowed_recipients: String,
    /// Patterns restricting the addresses that may be set as upload notification target.
    #[arg(long, env = "KOFFER_ALLOWED_NOTIFY_TARGETS", default_value = "*")]
    pub allowed_notify_targets: String,

    /// Lifetime of a login session.
    #[arg(long, env = "KOFFER_SESSION_LIFETIME", default_value = "1h", value_parser = humantime::parse_duration)]
    pub session_lifetime: Duration,
    /// Lifetime of an emailed one-time password.
    #[arg(long, env = "KOFFER_OTP_LIFETIME", default_value = "10m", value_parser = humantime::parse_duration)]
    pub otp_lifetime: Duration,
    /// Require external parties to verify their email address (OTP) after
    /// entering a sharing code. When off, no locker asks for verification.
    #[arg(long, env = "KOFFER_REQUIRE_RECIPIENT_VERIFICATION", default_value_t = true, action = clap::ArgAction::Set)]
    pub require_recipient_verification: bool,
    /// Owners may turn off email verification for a locker of theirs: anyone with the code
    /// then opens it as one shared anonymous recipient (one download allowance).
    #[arg(long, env = "KOFFER_ALLOW_UNVERIFIED_LOCKERS", default_value_t = true, action = clap::ArgAction::Set)]
    pub allow_unverified_lockers: bool,

    /// Default / maximum time files are kept before automatic cleanup.
    #[arg(long, env = "KOFFER_RETENTION_DEFAULT", default_value = "7d", value_parser = humantime::parse_duration)]
    pub retention_default: Duration,
    #[arg(long, env = "KOFFER_RETENTION_MAX", default_value = "30d", value_parser = humantime::parse_duration)]
    pub retention_max: Duration,
    /// Default / maximum period an external party has access.
    #[arg(long, env = "KOFFER_ACCESS_DEFAULT", default_value = "7d", value_parser = humantime::parse_duration)]
    pub access_default: Duration,
    #[arg(long, env = "KOFFER_ACCESS_MAX", default_value = "30d", value_parser = humantime::parse_duration)]
    pub access_max: Duration,

    /// Invites: default / maximum number of files that may be uploaded.
    #[arg(long, env = "KOFFER_INVITE_DEFAULT_MAX_FILES", default_value_t = 10)]
    pub invite_default_max_files: i64,
    #[arg(long, env = "KOFFER_INVITE_MAX_MAX_FILES", default_value_t = 1000)]
    pub invite_max_max_files: i64,
    /// Invites: default / maximum quota (bytes, suffixes K/M/G/T allowed).
    #[arg(long, env = "KOFFER_INVITE_DEFAULT_QUOTA", default_value = "1G", value_parser = parse_size)]
    pub invite_default_quota: i64,
    #[arg(long, env = "KOFFER_INVITE_MAX_QUOTA", default_value = "20G", value_parser = parse_size)]
    pub invite_max_quota: i64,
    /// Default / maximum number of times each file may be downloaded by the
    /// external parties (owner downloads are not counted). Prevents use of the
    /// service for mass distribution.
    #[arg(long, env = "KOFFER_DOWNLOADS_DEFAULT", default_value_t = 5)]
    pub downloads_default: i64,
    #[arg(long, env = "KOFFER_DOWNLOADS_MAX", default_value_t = 100)]
    pub downloads_max: i64,
    /// Maximum number of recipients (external parties) per locker.
    #[arg(long, env = "KOFFER_MAX_RECIPIENTS", default_value_t = 20)]
    pub max_recipients: usize,
    /// Maximum size of a single file.
    #[arg(long, env = "KOFFER_MAX_FILE_SIZE", default_value = "20G", value_parser = parse_size)]
    pub max_file_size: i64,
    /// Upload chunk size. Keep it below the request body limit of any proxy/CDN.
    #[arg(long, env = "KOFFER_CHUNK_SIZE", default_value = "8M", value_parser = parse_size)]
    pub chunk_size: i64,

    /// Default extension allowlist for new lockers ("*" = any), e.g. "pdf,docx,zip".
    #[arg(long, env = "KOFFER_ALLOWED_EXTENSIONS_DEFAULT", default_value = "*")]
    pub allowed_extensions_default: String,
    /// Global extension allowlist that can never be bypassed ("*" = any).
    #[arg(long, env = "KOFFER_ALLOWED_EXTENSIONS_GLOBAL", default_value = "*")]
    pub allowed_extensions_global: String,
    /// Default filename regex for new lockers (empty = none).
    #[arg(long, env = "KOFFER_FILENAME_REGEX_DEFAULT", default_value = "")]
    pub filename_regex_default: String,
    /// Global filename regex every uploaded filename must match (empty = none).
    #[arg(long, env = "KOFFER_FILENAME_REGEX_GLOBAL", default_value = "")]
    pub filename_regex_global: String,
    /// Whether new lockers default to end-to-end encryption.
    #[arg(long, env = "KOFFER_E2E_DEFAULT", default_value_t = false, action = clap::ArgAction::Set)]
    pub e2e_default: bool,

    /// Command used to validate unencrypted uploads. Receives the blob path and
    /// the original filename as two extra arguments. Exit 0 = clean, 1 = rejected,
    /// anything else = validation error.
    #[arg(long, env = "KOFFER_VALIDATE_COMMAND")]
    pub validate_command: Option<String>,
    #[arg(long, env = "KOFFER_VALIDATE_TIMEOUT", default_value = "10m", value_parser = humantime::parse_duration)]
    pub validate_timeout: Duration,
    #[arg(long, env = "KOFFER_VALIDATE_CONCURRENCY", default_value_t = 2)]
    pub validate_concurrency: usize,

    /// Outgoing mail smarthost. Without it mails are only logged.
    #[arg(long, env = "KOFFER_SMTP_HOST")]
    pub smtp_host: Option<String>,
    #[arg(long, env = "KOFFER_SMTP_PORT")]
    pub smtp_port: Option<u16>,
    #[arg(long, env = "KOFFER_SMTP_TLS", value_enum, default_value_t = SmtpTls::Starttls)]
    pub smtp_tls: SmtpTls,
    #[arg(long, env = "KOFFER_SMTP_USERNAME")]
    pub smtp_username: Option<String>,
    /// File containing the SMTP password.
    #[arg(long, env = "KOFFER_SMTP_PASSWORD_FILE")]
    pub smtp_password_file: Option<PathBuf>,
    /// DNSSEC-validating resolver (ip:port or host:port) used to check whether recipient
    /// domains support DANE before encryption keys are emailed. Defaults to the
    /// first nameserver in /etc/resolv.conf. Its AD flag is trusted, so it must
    /// be reached over a trusted path (e.g. a local Unbound container).
    #[arg(long, env = "KOFFER_DNS_RESOLVER")]
    pub dns_resolver: Option<String>,
    /// Consider the domains of KOFFER_ALLOWED_USERS secure for emailing keys
    /// (typically delivered to an internal mail server).
    #[arg(long, env = "KOFFER_SECURE_ALLOWED_USER_DOMAINS", default_value_t = false, action = clap::ArgAction::Set)]
    pub secure_allowed_user_domains: bool,
    /// Additional domains/wildcards considered secure for emailing keys even
    /// without DANE, e.g. "partner.org,*.gov.example".
    #[arg(long, env = "KOFFER_SECURE_MAIL_DOMAINS", default_value = "")]
    pub secure_mail_domains: String,
    #[arg(long, env = "KOFFER_SMTP_FROM", default_value = "Koffer <noreply@localhost>")]
    pub smtp_from: String,

    /// Directory with custom email templates and translations (see export-templates).
    #[arg(long, env = "KOFFER_TEMPLATE_DIR")]
    pub template_dir: Option<PathBuf>,
    /// Directory with theme files: logo.svg / logo.png and custom.css.
    #[arg(long, env = "KOFFER_THEME_DIR")]
    pub theme_dir: Option<PathBuf>,
    /// Default language.
    #[arg(long, env = "KOFFER_DEFAULT_LANG", default_value = "en")]
    pub default_lang: String,

    /// Mark cookies Secure (disable only for plain http development).
    #[arg(long, env = "KOFFER_COOKIE_SECURE", default_value_t = true, action = clap::ArgAction::Set)]
    pub cookie_secure: bool,
    /// Send a Strict-Transport-Security header.
    #[arg(long, env = "KOFFER_HSTS", default_value_t = true, action = clap::ArgAction::Set)]
    pub hsts: bool,
    /// Trust X-Forwarded-For for client IPs (only behind a reverse proxy).
    #[arg(long, env = "KOFFER_TRUST_PROXY", default_value_t = false, action = clap::ArgAction::Set)]
    pub trust_proxy: bool,
    /// Interval of the cleanup job.
    #[arg(long, env = "KOFFER_CLEANUP_INTERVAL", default_value = "1m", value_parser = humantime::parse_duration)]
    pub cleanup_interval: Duration,
    /// Incomplete uploads are removed after this period of inactivity.
    #[arg(long, env = "KOFFER_STALE_UPLOAD_AGE", default_value = "24h", value_parser = humantime::parse_duration)]
    pub stale_upload_age: Duration,
    /// Delay before upload notifications are sent (batches multiple files).
    #[arg(long, env = "KOFFER_NOTIFY_DELAY", default_value = "2m", value_parser = humantime::parse_duration)]
    pub notify_delay: Duration,
}

pub fn parse_size(s: &str) -> Result<i64, String> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        None => (s, 1i64),
        Some((i, _)) => {
            let unit = s[i..].trim().to_ascii_uppercase();
            let unit = unit.trim_end_matches("IB").trim_end_matches('B');
            let m = match unit {
                "" => 1,
                "K" => 1 << 10,
                "M" => 1 << 20,
                "G" => 1 << 30,
                "T" => 1 << 40,
                _ => return Err(format!("invalid size unit in {s:?}")),
            };
            (&s[..i], m)
        }
    };
    let n: i64 = num.parse().map_err(|_| format!("invalid size {s:?}"))?;
    n.checked_mul(mult).ok_or_else(|| "size too large".into())
}

/// Validated, ready to use configuration.
pub struct Config {
    pub args: ServeArgs,
    pub base_url: String,
    pub allowed_users: PatternList,
    pub allowed_recipients: PatternList,
    pub allowed_notify_targets: PatternList,
    pub ext_default: ExtensionList,
    pub ext_global: ExtensionList,
    pub filename_regex_global: Option<Regex>,
    pub validate_command: Option<Vec<String>>,
    pub smtp_password: Option<String>,
}

impl Config {
    pub fn from_args(args: ServeArgs) -> Result<Self> {
        if args.allowed_users.trim().is_empty() {
            tracing::warn!("KOFFER_ALLOWED_USERS is empty: nobody will be able to log in");
        }
        if args.chunk_size < 64 * 1024 || args.chunk_size > 256 * 1024 * 1024 {
            bail!("chunk size must be between 64K and 256M");
        }
        if args.retention_default > args.retention_max || args.access_default > args.access_max {
            bail!("default periods must not exceed their maximum");
        }
        let filename_regex_global = if args.filename_regex_global.is_empty() {
            None
        } else {
            Some(Regex::new(&args.filename_regex_global).context("invalid KOFFER_FILENAME_REGEX_GLOBAL")?)
        };
        if !args.filename_regex_default.is_empty() {
            Regex::new(&args.filename_regex_default).context("invalid KOFFER_FILENAME_REGEX_DEFAULT")?;
        }
        let validate_command = match &args.validate_command {
            Some(c) if !c.trim().is_empty() => {
                let words = shell_words::split(c).context("invalid KOFFER_VALIDATE_COMMAND")?;
                Some(words)
            }
            _ => None,
        };
        let smtp_password = match &args.smtp_password_file {
            Some(p) => Some(
                std::fs::read_to_string(p)
                    .with_context(|| format!("reading SMTP password file {}", p.display()))?
                    .trim_end_matches(['\r', '\n'])
                    .to_string(),
            ),
            None => None,
        };
        Ok(Self {
            base_url: args.base_url.trim_end_matches('/').to_string(),
            allowed_users: PatternList::parse(&args.allowed_users),
            allowed_recipients: PatternList::parse(&args.allowed_recipients),
            allowed_notify_targets: PatternList::parse(&args.allowed_notify_targets),
            ext_default: ExtensionList::parse(&args.allowed_extensions_default),
            ext_global: ExtensionList::parse(&args.allowed_extensions_global),
            filename_regex_global,
            validate_command,
            smtp_password,
            args,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sizes() {
        assert_eq!(parse_size("10").unwrap(), 10);
        assert_eq!(parse_size("8M").unwrap(), 8 << 20);
        assert_eq!(parse_size("1GiB").unwrap(), 1 << 30);
        assert_eq!(parse_size("2 KB").unwrap(), 2048);
        assert!(parse_size("1X").is_err());
    }
}
