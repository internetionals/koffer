//! Email templating, translations and delivery.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use lettre::message::header::{Header, HeaderName, HeaderValue};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use minijinja::value::Kwargs;
use minijinja::{Environment, State, Value};
use serde_json::Map;

use crate::config::{Config, SmtpTls};

pub const TEMPLATES: &[(&str, &str)] = &[
    ("layout.html", include_str!("../assets/templates/layout.html")),
    ("login_code.html", include_str!("../assets/templates/login_code.html")),
    ("login_code.txt", include_str!("../assets/templates/login_code.txt")),
    ("guest_code.html", include_str!("../assets/templates/guest_code.html")),
    ("guest_code.txt", include_str!("../assets/templates/guest_code.txt")),
    ("share.html", include_str!("../assets/templates/share.html")),
    ("share.txt", include_str!("../assets/templates/share.txt")),
    ("invite.html", include_str!("../assets/templates/invite.html")),
    ("invite.txt", include_str!("../assets/templates/invite.txt")),
    ("uploaded.html", include_str!("../assets/templates/uploaded.html")),
    ("uploaded.txt", include_str!("../assets/templates/uploaded.txt")),
];

pub const TRANSLATIONS: &[(&str, &str)] = &[
    ("en", include_str!("../assets/i18n/en.json")),
    ("nl", include_str!("../assets/i18n/nl.json")),
    ("de", include_str!("../assets/i18n/de.json")),
    ("fr", include_str!("../assets/i18n/fr.json")),
    ("es", include_str!("../assets/i18n/es.json")),
    ("it", include_str!("../assets/i18n/it.json")),
];

pub type Strings = BTreeMap<String, String>;

/// Translations per language. Custom files override/extend built-in keys.
pub struct I18n {
    pub langs: BTreeMap<String, Strings>,
    pub default: String,
}

impl I18n {
    pub fn load(dir: Option<&Path>, default: &str) -> Result<Self> {
        let mut langs = BTreeMap::new();
        for (lang, src) in TRANSLATIONS {
            let m: Strings = serde_json::from_str(src).with_context(|| format!("built-in translation {lang}"))?;
            langs.insert(lang.to_string(), m);
        }
        if let Some(dir) = dir.map(|d| d.join("i18n")).filter(|d| d.is_dir()) {
            for entry in std::fs::read_dir(&dir)? {
                let p = entry?.path();
                let Some(lang) = p.file_stem().and_then(|s| s.to_str()).filter(|_| p.extension().is_some_and(|e| e == "json")) else {
                    continue;
                };
                if !lang.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || lang.len() > 16 {
                    continue;
                }
                let src = std::fs::read_to_string(&p)?;
                let m: Strings = serde_json::from_str(&src).with_context(|| format!("parsing {}", p.display()))?;
                langs.entry(lang.to_string()).or_default().extend(m);
            }
        }
        // Fill missing keys from English so partial translations work.
        let en = langs.get("en").cloned().unwrap_or_default();
        for m in langs.values_mut() {
            for (k, v) in &en {
                m.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        let default = if langs.contains_key(default) { default.to_string() } else { "en".into() };
        Ok(Self { langs, default })
    }

    pub fn lang<'a>(&'a self, lang: &'a str) -> &'a str {
        if self.langs.contains_key(lang) { lang } else { &self.default }
    }

    pub fn t(&self, lang: &str, key: &str) -> String {
        self.langs.get(self.lang(lang)).and_then(|m| m.get(key)).cloned().unwrap_or_else(|| key.to_string())
    }

    /// JSON object with all strings of a language (served to the web UI).
    pub fn json(&self, lang: &str) -> Option<String> {
        let m = self.langs.get(lang)?;
        let obj: Map<String, serde_json::Value> = m.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect();
        serde_json::to_string(&obj).ok()
    }
}

fn interpolate(s: &str, kwargs: &Kwargs) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('}') {
            Some(end) => {
                let name = &after[..end];
                match kwargs.get::<Value>(name) {
                    Ok(v) => out.push_str(&v.to_string()),
                    Err(_) => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// RFC 3834 header so auto-responders do not reply.
#[derive(Clone)]
struct AutoSubmitted;

impl Header for AutoSubmitted {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("Auto-Submitted")
    }
    fn parse(_: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self)
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), "auto-generated".into())
    }
}

/// `{name}` placeholder substitution from a JSON object (used for subjects).
fn interpolate_json(s: &str, ctx: &serde_json::Value) -> String {
    let re = regex::Regex::new(r"\{([a-z_]+)\}").expect("regex");
    re.replace_all(s, |c: &regex::Captures| match ctx.get(&c[1]) {
        Some(serde_json::Value::String(v)) => v.clone(),
        Some(serde_json::Value::Null) | None => c[0].to_string(),
        Some(v) => v.to_string(),
    })
    .into_owned()
}

pub struct Mailer {
    env: Environment<'static>,
    pub i18n: Arc<I18n>,
    transport: Option<AsyncSmtpTransport<Tokio1Executor>>,
    from: Mailbox,
    site_name: String,
}

pub struct Rendered {
    pub subject: String,
    pub text: String,
    pub html: String,
}

impl Mailer {
    pub fn new(cfg: &Config, i18n: Arc<I18n>) -> Result<Self> {
        let mut env = Environment::new();
        let dir: Option<PathBuf> = cfg.args.template_dir.as_ref().map(|d| d.join("templates"));
        env.set_loader(move |name| {
            if name.contains("..") || name.contains('/') {
                return Ok(None);
            }
            if let Some(d) = &dir {
                let p = d.join(name);
                if p.is_file() {
                    return std::fs::read_to_string(&p)
                        .map(Some)
                        .map_err(|e| minijinja::Error::new(minijinja::ErrorKind::InvalidOperation, "cannot read template").with_source(e));
                }
            }
            Ok(TEMPLATES.iter().find(|(n, _)| *n == name).map(|(_, s)| s.to_string()))
        });
        let tr = i18n.clone();
        env.add_function("t", move |state: &State, key: String, kwargs: Kwargs| -> Result<String, minijinja::Error> {
            let lang = state.lookup("lang").map(|v| v.to_string()).unwrap_or_default();
            let s = interpolate(&tr.t(&lang, &key), &kwargs);
            // Kwargs must all be "used" or minijinja complains; we don't care.
            let _ = kwargs.args().count();
            Ok(s)
        });
        env.set_auto_escape_callback(
            |name| {
                if name.ends_with(".html") { minijinja::AutoEscape::Html } else { minijinja::AutoEscape::None }
            },
        );
        env.set_keep_trailing_newline(true);

        let from: Mailbox = cfg.args.smtp_from.parse().context("invalid KOFFER_SMTP_FROM")?;
        let transport = match &cfg.args.smtp_host {
            None => {
                tracing::warn!("no SMTP host configured: emails are written to the log only");
                None
            }
            Some(host) => {
                let mut b = match cfg.args.smtp_tls {
                    SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
                    SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?,
                    SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host)?,
                };
                if let Some(p) = cfg.args.smtp_port {
                    b = b.port(p);
                }
                if let Some(u) = &cfg.args.smtp_username {
                    b = b.credentials(Credentials::new(u.clone(), cfg.smtp_password.clone().unwrap_or_default()));
                }
                Some(b.build())
            }
        };
        let m = Self { env, i18n, transport, from, site_name: cfg.args.site_name.clone() };
        // Fail early on broken custom templates.
        for (name, _) in TEMPLATES.iter().filter(|(n, _)| *n != "layout.html") {
            m.env.get_template(name).with_context(|| format!("loading template {name}"))?;
        }
        Ok(m)
    }

    pub fn render(&self, template: &str, lang: &str, mut ctx: serde_json::Value) -> Result<Rendered> {
        let lang = self.i18n.lang(lang).to_string();
        if let Some(o) = ctx.as_object_mut() {
            o.insert("lang".into(), lang.clone().into());
            o.insert("site_name".into(), self.site_name.clone().into());
            o.insert("site".into(), self.site_name.clone().into());
        }
        let value = Value::from_serialize(&ctx);
        let pick = |ext: &str| -> Result<String> {
            // Language specific variant (e.g. share.nl.html) takes precedence.
            let specific = format!("{template}.{lang}.{ext}");
            let t = match self.env.get_template(&specific) {
                Ok(t) => t,
                Err(_) => self.env.get_template(&format!("{template}.{ext}"))?,
            };
            Ok(t.render(&value)?)
        };
        let text = pick("txt")?;
        let html = pick("html")?;
        let subject_key = format!("email.{template}.subject");
        let tmpl = self.i18n.t(&lang, &subject_key);
        let subject = interpolate_json(&tmpl, &ctx);
        Ok(Rendered { subject: subject.replace(['\r', '\n'], " "), text, html })
    }

    pub async fn send(&self, to: &str, template: &str, lang: &str, ctx: serde_json::Value) -> Result<()> {
        let r = self.render(template, lang, ctx)?;
        let Some(transport) = &self.transport else {
            tracing::info!(to, subject = r.subject, "SMTP not configured, email not sent:\n{}", r.text);
            return Ok(());
        };
        let to_box: Mailbox = to.parse().context("invalid recipient")?;
        let msg = Message::builder()
            .from(self.from.clone())
            .to(to_box)
            .subject(r.subject)
            .header(AutoSubmitted)
            .multipart(MultiPart::alternative_plain_html(r.text, r.html))?;
        match transport.send(msg).await {
            Ok(resp) if resp.is_positive() => Ok(()),
            Ok(resp) => bail!("SMTP rejected message: {:?}", resp.code()),
            Err(e) => Err(e).context("sending email"),
        }
    }
}

pub fn export(dir: &Path, force: bool) -> Result<()> {
    let tdir = dir.join("templates");
    let idir = dir.join("i18n");
    std::fs::create_dir_all(&tdir)?;
    std::fs::create_dir_all(&idir)?;
    let write = |p: PathBuf, s: &str| -> Result<()> {
        if p.exists() && !force {
            bail!("{} exists (use --force to overwrite)", p.display());
        }
        std::fs::write(&p, s)?;
        println!("wrote {}", p.display());
        Ok(())
    };
    for (n, s) in TEMPLATES {
        write(tdir.join(n), s)?;
    }
    for (l, s) in TRANSLATIONS {
        write(idir.join(format!("{l}.json")), s)?;
    }
    Ok(())
}
