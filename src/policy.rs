//! Address patterns, extension lists and filename rules.

use std::collections::BTreeSet;

use regex::Regex;

/// A list of case-insensitive glob patterns (`*` and `?`) matched against
/// complete email addresses. A pattern without `@` matches a domain, so
/// `example.com` is equivalent to `*@example.com`.
#[derive(Debug, Clone)]
pub struct PatternList(Vec<String>);

impl PatternList {
    pub fn parse(s: &str) -> Self {
        Self(
            s.split([',', ' ', '\n', ';'])
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .map(|p| if p.contains('@') || p == "*" { p } else { format!("*@{p}") })
                .collect(),
        )
    }
    pub fn matches(&self, email: &str) -> bool {
        let email = email.to_ascii_lowercase();
        self.0.iter().any(|p| glob(p.as_bytes(), email.as_bytes()))
    }
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Normalise and sanity check an email address. Deliberately strict: no
/// display names, no quoted local parts, no whitespace or control characters.
pub fn normalize_email(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    if s.len() > 254 {
        return None;
    }
    let (local, domain) = s.rsplit_once('@')?;
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && local.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b))
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..");
    let domain_ok = domain.contains('.')
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    (local_ok && domain_ok).then_some(s)
}

/// Extension allowlist. `None` means any extension is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionList(pub Option<BTreeSet<String>>);

impl ExtensionList {
    pub fn parse(s: &str) -> Self {
        let set: BTreeSet<String> = s
            .split([',', ' ', ';', '\n'])
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        if set.is_empty() || set.contains("*") { Self(None) } else { Self(Some(set)) }
    }
    pub fn allows(&self, filename: &str) -> bool {
        match &self.0 {
            None => true,
            Some(set) => {
                let lower = filename.to_ascii_lowercase();
                // Accept multi part extensions such as "tar.gz" as well.
                set.iter().any(|e| lower.ends_with(&format!(".{e}")))
            }
        }
    }
    pub fn to_config_string(&self) -> String {
        match &self.0 {
            None => "*".into(),
            Some(s) => s.iter().cloned().collect::<Vec<_>>().join(","),
        }
    }
}

/// Clean up a user supplied filename so it is safe to store and to put in a
/// Content-Disposition header. Returns None when nothing usable remains.
pub fn sanitize_filename(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String =
        base.chars().filter(|c| !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')).collect();
    let cleaned = cleaned.trim().trim_matches('.').trim().to_string();
    if cleaned.is_empty() || cleaned.len() > 255 {
        return None;
    }
    Some(cleaned)
}

pub fn compile_user_regex(s: &str) -> Result<Option<Regex>, String> {
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > 500 {
        return Err("regex too long".into());
    }
    regex::RegexBuilder::new(s).size_limit(1 << 20).build().map(Some).map_err(|e| format!("invalid regex: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let p = PatternList::parse("*@example.com, bob@other.org,partner.net");
        assert!(p.matches("Alice@Example.com"));
        assert!(!p.matches("alice@evil-example.com"));
        assert!(!p.matches("alice@example.com.evil.org"));
        assert!(p.matches("bob@other.org"));
        assert!(!p.matches("bobby@other.org"));
        assert!(p.matches("x@partner.net"));
        assert!(!PatternList::parse("").matches("a@b.c"));
        assert!(PatternList::parse("*").matches("a@b.c"));
        assert!(PatternList::parse("*@*.example.com").matches("a@sub.example.com"));
    }

    #[test]
    fn emails() {
        assert_eq!(normalize_email(" A@B.com ").as_deref(), Some("a@b.com"));
        assert!(normalize_email("a@b").is_none());
        assert!(normalize_email("a b@c.com").is_none());
        assert!(normalize_email("\"x\"@c.com").is_none());
        assert!(normalize_email("a@c.com\r\nBcc: x@y.z").is_none());
    }

    #[test]
    fn extensions() {
        let e = ExtensionList::parse("pdf, .ZIP,tar.gz");
        assert!(e.allows("a.PDF"));
        assert!(e.allows("x.tar.gz"));
        assert!(!e.allows("a.exe"));
        assert!(!e.allows("pdf"));
        assert!(ExtensionList::parse("*").allows("whatever"));
    }

    #[test]
    fn filenames() {
        assert_eq!(sanitize_filename("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(sanitize_filename("C:\\x\\y.txt").as_deref(), Some("y.txt"));
        assert_eq!(sanitize_filename("a\u{202e}fdp.exe").as_deref(), Some("afdp.exe"));
        assert!(sanitize_filename("..").is_none());
    }
}
