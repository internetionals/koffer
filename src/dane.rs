//! Checks whether email to a recipient domain is protected by DANE (RFC 7672):
//! DNSSEC-validated MX records, and DNSSEC-validated TLSA records
//! (`_25._tcp.<mx host>`) for every MX host. Used to warn before encryption
//! keys are sent by email.
//!
//! A small DNS client is used that trusts the AD (authenticated data) flag of
//! the configured resolver, the same model as Postfix. The resolver must
//! therefore validate DNSSEC and be reached over a trusted path (e.g. a local
//! Unbound container).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::policy::PatternList;

const T_MX: u16 = 15;
const T_TLSA: u16 = 52;
const TIMEOUT: Duration = Duration::from_secs(3);
const CACHE_OK: Duration = Duration::from_secs(3600);
const CACHE_ERR: Duration = Duration::from_secs(300);
const MAX_MX: usize = 10;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// DANE protects delivery to every MX host.
    Dane,
    /// The domain is configured as secure.
    Trusted,
    /// Not verified (see reason).
    Unverified,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub status: Status,
    /// dane | allowed_user_domain | secure_domain | no_dnssec | no_tlsa | partial_tlsa |
    /// null_mx | no_domain | lookup_failed | no_resolver
    pub reason: &'static str,
    pub domain: String,
    pub mx: Vec<String>,
}

impl Verdict {
    pub fn is_secure(&self) -> bool {
        self.status != Status::Unverified
    }
}

pub struct MailSecurity {
    /// ip:port, or host:port resolved on use (e.g. a resolver container name).
    resolver: Option<String>,
    secure_domains: PatternList,
    trust_allowed_users: bool,
    cache: Mutex<HashMap<String, (Instant, Verdict)>>,
}

impl MailSecurity {
    pub fn new(resolver: Option<String>, secure_domains: PatternList, trust_allowed_users: bool) -> Self {
        Self { resolver, secure_domains, trust_allowed_users, cache: Mutex::new(HashMap::new()) }
    }

    /// Resolver from the configuration, or the first nameserver in /etc/resolv.conf.
    pub fn default_resolver() -> Option<SocketAddr> {
        let conf = std::fs::read_to_string("/etc/resolv.conf").ok()?;
        conf.lines()
            .filter_map(|l| l.trim().strip_prefix("nameserver"))
            .filter_map(|ip| ip.trim().parse::<std::net::IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, 53))
            .next()
    }

    pub async fn check(&self, email: &str, allowed_users: &PatternList) -> Verdict {
        let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or(email).trim_end_matches('.').to_ascii_lowercase();
        let v = |status, reason| Verdict { status, reason, domain: domain.clone(), mx: vec![] };
        if self.trust_allowed_users && allowed_users.matches(email) {
            return v(Status::Trusted, "allowed_user_domain");
        }
        if self.secure_domains.matches(email) {
            return v(Status::Trusted, "secure_domain");
        }
        if let Some((at, cached)) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(&domain) {
            let ttl = if cached.reason == "lookup_failed" { CACHE_ERR } else { CACHE_OK };
            if at.elapsed() < ttl {
                return cached.clone();
            }
        }
        let verdict = match &self.resolver {
            None => v(Status::Unverified, "no_resolver"),
            Some(r) => match async { dane_check(resolve_addr(r).await?, &domain).await }.await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(domain, "DANE lookup via {r} failed: {e:#}");
                    v(Status::Unverified, "lookup_failed")
                }
            },
        };
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() > 10_000 {
            c.clear();
        }
        c.insert(domain, (Instant::now(), verdict.clone()));
        verdict
    }
}

async fn resolve_addr(spec: &str) -> Result<SocketAddr> {
    if let Ok(a) = spec.parse() {
        return Ok(a);
    }
    tokio::net::lookup_host(spec).await?.next().with_context(|| format!("cannot resolve {spec}"))
}

async fn dane_check(resolver: SocketAddr, domain: &str) -> Result<Verdict> {
    let verdict = |status, reason, mx: Vec<String>| Verdict { status, reason, domain: domain.to_string(), mx };
    let mx = query(resolver, domain, T_MX).await?;
    if mx.rcode == 3 {
        return Ok(verdict(Status::Unverified, "no_domain", vec![]));
    }
    if mx.rcode != 0 {
        bail!("MX query rcode {}", mx.rcode);
    }
    if !mx.ad {
        return Ok(verdict(Status::Unverified, "no_dnssec", vec![]));
    }
    let mut hosts: Vec<(u16, String)> = mx.answers.iter().filter(|a| a.rtype == T_MX).filter_map(|a| a.mx.clone()).collect();
    hosts.sort();
    let mut hosts: Vec<String> = hosts.into_iter().map(|(_, h)| h).collect();
    hosts.dedup();
    if hosts.iter().any(|h| h.is_empty()) {
        return Ok(verdict(Status::Unverified, "null_mx", vec![]));
    }
    if hosts.is_empty() {
        hosts.push(domain.to_string()); // implicit MX (RFC 5321 5.1)
    }
    hosts.truncate(MAX_MX);
    let (mut with, mut without, mut insecure) = (0, 0, 0);
    for h in &hosts {
        let r = query(resolver, &format!("_25._tcp.{h}"), T_TLSA).await?;
        if r.rcode != 0 && r.rcode != 3 {
            bail!("TLSA query for {h}: rcode {}", r.rcode);
        }
        if !r.ad {
            insecure += 1;
        } else if r.answers.iter().any(|a| a.rtype == T_TLSA) {
            with += 1;
        } else {
            without += 1;
        }
    }
    Ok(match (with, without + insecure) {
        (w, 0) if w > 0 => verdict(Status::Dane, "dane", hosts),
        (0, _) if insecure > 0 && without == 0 => verdict(Status::Unverified, "no_dnssec", hosts),
        (0, _) => verdict(Status::Unverified, "no_tlsa", hosts),
        _ => verdict(Status::Unverified, "partial_tlsa", hosts),
    })
}

// ---------------------------------------------------------------- DNS wire format

#[derive(Debug)]
struct Answer {
    rtype: u16,
    /// MX: (preference, exchange) with exchange "" for a null MX.
    mx: Option<(u16, String)>,
}

#[derive(Debug)]
struct Response {
    rcode: u8,
    ad: bool,
    answers: Vec<Answer>,
}

fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0120u16.to_be_bytes()); // RD + AD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // QD=1 AN=0 NS=0 AR=1
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid name {name:?}");
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    // EDNS0 OPT: udp size 1232, DO bit
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    Ok(q)
}

fn read_u16(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(b.get(at..at + 2).context("truncated")?.try_into()?))
}

/// Read a (possibly compressed) name; returns the name and the offset after it.
fn read_name(msg: &[u8], mut at: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(at).context("truncated name")? as usize;
        if len & 0xC0 == 0xC0 {
            let ptr = (read_u16(msg, at)? & 0x3FFF) as usize;
            end.get_or_insert(at + 2);
            at = ptr;
            continue;
        }
        if len == 0 {
            return Ok((labels.join(".").to_ascii_lowercase(), end.unwrap_or(at + 1)));
        }
        let l = msg.get(at + 1..at + 1 + len).context("truncated label")?;
        labels.push(String::from_utf8_lossy(l).into_owned());
        at += 1 + len;
    }
    bail!("name compression loop")
}

fn parse_response(msg: &[u8], id: u16) -> Result<(Response, bool)> {
    if read_u16(msg, 0)? != id {
        bail!("DNS id mismatch");
    }
    let flags = read_u16(msg, 2)?;
    if flags & 0x8000 == 0 {
        bail!("not a response");
    }
    let truncated = flags & 0x0200 != 0;
    let (qd, an) = (read_u16(msg, 4)?, read_u16(msg, 6)?);
    let mut at = 12;
    for _ in 0..qd {
        at = read_name(msg, at)?.1 + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(msg, at)?;
        let rtype = read_u16(msg, next)?;
        let rdlen = read_u16(msg, next + 8)? as usize;
        let rdata = next + 10;
        if rdata + rdlen > msg.len() {
            bail!("truncated rdata");
        }
        let mx = if rtype == T_MX { Some((read_u16(msg, rdata)?, read_name(msg, rdata + 2)?.0)) } else { None };
        answers.push(Answer { rtype, mx });
        at = rdata + rdlen;
    }
    Ok((Response { rcode: (flags & 0x000F) as u8, ad: flags & 0x0020 != 0, answers }, truncated))
}

async fn query(resolver: SocketAddr, name: &str, qtype: u16) -> Result<Response> {
    let id = u16::from_be_bytes(crate::crypto::random_bytes::<2>());
    let q = build_query(id, name, qtype)?;
    let mut last_err = None;
    for _ in 0..2 {
        match tokio::time::timeout(TIMEOUT, udp_query(resolver, &q, id)).await {
            Ok(Ok((resp, false))) => return Ok(resp),
            Ok(Ok((_, true))) => return tcp_query(resolver, &q, id).await,
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => last_err = Some(anyhow::anyhow!("timeout")),
        }
    }
    Err(last_err.unwrap()).with_context(|| format!("querying {name} via {resolver}"))
}

async fn udp_query(resolver: SocketAddr, q: &[u8], id: u16) -> Result<(Response, bool)> {
    let bind: SocketAddr = if resolver.is_ipv4() { "0.0.0.0:0".parse()? } else { "[::]:0".parse()? };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect(resolver).await?;
    sock.send(q).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).await?;
        // Ignore stray datagrams with another id.
        if let Ok(r) = parse_response(&buf[..n], id) {
            return Ok(r);
        }
    }
}

async fn tcp_query(resolver: SocketAddr, q: &[u8], id: u16) -> Result<Response> {
    tokio::time::timeout(TIMEOUT, async {
        let mut s = tokio::net::TcpStream::connect(resolver).await?;
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(q);
        s.write_all(&framed).await?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut buf).await?;
        Ok(parse_response(&buf, id)?.0)
    })
    .await
    .context("TCP DNS timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_wire_format() {
        let q = build_query(0x1234, "example.com", T_MX).unwrap();
        assert_eq!(&q[..12], &[0x12, 0x34, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1]);
        assert_eq!(&q[12..25], b"\x07example\x03com\x00");
        assert_eq!(&q[25..29], &[0, 15, 0, 1]);
        assert_eq!(q.len(), 29 + 11);
        assert!(build_query(1, "a..b", T_MX).is_err());
    }

    #[test]
    fn parse_mx_with_compression() {
        // Response for example.com MX with AD set: 10 mx.example.com, 20 . (null-ish test of pointer)
        let mut m = vec![0x12, 0x34, 0x81, 0xA0, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend_from_slice(b"\x07example\x03com\x00\x00\x0f\x00\x01");
        // answer 1: name ptr to 12, MX, IN, ttl, rdlen 7: pref 10, "mx" + ptr
        m.extend_from_slice(&[0xC0, 12, 0, 15, 0, 1, 0, 0, 0, 60, 0, 7, 0, 10, 2, b'm', b'x', 0xC0, 12]);
        // answer 2: null MX (pref 0, root name)
        m.extend_from_slice(&[0xC0, 12, 0, 15, 0, 1, 0, 0, 0, 60, 0, 3, 0, 0, 0]);
        let (r, tc) = parse_response(&m, 0x1234).unwrap();
        assert!(!tc && r.ad && r.rcode == 0);
        assert_eq!(r.answers[0].mx, Some((10, "mx.example.com".into())));
        assert_eq!(r.answers[1].mx, Some((0, String::new())));
        assert!(parse_response(&m, 0x9999).is_err());
        // pointer loop
        let mut bad = m.clone();
        bad[12] = 0xC0;
        bad[13] = 12;
        assert!(parse_response(&bad, 0x1234).is_err());
    }

    /// Needs a validating resolver: KOFFER_TEST_RESOLVER=127.0.0.1:15353 cargo test -- --ignored
    #[tokio::test]
    #[ignore]
    async fn live() {
        let r = std::env::var("KOFFER_TEST_RESOLVER").unwrap_or("127.0.0.1:15353".into());
        let ms = MailSecurity::new(Some(r.clone()), PatternList::parse("partner.example"), false);
        let none = PatternList::parse("");
        let v = ms.check("someone@posteo.de", &none).await;
        assert_eq!((v.status.clone(), v.reason), (Status::Dane, "dane"), "{v:?}");
        let v = ms.check("someone@gmail.com", &none).await;
        assert_eq!(v.reason, "no_dnssec", "{v:?}");
        let v = ms.check("x@partner.example", &none).await;
        assert_eq!(v.reason, "secure_domain");
        let v = ms.check("x@does-not-exist-koffer-test.nl", &none).await;
        assert_eq!(v.reason, "no_domain", "{v:?}");
        let ms2 = MailSecurity::new(Some(r), PatternList::parse(""), true);
        assert_eq!(ms2.check("a@corp.example", &PatternList::parse("*@corp.example")).await.reason, "allowed_user_domain");
    }
}
