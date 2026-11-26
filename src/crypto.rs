//! Key handling, tokens, sharing codes and the encrypted blob format.
//!
//! Blob format (when encryption at rest is enabled):
//!   header  = "KOFFER1\0" (8 bytes) || nonce prefix (8 random bytes)
//!   segment = AES-256-GCM(plaintext[<= 64 KiB]) (+16 byte tag)
//! nonce = prefix || segment index (u32 BE), AAD = blob uuid || index || last flag.
//! The per blob key is HKDF-SHA256(master blob key, info = "koffer-blob-v1" || uuid).
//! The last-segment flag in the AAD makes truncation detectable and the fixed
//! segment size allows random access (HTTP range requests).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SEGMENT: usize = 64 * 1024;
const TAG: usize = 16;
const MAGIC: &[u8; 8] = b"KOFFER1\0";
const HEADER: usize = 16;

pub struct Keys {
    /// Raw SQLCipher key (None = unencrypted database).
    pub db: Option<Zeroizing<[u8; 32]>>,
    /// Blob encryption key (None = blobs stored as is).
    pub blob: Option<Zeroizing<[u8; 32]>>,
}

impl Keys {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self { db: None, blob: None });
        };
        let raw = Zeroizing::new(std::fs::read(path).with_context(|| format!("reading master key {}", path.display()))?);
        let trimmed: &[u8] = raw.trim_ascii();
        let material = match STANDARD.decode(trimmed).or_else(|_| URL_SAFE_NO_PAD.decode(trimmed)) {
            Ok(d) if d.len() >= 32 => Zeroizing::new(d),
            _ => Zeroizing::new(trimmed.to_vec()),
        };
        if material.len() < 32 {
            bail!("master key must contain at least 32 bytes (use `koffer generate-key`)");
        }
        let hk = Hkdf::<Sha256>::new(Some(b"koffer-master-v1"), &material);
        let mut db = Zeroizing::new([0u8; 32]);
        let mut blob = Zeroizing::new([0u8; 32]);
        hk.expand(b"database", db.as_mut()).expect("hkdf");
        hk.expand(b"blobs", blob.as_mut()).expect("hkdf");
        Ok(Self { db: Some(db), blob: Some(blob) })
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("system RNG unavailable");
    b
}

/// 256 bit random token, base64url.
pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn hmac_hex(key: &[u8], parts: &[&[u8]]) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    for p in parts {
        m.update(&(p.len() as u64).to_be_bytes());
        m.update(p);
    }
    hex::encode(m.finalize().into_bytes())
}

/// Constant time string comparison.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Numeric one-time password.
pub fn otp_code() -> String {
    let n = u64::from_be_bytes(random_bytes::<8>()) % 100_000_000;
    format!("{n:08}")
}

/// Crockford base32 alphabet (no I, L, O, U).
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Sharing code: 16 symbols (80 bits) in four groups, e.g. "K7QM-4XTR-9PDA-HW3N".
pub fn sharing_code() -> String {
    let bytes = random_bytes::<10>();
    let mut bits: u128 = 0;
    for b in bytes {
        bits = (bits << 8) | b as u128;
    }
    let mut out = String::with_capacity(19);
    for i in 0..16 {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        let idx = ((bits >> (75 - 5 * i)) & 31) as usize;
        out.push(CODE_ALPHABET[idx] as char);
    }
    out
}

/// Normalise user input of a sharing code: case insensitive, separators and
/// whitespace ignored, commonly confused characters mapped.
pub fn normalize_code(input: &str) -> Option<String> {
    let mut sym = String::with_capacity(16);
    for c in input.chars() {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c if c.is_ascii_alphanumeric() => c,
            '-' | ' ' | '.' | '_' => continue,
            _ => return None,
        };
        if c == 'U' {
            return None;
        }
        sym.push(c);
    }
    if sym.len() != 16 {
        return None;
    }
    Some(format!("{}-{}-{}-{}", &sym[0..4], &sym[4..8], &sym[8..12], &sym[12..16]))
}

fn blob_cipher(master: &[u8; 32], id: &Uuid) -> Aes256Gcm {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut k = Zeroizing::new([0u8; 32]);
    let mut info = b"koffer-blob-v1".to_vec();
    info.extend_from_slice(id.as_bytes());
    hk.expand(&info, k.as_mut()).expect("hkdf");
    Aes256Gcm::new_from_slice(k.as_ref()).expect("key")
}

fn seg_nonce_aad(prefix: &[u8; 8], id: &Uuid, idx: u32, last: bool) -> ([u8; 12], [u8; 21]) {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(prefix);
    nonce[8..].copy_from_slice(&idx.to_be_bytes());
    let mut aad = [0u8; 21];
    aad[..16].copy_from_slice(id.as_bytes());
    aad[16..20].copy_from_slice(&idx.to_be_bytes());
    aad[20] = last as u8;
    (nonce, aad)
}

/// Streaming blob writer (blocking IO; use from spawn_blocking).
pub struct BlobWriter {
    file: File,
    enc: Option<(Aes256Gcm, [u8; 8], Uuid)>,
    buf: Vec<u8>,
    idx: u32,
}

impl BlobWriter {
    pub fn create(path: &Path, key: Option<&[u8; 32]>, id: Uuid) -> io::Result<Self> {
        let mut file = File::options().write(true).create_new(true).open(path)?;
        let enc = match key {
            Some(k) => {
                let prefix = random_bytes::<8>();
                file.write_all(MAGIC)?;
                file.write_all(&prefix)?;
                Some((blob_cipher(k, &id), prefix, id))
            }
            None => None,
        };
        Ok(Self { file, enc, buf: Vec::with_capacity(SEGMENT * 2), idx: 0 })
    }

    fn emit(&mut self, len: usize, last: bool) -> io::Result<()> {
        let (cipher, prefix, id) = self.enc.as_ref().expect("encrypting writer");
        let (nonce, aad) = seg_nonce_aad(prefix, id, self.idx, last);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &self.buf[..len], aad: &aad })
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.file.write_all(&ct)?;
        self.buf.drain(..len);
        self.idx = self.idx.checked_add(1).ok_or_else(|| io::Error::other("blob too large"))?;
        Ok(())
    }

    pub fn write(&mut self, data: &[u8]) -> io::Result<()> {
        if self.enc.is_none() {
            return self.file.write_all(data);
        }
        self.buf.extend_from_slice(data);
        // Keep at least one byte buffered so the final segment is known.
        while self.buf.len() > SEGMENT {
            self.emit(SEGMENT, false)?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<()> {
        if self.enc.is_some() {
            let len = self.buf.len();
            self.emit(len, true)?;
        }
        self.file.sync_all()
    }
}

/// Read plaintext bytes `[start, end)` of a blob, calling `sink` with pieces.
/// `sink` returns false to abort. Blocking IO.
#[allow(clippy::too_many_arguments)]
pub fn read_blob(
    path: &Path,
    key: Option<&[u8; 32]>,
    encrypted: bool,
    id: Uuid,
    size: u64,
    start: u64,
    end: u64,
    mut sink: impl FnMut(&[u8]) -> bool,
) -> io::Result<()> {
    let mut file = File::open(path)?;
    if start >= end {
        return Ok(());
    }
    if !encrypted {
        file.seek(SeekFrom::Start(start))?;
        let mut remaining = end - start;
        let mut buf = vec![0u8; SEGMENT];
        while remaining > 0 {
            let n = file.read(&mut buf[..remaining.min(SEGMENT as u64) as usize])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "blob truncated"));
            }
            remaining -= n as u64;
            if !sink(&buf[..n]) {
                return Ok(());
            }
        }
        return Ok(());
    }
    let key = key.ok_or_else(|| io::Error::other("blob is encrypted but no master key configured"))?;
    let cipher = blob_cipher(key, &id);
    let mut header = [0u8; HEADER];
    file.read_exact(&mut header)?;
    if &header[..8] != MAGIC {
        return Err(io::Error::other("bad blob header"));
    }
    let prefix: [u8; 8] = header[8..16].try_into().unwrap();
    let nseg = if size == 0 { 1 } else { size.div_ceil(SEGMENT as u64) };
    let first = start / SEGMENT as u64;
    file.seek(SeekFrom::Start(HEADER as u64 + first * (SEGMENT + TAG) as u64))?;
    let mut ct = vec![0u8; SEGMENT + TAG];
    for idx in first..nseg {
        let seg_start = idx * SEGMENT as u64;
        if seg_start >= end {
            break;
        }
        let last = idx == nseg - 1;
        let plain_len = if last { size - seg_start } else { SEGMENT as u64 } as usize;
        file.read_exact(&mut ct[..plain_len + TAG])?;
        let (nonce, aad) = seg_nonce_aad(&prefix, &id, idx as u32, last);
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct[..plain_len + TAG], aad: &aad })
            .map_err(|_| io::Error::other("blob authentication failed"))?;
        let from = start.saturating_sub(seg_start) as usize;
        let to = ((end - seg_start) as usize).min(pt.len());
        if !sink(&pt[from..to]) {
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        for _ in 0..100 {
            let c = sharing_code();
            assert_eq!(c.len(), 19);
            assert_eq!(normalize_code(&c).unwrap(), c);
            assert_eq!(normalize_code(&c.to_lowercase().replace('-', " ")).unwrap(), c);
        }
        assert_eq!(normalize_code("oooo-iiii-llll-0000").unwrap(), "0000-1111-1111-0000");
        assert!(normalize_code("UUUU-0000-0000-0000").is_none());
        assert!(normalize_code("short").is_none());
    }

    #[test]
    fn blob_roundtrip() {
        let dir = std::env::temp_dir().join(format!("koffer-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = [7u8; 32];
        for (n, enc) in [(0usize, true), (1, true), (SEGMENT, true), (SEGMENT * 3 + 17, true), (1000, false)] {
            let id = Uuid::new_v4();
            let p = dir.join(id.to_string());
            let data: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
            let mut w = BlobWriter::create(&p, enc.then_some(&key), id).unwrap();
            for c in data.chunks(10_000) {
                w.write(c).unwrap();
            }
            w.finish().unwrap();
            for (s, e) in [(0, n), (n / 3, n), (n / 2, n / 2 + 5), (n.saturating_sub(1), n)] {
                let e = e.min(n);
                let mut out = Vec::new();
                read_blob(&p, Some(&key), enc, id, n as u64, s as u64, e as u64, |b| {
                    out.extend_from_slice(b);
                    true
                })
                .unwrap();
                assert_eq!(out, data[s.min(e)..e], "n={n} s={s} e={e}");
            }
            if enc && n > 0 {
                // Truncation must be detected.
                let f = File::options().write(true).open(&p).unwrap();
                let len = f.metadata().unwrap().len();
                f.set_len(len - 1).unwrap();
                assert!(read_blob(&p, Some(&key), true, id, n as u64, 0, n as u64, |_| true).is_err());
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
