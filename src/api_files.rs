//! Chunked uploads, file deletion and downloads.

use std::io::Read;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::Arc;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::Path;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api_locker::{Role, locker_with_role, perms, remove_quiet, usage};
use crate::crypto::{self, BlobWriter};
use crate::db::{FileRow, Locker, now};
use crate::policy::{ExtensionList, compile_user_regex, sanitize_filename};
use crate::web::*;

const E2E_TAG: i64 = 16;
const TICKET_LIFETIME: i64 = 6 * 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUpload {
    name: String,
    size: i64,
    #[serde(default)]
    content_type: String,
    replaces: Option<String>,
    e2e_salt: Option<String>,
}

fn check_name(st: &AppState, locker: &Locker, raw: &str) -> ApiResult<String> {
    let name = sanitize_filename(raw).ok_or_else(|| bad("invalid_filename", "invalid filename"))?;
    if !st.cfg.ext_global.allows(&name) || !ExtensionList::parse(&locker.allowed_extensions).allows(&name) {
        return Err(bad("extension_not_allowed", "this file type is not allowed"));
    }
    if let Some(re) = &st.cfg.filename_regex_global
        && !re.is_match(&name)
    {
        return Err(bad("filename_not_allowed", "the filename does not match the required pattern"));
    }
    if let Ok(Some(re)) = compile_user_regex(&locker.filename_regex)
        && !re.is_match(&name)
    {
        return Err(bad("filename_not_allowed", "the filename does not match the required pattern"));
    }
    Ok(name)
}

/// Only the owner may delete or replace files uploaded by somebody else.
fn may_modify(role: &Role, f: &FileRow) -> bool {
    role.is_owner() || f.uploaded_by == role.email()
}

fn clean_content_type(s: &str) -> String {
    let ok = !s.is_empty()
        && s.len() < 100
        && s.split_once('/').is_some_and(|(a, b)| {
            [a, b].iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c)))
        });
    if ok { s.to_ascii_lowercase() } else { "application/octet-stream".into() }
}

pub async fn create_upload(st: St, headers: HeaderMap, Path(code): Path<String>, Json(inp): Json<NewUpload>) -> ApiResult<Response> {
    let st = st.0;
    let (locker, role) = locker_with_role(&st, &headers, &code).await?;
    let p = perms(&locker, &role);
    let name = check_name(&st, &locker, &inp.name)?;
    let chunk = st.cfg.args.chunk_size;
    if inp.size < 0 || inp.size > st.cfg.args.max_file_size + (inp.size / chunk + 1) * E2E_TAG {
        return Err(bad("file_too_large", "file is too large"));
    }
    let replaced: Option<FileRow> = match &inp.replaces {
        Some(fid) => {
            if !p.replace {
                return Err(forbidden());
            }
            let (fid, cid) = (fid.clone(), locker.id.clone());
            let f = st.db.call(move |c| Ok(FileRow::get(c, &fid)?)).await?;
            let f = f.filter(|f| f.locker_id == cid).ok_or_else(not_found)?;
            if !may_modify(&role, &f) {
                return Err(forbidden());
            }
            Some(f)
        }
        None if p.upload => None,
        None => return Err(forbidden()),
    };
    let (e2e_salt, content_type) = if locker.e2e {
        let salt = inp.e2e_salt.clone().filter(|s| URL_SAFE_NO_PAD.decode(s).is_ok_and(|b| b.len() == 16));
        let salt = salt.ok_or_else(|| bad("e2e_required", "this locker requires end-to-end encryption"))?;
        if inp.size < E2E_TAG {
            return Err(bad("invalid_size", "invalid encrypted size"));
        }
        (Some(salt), "application/octet-stream".to_string())
    } else {
        if inp.e2e_salt.is_some() {
            return Err(bad("e2e_not_enabled", "this locker is not end-to-end encrypted"));
        }
        (None, clean_content_type(&inp.content_type))
    };
    let chunk_count = if inp.size == 0 { 1 } else { (inp.size + chunk - 1) / chunk };
    let id = Uuid::new_v4().to_string();
    let (cid, uid, size) = (locker.id.clone(), id.clone(), inp.size);
    // Limits apply to what others put in the locker, not to the owner's own files.
    let (max_files, quota) = if role.is_owner() { (None, None) } else { (locker.max_files, locker.quota_bytes) };
    let owner = locker.owner_email.clone();
    let freed = replaced.as_ref().map(|f| f.size).unwrap_or(0);
    let is_replace = replaced.is_some();
    let uploader = role.email().to_string();
    let replaces = replaced.map(|f| f.id);
    st.db
        .call(move |c| {
            let tx = c.transaction()?;
            let u = usage(&tx, &cid, &owner)?;
            if let Some(m) = max_files
                && !is_replace
                && u.files >= m
            {
                return Ok(Err(bad("max_files_reached", "the maximum number of files has been reached")));
            }
            if let Some(q) = quota
                && u.bytes - freed + size > q
            {
                return Ok(Err(bad("quota_exceeded", "the upload quota would be exceeded")));
            }
            let received = vec![0u8; (chunk_count as usize).div_ceil(8)];
            tx.execute(
                "INSERT INTO uploads(id, locker_id, name, size, content_type, chunk_size, chunk_count, received, e2e, e2e_salt,
                    e2e_chunk_size, replaces, uploaded_by, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14)",
                params![
                    uid,
                    cid,
                    name,
                    size,
                    content_type,
                    chunk,
                    chunk_count,
                    received,
                    e2e_salt.is_some(),
                    e2e_salt,
                    e2e_salt.as_ref().map(|_| chunk - E2E_TAG),
                    replaces,
                    uploader,
                    now()
                ],
            )?;
            tx.commit()?;
            Ok(Ok(()))
        })
        .await??;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "chunk_size": chunk, "chunk_count": chunk_count}))).into_response())
}

struct UploadRow {
    locker_id: String,
    name: String,
    size: i64,
    content_type: String,
    chunk_size: i64,
    chunk_count: i64,
    received: Vec<u8>,
    e2e: bool,
    e2e_salt: Option<String>,
    e2e_chunk_size: Option<i64>,
    replaces: Option<String>,
    uploaded_by: String,
}

/// Load an upload and check that the requester is still allowed to continue it.
async fn load_upload(st: &Arc<AppState>, headers: &HeaderMap, id: &str) -> ApiResult<(UploadRow, Locker, Role)> {
    let uid = id.to_string();
    let u = st
        .db
        .call(move |c| {
            Ok(c.query_row(
                "SELECT locker_id, name, size, content_type, chunk_size, chunk_count, received, e2e, e2e_salt, e2e_chunk_size,
                        replaces, uploaded_by FROM uploads WHERE id = ?1",
                [uid],
                |r| {
                    Ok(UploadRow {
                        locker_id: r.get(0)?,
                        name: r.get(1)?,
                        size: r.get(2)?,
                        content_type: r.get(3)?,
                        chunk_size: r.get(4)?,
                        chunk_count: r.get(5)?,
                        received: r.get(6)?,
                        e2e: r.get(7)?,
                        e2e_salt: r.get(8)?,
                        e2e_chunk_size: r.get(9)?,
                        replaces: r.get(10)?,
                        uploaded_by: r.get(11)?,
                    })
                },
            )
            .optional()?)
        })
        .await?
        .ok_or_else(not_found)?;
    let cid = u.locker_id.clone();
    let code: String = st
        .db
        .call(move |c| Ok(c.query_row("SELECT code FROM lockers WHERE id=?1", [cid], |r| r.get(0)).optional()?))
        .await?
        .ok_or_else(not_found)?;
    let (locker, role) = locker_with_role(st, headers, &code).await?;
    let p = perms(&locker, &role);
    if role.email() != u.uploaded_by || !(p.upload || (u.replaces.is_some() && p.replace)) {
        return Err(forbidden());
    }
    Ok((u, locker, role))
}

fn bit(b: &[u8], i: i64) -> bool {
    b[(i / 8) as usize] & (1 << (i % 8)) != 0
}

pub async fn put_chunk(st: St, headers: HeaderMap, Path((id, index)): Path<(String, i64)>, body: Bytes) -> ApiResult<Response> {
    let st = st.0;
    let (u, _locker, _role) = load_upload(&st, &headers, &id).await?;
    if index < 0 || index >= u.chunk_count {
        return Err(bad("invalid_chunk", "chunk index out of range"));
    }
    let expected = if index == u.chunk_count - 1 { u.size - index * u.chunk_size } else { u.chunk_size };
    if body.len() as i64 != expected {
        return Err(bad("invalid_chunk", format!("chunk must be {expected} bytes")));
    }
    let want = headers.get("x-chunk-sha256").and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if !crypto::ct_eq(&crypto::sha256_hex(&body), &want) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "checksum_mismatch", "chunk checksum mismatch"));
    }
    let path = st.part_path(&id);
    let offset = (index * u.chunk_size) as u64;
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path)?;
        f.write_all_at(&body, offset)?;
        f.sync_data()
    })
    .await
    .map_err(anyhow::Error::from)??;
    let uid = id.clone();
    st.db
        .call(move |c| {
            let tx = c.transaction()?;
            let mut rec: Vec<u8> = tx.query_row("SELECT received FROM uploads WHERE id=?1", [&uid], |r| r.get(0))?;
            rec[(index / 8) as usize] |= 1 << (index % 8);
            tx.execute("UPDATE uploads SET received=?2, updated_at=?3 WHERE id=?1", params![uid, rec, now()])?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct Complete {
    sha256: String,
    e2e_meta: Option<String>,
}

pub async fn complete_upload(st: St, headers: HeaderMap, Path(id): Path<String>, Json(inp): Json<Complete>) -> ApiResult<Response> {
    let st = st.0;
    let (u, locker, role) = load_upload(&st, &headers, &id).await?;
    if let Some(missing) = (0..u.chunk_count).find(|i| !bit(&u.received, *i)) {
        return Err(bad("incomplete", format!("chunk {missing} has not been received")));
    }
    let e2e_meta = if u.e2e {
        let m = inp.e2e_meta.clone().filter(|m| m.len() < 8192 && URL_SAFE_NO_PAD.decode(m).is_ok());
        Some(m.ok_or_else(|| bad("invalid_meta", "missing encrypted metadata"))?)
    } else {
        None
    };
    let part = st.part_path(&id);
    if u.size == 0 {
        // Zero byte uploads never write a chunk.
        tokio::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&part).await?;
    }
    let file_id = Uuid::new_v4();
    let blob = st.blob_path(&file_id.to_string());
    tokio::fs::create_dir_all(blob.parent().unwrap()).await?;
    let key = st.keys.blob.as_ref().map(|k| **k);
    let (part2, blob2, size) = (part.clone(), blob.clone(), u.size as u64);
    // Stream the assembled upload into the (encrypted) blob store while hashing it.
    let digest = tokio::task::spawn_blocking(move || -> std::io::Result<String> {
        let mut src = std::fs::File::open(&part2)?;
        if src.metadata()?.len() != size {
            return Err(std::io::Error::other("assembled size mismatch"));
        }
        let mut w = BlobWriter::create(&blob2, key.as_ref(), file_id)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            w.write(&buf[..n])?;
        }
        w.finish()?;
        Ok(hex::encode(h.finalize()))
    })
    .await
    .map_err(anyhow::Error::from)?;
    let digest = match digest {
        Ok(d) => d,
        Err(e) => {
            remove_quiet(&blob).await;
            return Err(e.into());
        }
    };
    if !crypto::ct_eq(&digest, &inp.sha256.to_ascii_lowercase()) {
        remove_quiet(&blob).await;
        remove_quiet(&part).await;
        let uid = id.clone();
        st.db.call(move |c| Ok(c.execute("DELETE FROM uploads WHERE id=?1", [uid])?)).await?;
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "checksum_mismatch", "file checksum mismatch, please upload again"));
    }
    let validation = if u.e2e {
        if st.validation_enabled() { "skipped_e2e" } else { "none" }
    } else if st.validation_enabled() {
        "pending"
    } else {
        "none"
    };
    let fid = file_id.to_string();
    let (uid, cid) = (id.clone(), u.locker_id.clone());
    let notify = !role.is_owner();
    let replaces = u.replaces.clone();
    let encrypted = key.is_some();
    let (name, ct, size, e2e, salt, ecs, by) =
        (u.name.clone(), u.content_type.clone(), u.size, u.e2e, u.e2e_salt.clone(), u.e2e_chunk_size, u.uploaded_by.clone());
    let fid2 = fid.clone();
    let digest2 = digest.clone();
    let old = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO files(id, locker_id, name, size, content_type, sha256, e2e, e2e_salt, e2e_meta, e2e_chunk_size,
                    blob_encrypted, uploaded_by, created_at, validation)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![fid2, cid, name, size, ct, digest2, e2e, salt, e2e_meta, ecs, encrypted, by, now(), validation],
            )?;
            tx.execute("DELETE FROM uploads WHERE id=?1", [&uid])?;
            let mut old = None;
            if let Some(r) = &replaces
                && tx.execute("DELETE FROM files WHERE id=?1 AND locker_id=?2", params![r, cid])? > 0
            {
                old = Some(r.clone());
            }
            if notify {
                tx.execute("UPDATE lockers SET notify_pending_since=?2 WHERE id=?1", params![cid, now()])?;
            }
            tx.commit()?;
            Ok(old)
        })
        .await?;
    if let Some(old) = old {
        remove_quiet(&st.blob_path(&old)).await;
        remove_quiet(&st.validate_path(&old)).await;
    }
    if validation == "pending" {
        // Keep the plaintext only for the validator, then it is removed.
        tokio::fs::rename(&part, st.validate_path(&fid)).await?;
        let _ = st.validate_tx.send(fid.clone());
    } else {
        remove_quiet(&part).await;
    }
    st.db.audit(role.email(), Some(&locker.id), "upload", &format!("file={fid} name={:?} size={} sha256={digest}", u.name, u.size)).await;
    Ok((StatusCode::CREATED, Json(json!({"id": fid, "sha256": digest, "validation": validation}))).into_response())
}

pub async fn abort_upload(st: St, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let st = st.0;
    load_upload(&st, &headers, &id).await?;
    remove_quiet(&st.part_path(&id)).await;
    st.db.call(move |c| Ok(c.execute("DELETE FROM uploads WHERE id=?1", [id])?)).await?;
    Ok(Json(json!({"status": "aborted"})))
}

async fn load_file(st: &Arc<AppState>, locker: &Locker, file: &str) -> ApiResult<FileRow> {
    let (fid, cid) = (file.to_string(), locker.id.clone());
    st.db.call(move |c| Ok(FileRow::get(c, &fid)?)).await?.filter(|f| f.locker_id == cid).ok_or_else(not_found)
}

pub async fn delete_file(st: St, headers: HeaderMap, Path((code, file)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (locker, role) = locker_with_role(&st, &headers, &code).await?;
    if !perms(&locker, &role).delete {
        return Err(forbidden());
    }
    let f = load_file(&st, &locker, &file).await?;
    if !may_modify(&role, &f) {
        return Err(forbidden());
    }
    let fid = f.id.clone();
    st.db.call(move |c| Ok(c.execute("DELETE FROM files WHERE id=?1", [fid])?)).await?;
    remove_quiet(&st.blob_path(&f.id)).await;
    remove_quiet(&st.validate_path(&f.id)).await;
    st.db.audit(role.email(), Some(&locker.id), "delete_file", &format!("file={} name={:?}", f.id, f.name)).await;
    Ok(Json(json!({"status": "deleted"})))
}

#[derive(Deserialize)]
pub struct TicketReq {
    #[serde(default, rename = "unsafe")]
    unsafe_dl: bool,
}

/// Authorise a download. Counts towards the download limit of shares. The
/// returned URL can be used for (ranged) requests until it expires.
pub async fn ticket(
    st: St,
    headers: HeaderMap,
    Path((code, file)): Path<(String, String)>,
    Json(inp): Json<TicketReq>,
) -> ApiResult<Json<Value>> {
    let st = st.0;
    let (locker, role) = locker_with_role(&st, &headers, &code).await?;
    if !perms(&locker, &role).download {
        return Err(forbidden());
    }
    let f = load_file(&st, &locker, &file).await?;
    let unsafe_dl = !f.is_safe();
    if unsafe_dl {
        if !inp.unsafe_dl {
            return Err(err(StatusCode::CONFLICT, "not_validated", "this file has not been validated"));
        }
        if f.validation == "failed" && !role.is_owner() {
            return Err(err(StatusCode::FORBIDDEN, "validation_failed", "this file was rejected by validation"));
        }
    }
    let token = crypto::random_token();
    let h = st.hash("ticket", &token);
    // The limit applies per recipient and file; owner downloads are not limited.
    let counted = !role.is_owner();
    let (fid, max, who) = (f.id.clone(), locker.max_downloads, role.email().to_string());
    let ok = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            if counted {
                let done: i64 = tx
                    .query_row("SELECT count FROM downloads WHERE file_id=?1 AND email=?2", params![fid, who], |r| r.get(0))
                    .optional()?
                    .unwrap_or(0);
                if max.is_some_and(|m| done >= m) {
                    return Ok(false);
                }
                tx.execute(
                    "INSERT INTO downloads(file_id, email, count) VALUES (?1, ?2, 1)
                     ON CONFLICT(file_id, email) DO UPDATE SET count = count + 1",
                    params![fid, who],
                )?;
            }
            // Total, shown to the owner.
            tx.execute("UPDATE files SET download_count = download_count + 1 WHERE id=?1", [&fid])?;
            tx.execute(
                "INSERT INTO download_tickets(token_hash, file_id, unsafe_dl, expires_at) VALUES (?1,?2,?3,?4)",
                params![h, fid, unsafe_dl, now() + TICKET_LIFETIME],
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await?;
    if !ok {
        return Err(err(StatusCode::FORBIDDEN, "download_limit", "the download limit for this file has been reached"));
    }
    st.db
        .audit(
            role.email(),
            Some(&locker.id),
            if unsafe_dl { "download_unsafe" } else { "download" },
            &format!("file={} name={:?}", f.id, f.name),
        )
        .await;
    Ok(Json(json!({"url": format!("/dl/{token}"), "unsafe": unsafe_dl})))
}

fn content_disposition(name: &str) -> HeaderValue {
    let ascii: String = name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' }).collect();
    let mut enc = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            enc.push(b as char);
        } else {
            enc.push_str(&format!("%{b:02X}"));
        }
    }
    HeaderValue::from_str(&format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{enc}"))
        .unwrap_or(HeaderValue::from_static("attachment"))
}

fn parse_range(h: &str, size: u64) -> Option<(u64, u64)> {
    let spec = h.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        (size.saturating_sub(n), size)
    } else {
        let s: u64 = a.parse().ok()?;
        let e = if b.is_empty() { size } else { b.parse::<u64>().ok()?.saturating_add(1).min(size) };
        (s, e)
    };
    (start < end && start < size).then_some((start, end))
}

pub async fn download(st: St, headers: HeaderMap, Path(token): Path<String>) -> ApiResult<Response> {
    let st = st.0;
    if token.len() > 100 {
        return Err(not_found());
    }
    let h = st.hash("ticket", &token);
    let (file, unsafe_dl) = st
        .db
        .call(move |c| {
            let r: Option<(String, bool)> = c
                .query_row(
                    "SELECT t.file_id, t.unsafe_dl FROM download_tickets t JOIN files f ON f.id = t.file_id
                     JOIN lockers x ON x.id = f.locker_id WHERE t.token_hash=?1 AND t.expires_at > ?2 AND x.expires_at > ?2",
                    params![h, now()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            Ok(match r {
                Some((fid, u)) => FileRow::get(c, &fid)?.map(|f| (f, u)),
                None => None,
            })
        })
        .await?
        .ok_or_else(not_found)?;
    let size = file.size as u64;
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (start, end, partial) = match range {
        Some(r) => match parse_range(r, size) {
            Some((s, e)) => (s, e, true),
            None if size == 0 => (0, 0, false),
            None => {
                return Ok((StatusCode::RANGE_NOT_SATISFIABLE, [(header::CONTENT_RANGE, format!("bytes */{size}"))]).into_response());
            }
        },
        None => (0, size, false),
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let path = st.blob_path(&file.id);
    let key = st.keys.blob.as_ref().map(|k| **k);
    let id = Uuid::parse_str(&file.id).map_err(anyhow::Error::from)?;
    let enc = file.blob_encrypted;
    tokio::task::spawn_blocking(move || {
        let r =
            crypto::read_blob(&path, key.as_ref(), enc, id, size, start, end, |b| tx.blocking_send(Ok(Bytes::copy_from_slice(b))).is_ok());
        if let Err(e) = r {
            tracing::error!("reading blob {id}: {e}");
            let _ = tx.blocking_send(Err(e));
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) });
    let name = if unsafe_dl { format!("{}.unsafe", file.name) } else { file.name.clone() };
    let mut resp = Response::new(Body::from_stream(stream));
    let hd = resp.headers_mut();
    hd.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    hd.insert(header::CONTENT_DISPOSITION, content_disposition(&name));
    hd.insert(header::CONTENT_LENGTH, HeaderValue::from(end - start));
    hd.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    hd.insert("content-security-policy", HeaderValue::from_static("default-src 'none'; sandbox"));
    hd.insert("x-checksum-sha256", HeaderValue::from_str(&file.sha256).unwrap());
    if partial {
        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
        resp.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&format!("bytes {start}-{}/{size}", end - 1)).unwrap());
    } else if let Ok(raw) = hex::decode(&file.sha256) {
        resp.headers_mut().insert("repr-digest", HeaderValue::from_str(&format!("sha-256=:{}:", STANDARD.encode(raw))).unwrap());
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some((0, 10)));
        assert_eq!(parse_range("bytes=90-", 100), Some((90, 100)));
        assert_eq!(parse_range("bytes=-10", 100), Some((90, 100)));
        assert_eq!(parse_range("bytes=95-200", 100), Some((95, 100)));
        assert_eq!(parse_range("bytes=100-", 100), None);
        assert_eq!(parse_range("bytes=0-1,5-6", 100), None);
    }
    #[test]
    fn disposition() {
        let v = content_disposition("rapport \"Q1\"/ü.pdf");
        assert_eq!(v.to_str().unwrap(), "attachment; filename=\"rapport _Q1_/_.pdf\"; filename*=UTF-8''rapport%20%22Q1%22%2F%C3%BC.pdf");
    }
}
