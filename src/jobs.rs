//! Background jobs: upload validation, cleanup and notifications.

use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use rusqlite::params;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::api_locker::{fmt_size, fmt_time, purge_locker, remove_quiet};
use crate::crypto;
use crate::db::{FileRow, LOCKER_COLS, Locker, now};
use crate::web::AppState;

const MAX_OUTPUT: usize = 4096;

pub async fn validation_worker(st: Arc<AppState>, mut rx: tokio::sync::mpsc::UnboundedReceiver<String>) {
    let sem = Arc::new(Semaphore::new(st.cfg.args.validate_concurrency.max(1)));
    // Re-queue work interrupted by a restart.
    match st
        .db
        .call(|c| {
            c.execute("UPDATE files SET validation='pending' WHERE validation='running'", [])?;
            let ids = c
                .prepare("SELECT id FROM files WHERE validation='pending'")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(ids)
        })
        .await
    {
        Ok(ids) => {
            for id in ids {
                let _ = st.validate_tx.send(id);
            }
        }
        Err(e) => tracing::error!("requeueing validations: {e:#}"),
    }
    while let Some(id) = rx.recv().await {
        let permit = sem.clone().acquire_owned().await.expect("semaphore");
        let st = st.clone();
        tokio::spawn(async move {
            if let Err(e) = validate_one(&st, &id).await {
                tracing::error!(file = id, "validation error: {e:#}");
                let msg = format!("{e:#}");
                let _ = st
                    .db
                    .call(move |c| {
                        Ok(c.execute(
                            "UPDATE files SET validation='error', validation_output=?2, validated_at=?3 WHERE id=?1",
                            params![id, msg, now()],
                        )?)
                    })
                    .await;
            }
            drop(permit);
        });
    }
}

async fn validate_one(st: &Arc<AppState>, id: &str) -> Result<()> {
    let fid = id.to_string();
    let Some(file) = st.db.call(move |c| Ok(FileRow::get(c, &fid)?)).await? else { return Ok(()) };
    if file.validation != "pending" {
        return Ok(());
    }
    let Some(cmd) = st.cfg.validate_command.clone() else {
        return Ok(());
    };
    let fid = id.to_string();
    st.db.call(move |c| Ok(c.execute("UPDATE files SET validation='running' WHERE id=?1", [fid])?)).await?;
    let tmp = st.validate_path(id);
    if !tmp.exists() {
        // After a restart: recreate the plaintext from the blob store.
        let (blob, tmp2, key) = (st.blob_path(id), tmp.clone(), st.keys.blob.as_ref().map(|k| **k));
        let (uuid, size, enc) = (Uuid::parse_str(id)?, file.size as u64, file.blob_encrypted);
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp2)?;
            let mut res = Ok(());
            crypto::read_blob(&blob, key.as_ref(), enc, uuid, size, 0, size, |b| {
                res = out.write_all(b);
                res.is_ok()
            })?;
            res
        })
        .await??;
    }
    let result = run_validator(st, &cmd, &tmp, &file.name).await;
    remove_quiet(&tmp).await;
    let (status, output) = match result {
        Ok((0, out)) => ("passed", out),
        Ok((1, out)) => ("failed", out),
        Ok((code, out)) => ("error", format!("exit status {code}\n{out}")),
        Err(e) => ("error", format!("{e:#}")),
    };
    tracing::info!(file = id, name = file.name, status, "validation finished");
    let fid = id.to_string();
    st.db
        .call(move |c| {
            Ok(c.execute(
                "UPDATE files SET validation=?2, validation_output=?3, validated_at=?4 WHERE id=?1",
                params![fid, status, output, now()],
            )?)
        })
        .await?;
    st.db.audit("system", Some(&file.locker_id), &format!("validation_{status}"), &format!("file={id}")).await;
    Ok(())
}

async fn run_validator(st: &AppState, cmd: &[String], path: &std::path::Path, name: &str) -> Result<(i32, String)> {
    let mut child = tokio::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .arg(path)
        .arg(name)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()))
        .env("TMPDIR", st.data().join("tmp"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting validator {:?}", cmd[0]))?;
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let collect = async {
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let _ = tokio::join!(stdout.read_to_end(&mut a), stderr.read_to_end(&mut b));
        a.extend_from_slice(&b);
        a
    };
    let fut = async {
        let (out, status) = tokio::join!(collect, child.wait());
        (out, status)
    };
    match tokio::time::timeout(st.cfg.args.validate_timeout, fut).await {
        Ok((out, status)) => {
            let status = status?;
            let mut s = String::from_utf8_lossy(&out).into_owned();
            if s.len() > MAX_OUTPUT {
                let mut cut = MAX_OUTPUT;
                while !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                s.truncate(cut);
            }
            Ok((status.code().unwrap_or(-1), s))
        }
        Err(_) => anyhow::bail!("validator timed out"),
    }
}

pub async fn cleanup_loop(st: Arc<AppState>) {
    let mut iv = tokio::time::interval(st.cfg.args.cleanup_interval);
    loop {
        iv.tick().await;
        if let Err(e) = cleanup(&st).await {
            tracing::error!("cleanup failed: {e:#}");
        }
        if let Err(e) = send_upload_notifications(&st).await {
            tracing::error!("upload notifications failed: {e:#}");
        }
        st.limiter.prune();
    }
}

async fn cleanup(st: &Arc<AppState>) -> Result<()> {
    let expired: Vec<String> = st
        .db
        .call(|c| {
            Ok(c.prepare("SELECT id FROM lockers WHERE expires_at <= ?1")?.query_map([now()], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
        .await?;
    for id in expired {
        purge_locker(st, &id).await?;
        st.db.audit("system", Some(&id), "expired", "").await;
    }
    let stale_before = now() - st.cfg.args.stale_upload_age.as_secs() as i64;
    let stale: Vec<String> = st
        .db
        .call(move |c| {
            let ids: Vec<String> = c
                .prepare("SELECT id FROM uploads WHERE updated_at <= ?1")?
                .query_map([stale_before], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            c.execute("DELETE FROM uploads WHERE updated_at <= ?1", [stale_before])?;
            c.execute("DELETE FROM otps WHERE expires_at <= ?1", [now()])?;
            c.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now()])?;
            c.execute("DELETE FROM download_tickets WHERE expires_at <= ?1", [now()])?;
            Ok(ids)
        })
        .await?;
    for id in stale {
        remove_quiet(&st.part_path(&id)).await;
    }
    Ok(())
}

/// Remove temporary files that no longer belong to an upload or pending validation.
pub async fn sweep_tmp(st: &Arc<AppState>) -> Result<()> {
    let (uploads, pending): (Vec<String>, Vec<String>) = st
        .db
        .call(|c| {
            let u = c.prepare("SELECT id FROM uploads")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
            let p = c
                .prepare("SELECT id FROM files WHERE validation IN ('pending','running')")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            Ok((u, p))
        })
        .await?;
    let mut rd = tokio::fs::read_dir(st.data().join("tmp")).await?;
    while let Some(e) = rd.next_entry().await? {
        let name = e.file_name().to_string_lossy().into_owned();
        let keep = name.strip_suffix(".part").is_some_and(|id| uploads.iter().any(|u| u == id))
            || name.strip_prefix("validate-").is_some_and(|id| pending.iter().any(|p| p == id));
        if !keep {
            remove_quiet(&e.path()).await;
        }
    }
    Ok(())
}

/// The distinct uploaders of a batch, e.g. "a@x.org, b@y.org".
fn uploaders(files: &[FileRow]) -> String {
    let mut u: Vec<&str> = files.iter().map(|f| f.uploaded_by.as_str()).collect();
    u.dedup();
    u.sort();
    u.dedup();
    u.join(", ")
}

async fn send_upload_notifications(st: &Arc<AppState>) -> Result<()> {
    let due = now() - st.cfg.args.notify_delay.as_secs() as i64;
    let items = st
        .db
        .call(move |c| {
            let lockers: Vec<Locker> = c
                .prepare(&format!(
                    "SELECT {LOCKER_COLS} FROM lockers WHERE notify_pending_since IS NOT NULL AND notify_pending_since <= ?1"
                ))?
                .query_map([due], Locker::from_row)?
                .collect::<Result<_, _>>()?;
            let mut out = Vec::new();
            for locker in lockers {
                let pending: Vec<String> = c
                    // The owner is not notified about their own uploads (collaborative shares).
                    .prepare("SELECT id FROM files WHERE locker_id=?1 AND notified=0 AND uploaded_by != ?2")?
                    .query_map(params![locker.id, locker.owner_email], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                let files: Vec<FileRow> = FileRow::list(c, &locker.id)?.into_iter().filter(|f| pending.contains(&f.id)).collect();
                out.push((locker, files));
            }
            Ok(out)
        })
        .await?;
    for (locker, files) in items {
        let lang = locker.owner_lang.clone();
        let list: Vec<_> = files
            .iter()
            .map(|f| {
                let v = match f.validation.as_str() {
                    "none" => String::new(),
                    s => st.i18n.t(&lang, &format!("validation.{s}")),
                };
                json!({"name": f.name, "size": fmt_size(f.size), "validation": v})
            })
            .collect();
        let id = locker.id.clone();
        let ids: Vec<String> = files.iter().map(|f| f.id.clone()).collect();
        if !list.is_empty() {
            let vars = json!({
                "uploader": uploaders(&files), "files": list, "code": locker.code,
                "link": format!("{}/c/{}", st.cfg.base_url, locker.code), "expires_at": fmt_time(locker.expires_at),
            });
            if let Err(e) = st.mailer.send(locker.notify_target(), "uploaded", &lang, vars).await {
                tracing::error!("upload notification for {}: {e:#}", locker.id);
                continue; // retried on the next run
            }
        }
        st.db
            .call(move |c| {
                let tx = c.transaction()?;
                tx.execute("UPDATE lockers SET notify_pending_since=NULL WHERE id=?1", [&id])?;
                for f in &ids {
                    tx.execute("UPDATE files SET notified=1 WHERE id=?1", [f])?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
    }
    Ok(())
}
