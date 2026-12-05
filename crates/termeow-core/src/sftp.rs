//! SFTP (SFT-01/SFT-03): satu koneksi SSH + subsystem sftp, operasi file, dan
//! transfer rekursif dengan progress + cancel. Transfer berjalan di task sendiri
//! sehingga listing/operasi lain tetap responsif.

use crate::ctx::Ctx;
use crate::ssh;
use crate::SessionInput;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use termeow_proto::{ErrorKind, Event, FileEntry, FileKind, SessionId, SessionInfo, SftpOp, SftpReply, SshTarget};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;

const CHUNK: usize = 255 * 1024;
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

pub(crate) async fn run_session(
    ctx: Arc<Ctx>,
    sid: SessionId,
    t: SshTarget,
    mut input: mpsc::UnboundedReceiver<SessionInput>,
) {
    let Some(conn) = ssh::connect(&ctx, sid, &t, &mut input).await else { return };
    let sftp = match open_sftp(&conn.handle).await {
        Ok(s) => Arc::new(s),
        Err(e) => return ssh::fail(&ctx, sid, ErrorKind::Other, format!("Server tidak mendukung SFTP: {e}")),
    };
    ctx.emit(Event::SessionReady {
        session_id: sid,
        info: SessionInfo { server_banner: conn.banner.clone(), kex: None, cipher: None },
    });

    let mut closed_by_user = false;
    loop {
        tokio::select! {
            inp = input.recv() => match inp {
                Some(SessionInput::Sftp { req_id, op }) => {
                    let (ctx2, s2) = (ctx.clone(), sftp.clone());
                    tokio::spawn(async move {
                        let reply = run_op(&ctx2, &s2, op).await.unwrap_or_else(|e| e);
                        ctx2.emit(Event::SftpResult { session_id: sid, req_id, reply });
                    });
                }
                Some(SessionInput::Close) | None => { closed_by_user = true; break; }
                Some(_) => {}
            },
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                if conn.handle.is_closed() { break; }
            }
        }
    }
    let _ = sftp.close().await;
    let _ = conn.handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let lost = !closed_by_user && ssh::connection_dropped(&conn.handle).await;
    ctx.emit(Event::SessionExit {
        session_id: sid,
        status: None,
        reason: if lost { "koneksi terputus".into() } else { "ditutup".into() },
        lost,
    });
}

async fn open_sftp(h: &ssh::SshHandle) -> Result<SftpSession, String> {
    let ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
    ch.request_subsystem(true, "sftp").await.map_err(|e| e.to_string())?;
    let s = SftpSession::new(ch.into_stream()).await.map_err(|e| e.to_string())?;
    s.set_timeout(30);
    Ok(s)
}

type R<T> = Result<T, SftpReply>;

fn err(e: impl std::fmt::Display) -> SftpReply {
    let message = e.to_string();
    SftpReply::Error { code: status_code(&message), message }
}

fn status_code(msg: &str) -> Option<u32> {
    // Pesan russh-sftp: "<StatusCode>: <msg>"; cukup untuk membedakan kasus umum di UI.
    [("No such file", 2), ("Permission denied", 3), ("Failure", 4)]
        .iter()
        .find(|(k, _)| msg.contains(k))
        .map(|(_, c)| *c)
}

pub fn join_remote(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn kind_of(a: &FileAttributes) -> FileKind {
    match a.file_type() {
        FileType::Dir => FileKind::Dir,
        FileType::File => FileKind::File,
        FileType::Symlink => FileKind::Symlink,
        FileType::Other => FileKind::Other,
    }
}

fn entry(name: String, path: String, a: &FileAttributes, link_target: Option<String>) -> FileEntry {
    FileEntry {
        name,
        path,
        kind: kind_of(a),
        size: a.size.unwrap_or(0),
        mode: a.permissions.map(|p| p & 0o7777),
        mtime: a.mtime.map(|m| m as i64),
        link_target,
    }
}

async fn run_op(ctx: &Arc<Ctx>, s: &SftpSession, op: SftpOp) -> R<SftpReply> {
    match op {
        SftpOp::Realpath { path } => {
            let p = s.canonicalize(if path.is_empty() { ".".to_string() } else { path }).await.map_err(err)?;
            Ok(SftpReply::Path { path: p.to_string() })
        }
        SftpOp::List { path } => {
            let mut entries = vec![];
            for e in s.read_dir(path.clone()).await.map_err(err)? {
                let name = e.file_name().to_string();
                let full = join_remote(&path, &name);
                let a = e.metadata();
                let link = if a.file_type() == FileType::Symlink {
                    s.read_link(full.clone()).await.ok().map(|x| x.to_string())
                } else {
                    None
                };
                entries.push(entry(name, full, &a, link));
            }
            entries.sort_by(|a, b| {
                (b.kind == FileKind::Dir)
                    .cmp(&(a.kind == FileKind::Dir))
                    .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            Ok(SftpReply::Entries { path, entries })
        }
        SftpOp::Stat { path } => {
            let a = s.symlink_metadata(path.clone()).await.map_err(err)?;
            let name = path.rsplit('/').next().unwrap_or(&path).to_string();
            Ok(SftpReply::Entry { entry: entry(name, path, &a, None) })
        }
        SftpOp::Mkdir { path } => {
            s.create_dir(path).await.map_err(err)?;
            Ok(SftpReply::Done)
        }
        SftpOp::Remove { path, recursive } => {
            remove(s, &path, recursive).await?;
            Ok(SftpReply::Done)
        }
        SftpOp::Rename { from, to } => {
            s.rename(from, to).await.map_err(err)?;
            Ok(SftpReply::Done)
        }
        SftpOp::Chmod { path, mode } => {
            let mut a = FileAttributes::empty();
            a.permissions = Some(mode & 0o7777);
            s.set_metadata(path, a).await.map_err(err)?;
            Ok(SftpReply::Done)
        }
        SftpOp::Symlink { target, link } => {
            s.symlink(link, target).await.map_err(err)?;
            Ok(SftpReply::Done)
        }
        SftpOp::Upload { transfer_id, local, remote, resume } => {
            transfer(ctx, transfer_id, upload(ctx, s, transfer_id, &local, &remote, resume)).await;
            Ok(SftpReply::Done)
        }
        SftpOp::Download { transfer_id, remote, local, resume } => {
            transfer(ctx, transfer_id, download(ctx, s, transfer_id, &remote, &local, resume)).await;
            Ok(SftpReply::Done)
        }
    }
}

fn remove<'a>(s: &'a SftpSession, path: &'a str, recursive: bool) -> futures_box::BoxFut<'a, R<()>> {
    Box::pin(async move {
        let a = s.symlink_metadata(path.to_string()).await.map_err(err)?;
        if a.file_type() == FileType::Dir {
            if recursive {
                for e in s.read_dir(path.to_string()).await.map_err(err)? {
                    let child = join_remote(path, &e.file_name().to_string());
                    remove(s, &child, true).await?;
                }
            }
            s.remove_dir(path.to_string()).await.map_err(err)
        } else {
            s.remove_file(path.to_string()).await.map_err(err)
        }
    })
}

mod futures_box {
    pub type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
}

enum TErr {
    Cancelled,
    Failed(String),
}

impl<E: std::fmt::Display> From<E> for TErr {
    fn from(e: E) -> Self {
        TErr::Failed(e.to_string())
    }
}

async fn transfer(ctx: &Arc<Ctx>, id: u64, f: impl std::future::Future<Output = Result<(), TErr>>) {
    let res = f.await;
    ctx.clear_transfer(id);
    let (error, cancelled) = match res {
        Ok(()) => (None, false),
        Err(TErr::Cancelled) => (None, true),
        Err(TErr::Failed(m)) => (Some(m), false),
    };
    ctx.emit(Event::TransferDone { transfer_id: id, error, cancelled });
}

struct Progress<'a> {
    ctx: &'a Ctx,
    id: u64,
    done: u64,
    total: u64,
    last: Instant,
}

impl Progress<'_> {
    fn add(&mut self, n: u64, current: &str) -> Result<(), TErr> {
        self.done += n;
        if self.ctx.is_cancelled(self.id) {
            return Err(TErr::Cancelled);
        }
        if self.last.elapsed() >= PROGRESS_EVERY {
            self.last = Instant::now();
            self.emit(current);
        }
        Ok(())
    }
    fn emit(&self, current: &str) {
        self.ctx.emit(Event::TransferProgress {
            transfer_id: self.id,
            done: self.done,
            total: self.total,
            current: current.to_string(),
        });
    }
}

/// Daftar file lokal (rekursif) relatif terhadap root; direktori dikembalikan terpisah.
/// (direktori relatif, file relatif + ukuran)
type LocalTree = (Vec<PathBuf>, Vec<(PathBuf, u64)>);

fn walk_local(root: &Path) -> std::io::Result<LocalTree> {
    let mut dirs = vec![];
    let mut files = vec![];
    let md = std::fs::metadata(root)?;
    if md.is_file() {
        files.push((PathBuf::new(), md.len()));
        return Ok((dirs, files));
    }
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        dirs.push(rel.clone());
        let mut items: Vec<_> = std::fs::read_dir(root.join(&rel))?.collect::<Result<_, _>>()?;
        items.sort_by_key(|e| e.file_name());
        for e in items {
            let ft = e.file_type()?;
            let r = rel.join(e.file_name());
            if ft.is_dir() {
                stack.push(r);
            } else if ft.is_file() {
                files.push((r, e.metadata()?.len()));
            }
            // symlink lokal dilewati (tidak mengikuti link)
        }
    }
    Ok((dirs, files))
}

fn rel_remote(base: &str, rel: &Path) -> String {
    let mut out = base.to_string();
    for c in rel.components() {
        out = join_remote(&out, &c.as_os_str().to_string_lossy());
    }
    out
}

async fn upload(ctx: &Arc<Ctx>, s: &SftpSession, id: u64, local: &str, remote: &str, resume: bool) -> Result<(), TErr> {
    let root = PathBuf::from(local);
    let (dirs, files) = tokio::task::spawn_blocking({
        let r = root.clone();
        move || walk_local(&r)
    })
    .await??;
    let total = files.iter().map(|f| f.1).sum();
    let mut p = Progress { ctx, id, done: 0, total, last: Instant::now() };
    p.emit("");
    for d in &dirs {
        let rp = rel_remote(remote, d);
        if s.metadata(rp.clone()).await.map(|a| a.file_type() != FileType::Dir).unwrap_or(true) {
            s.create_dir(rp).await?;
        }
    }
    let mut buf = vec![0u8; CHUNK];
    for (rel, len) in &files {
        let lp = if rel.as_os_str().is_empty() { root.clone() } else { root.join(rel) };
        let rp = rel_remote(remote, rel);
        // resume: lanjut dari ukuran file remote (bila tidak lebih besar dari lokal)
        let have = if resume {
            match s.metadata(rp.clone()).await {
                Ok(a) if a.file_type() == FileType::File && a.size.unwrap_or(0) <= *len => a.size.unwrap_or(0),
                _ => 0,
            }
        } else {
            0
        };
        if resume && have == *len && have > 0 {
            p.add(have, &rp)?;
            continue;
        }
        let mut src = tokio::fs::File::open(&lp).await?;
        let flags =
            if have > 0 { OpenFlags::WRITE } else { OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE };
        let mut dst = s.open_with_flags(rp.clone(), flags).await?;
        if have > 0 {
            src.seek(std::io::SeekFrom::Start(have)).await?;
            dst.seek(std::io::SeekFrom::Start(have)).await?;
            p.add(have, &rp)?;
        }
        loop {
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await?;
            p.add(n as u64, &rp)?;
        }
        dst.shutdown().await?;
        // pertahankan permission file lokal (Unix) bila ada
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(m) = std::fs::metadata(&lp) {
                let mut a = FileAttributes::empty();
                a.permissions = Some(m.permissions().mode() & 0o7777);
                let _ = s.set_metadata(rp.clone(), a).await;
            }
        }
    }
    p.emit("");
    Ok(())
}

/// Daftar file remote (rekursif). Symlink tidak diikuti.
async fn walk_remote(s: &SftpSession, root: &str) -> Result<(Vec<String>, Vec<(String, u64)>), TErr> {
    let a = s.symlink_metadata(root.to_string()).await?;
    if a.file_type() != FileType::Dir {
        return Ok((vec![], vec![(String::new(), a.size.unwrap_or(0))]));
    }
    let mut dirs = vec![];
    let mut files = vec![];
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        dirs.push(rel.clone());
        let full = if rel.is_empty() { root.to_string() } else { join_remote(root, &rel) };
        for e in s.read_dir(full).await? {
            let name = e.file_name().to_string();
            let r = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let md = e.metadata();
            match md.file_type() {
                FileType::Dir => stack.push(r),
                FileType::File => files.push((r, md.size.unwrap_or(0))),
                _ => {}
            }
        }
    }
    Ok((dirs, files))
}

/// Path lokal aman: komponen remote yang berisi `..`, root, atau drive ditolak
/// (server jahat tidak boleh menulis di luar folder tujuan).
pub fn safe_local_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = base.to_path_buf();
    for c in rel.split('/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c == ".." || c.contains('\\') || c.contains(':') || c.contains('\0') {
            return None;
        }
        p.push(c);
    }
    Some(p)
}

async fn download(
    ctx: &Arc<Ctx>,
    s: &SftpSession,
    id: u64,
    remote: &str,
    local: &str,
    resume: bool,
) -> Result<(), TErr> {
    let (dirs, files) = walk_remote(s, remote).await?;
    let total = files.iter().map(|f| f.1).sum();
    let mut p = Progress { ctx, id, done: 0, total, last: Instant::now() };
    p.emit("");
    let base = PathBuf::from(local);
    for d in &dirs {
        let lp = safe_local_join(&base, d).ok_or_else(|| TErr::Failed(format!("nama tidak aman: {d}")))?;
        tokio::fs::create_dir_all(lp).await?;
    }
    let mut buf = vec![0u8; CHUNK];
    for (rel, len) in &files {
        let lp = safe_local_join(&base, rel).ok_or_else(|| TErr::Failed(format!("nama tidak aman: {rel}")))?;
        let rp = if rel.is_empty() { remote.to_string() } else { join_remote(remote, rel) };
        // tulis ke .part lalu rename: file setengah jadi tidak menimpa yang lama
        let part = lp.with_extension(match lp.extension() {
            Some(e) => format!("{}.part", e.to_string_lossy()),
            None => "part".into(),
        });
        if resume && tokio::fs::metadata(&lp).await.map(|m| m.is_file() && m.len() == *len).unwrap_or(false) {
            // sudah selesai pada percobaan sebelumnya
            p.add(*len, &rp)?;
            continue;
        }
        let have = if resume {
            tokio::fs::metadata(&part).await.ok().filter(|m| m.is_file() && m.len() <= *len).map_or(0, |m| m.len())
        } else {
            0
        };
        let mut src = s.open(rp.clone()).await?;
        let mut dst = if have > 0 {
            src.seek(std::io::SeekFrom::Start(have)).await?;
            p.add(have, &rp)?;
            tokio::fs::OpenOptions::new().append(true).open(&part).await?
        } else {
            tokio::fs::File::create(&part).await?
        };
        let r: Result<(), TErr> = async {
            loop {
                let n = src.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).await?;
                p.add(n as u64, &rp)?;
            }
            dst.flush().await?;
            Ok(())
        }
        .await;
        drop(dst);
        match r {
            // dibatalkan pengguna: buang sisa; gagal (mis. koneksi putus): simpan untuk resume
            Err(TErr::Cancelled) => {
                let _ = tokio::fs::remove_file(&part).await;
                return Err(TErr::Cancelled);
            }
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        tokio::fs::rename(&part, &lp).await?;
    }
    p.emit("");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_join() {
        assert_eq!(join_remote("/", "a"), "/a");
        assert_eq!(join_remote("/home/u", "a"), "/home/u/a");
        assert_eq!(rel_remote("/x", Path::new("a/b")), "/x/a/b");
    }

    #[test]
    fn rejects_traversal_from_server() {
        let b = Path::new("dl");
        assert_eq!(safe_local_join(b, "a/b.txt"), Some(Path::new("dl").join("a").join("b.txt")));
        assert_eq!(safe_local_join(b, ""), Some(PathBuf::from("dl")));
        assert!(safe_local_join(b, "../evil").is_none());
        assert!(safe_local_join(b, "a/../../evil").is_none());
        assert!(safe_local_join(b, "C:/Windows").is_none());
        assert!(safe_local_join(b, "a\\..\\b").is_none());
    }
}
