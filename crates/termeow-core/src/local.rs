//! Terminal lokal: ConPTY (Windows) / openpty (Linux) via portable-pty.

use crate::ctx::Ctx;
use crate::SessionInput;
use portable_pty::{native_pty_system, CommandBuilder, PtySize as PPtySize};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use termeow_proto::{ErrorKind, Event, LocalTarget, PtySize, SessionId, SessionInfo};
use tokio::sync::mpsc;

/// Shell default OS.
pub fn default_shell() -> String {
    #[cfg(windows)]
    {
        for cand in ["pwsh.exe", "powershell.exe"] {
            if which(cand) {
                return cand.to_owned();
            }
        }
        std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".into())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/bin/sh".into())
    }
}

#[cfg(windows)]
fn which(exe: &str) -> bool {
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(exe).is_file())).unwrap_or(false)
}

fn psize(s: &PtySize) -> PPtySize {
    PPtySize { rows: s.rows.max(1), cols: s.cols.max(1), pixel_width: 0, pixel_height: 0 }
}

pub(crate) async fn run_session(
    ctx: Arc<Ctx>,
    sid: SessionId,
    target: LocalTarget,
    size: PtySize,
    mut input: mpsc::UnboundedReceiver<SessionInput>,
) {
    let shell = target.shell.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(default_shell);
    let pty = native_pty_system();
    let pair = match pty.openpty(psize(&size)) {
        Ok(p) => p,
        Err(e) => {
            ctx.emit(Event::SessionError {
                session_id: sid,
                kind: ErrorKind::Pty,
                message: format!("Gagal membuka PTY: {e}"),
            });
            return;
        }
    };
    let mut cmd = CommandBuilder::new(&shell);
    cmd.args(&target.args);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("TERM_PROGRAM", "Termeow");
    let cwd = target
        .cwd
        .clone()
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(Into::into));
    if let Some(c) = cwd.filter(|c| c.is_dir()) {
        cmd.cwd(c);
    }
    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(c) => c,
        Err(e) => {
            ctx.emit(Event::SessionError {
                session_id: sid,
                kind: ErrorKind::Pty,
                message: format!("Gagal menjalankan shell '{shell}': {e}"),
            });
            return;
        }
    };
    drop(pair.slave);
    let master = Arc::new(Mutex::new(Some(pair.master)));
    let reader = master.lock().unwrap().as_ref().unwrap().try_clone_reader();
    let writer = master.lock().unwrap().as_ref().unwrap().take_writer();
    let (mut reader, writer) = match (reader, writer) {
        (Ok(r), Ok(w)) => (r, Arc::new(Mutex::new(Some(w)))),
        _ => {
            let _ = child.kill();
            ctx.emit(Event::SessionError {
                session_id: sid,
                kind: ErrorKind::Pty,
                message: "PTY tidak bisa dibaca/ditulis".into(),
            });
            return;
        }
    };
    ctx.emit(Event::SessionReady {
        session_id: sid,
        info: SessionInfo { server_banner: Some(format!("local: {shell}")), kex: None, cipher: None },
    });

    let exit_status: Arc<Mutex<Option<i32>>> = Arc::new(Mutex::new(None));
    let exit_sent = Arc::new(AtomicBool::new(false));
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<()>();

    // Pembaca output (blocking) -> event.
    {
        let ctx = ctx.clone();
        let exit_status = exit_status.clone();
        let exit_sent = exit_sent.clone();
        let done_tx = done_tx.clone();
        std::thread::Builder::new()
            .name(format!("pty-read-{sid}"))
            .spawn(move || {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => ctx.emit(Event::PtyOutput { session_id: sid, data: buf[..n].to_vec() }),
                    }
                }
                // tunggu sebentar agar status exit tersedia
                for _ in 0..20 {
                    if exit_status.lock().unwrap().is_some() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                if !exit_sent.swap(true, Ordering::SeqCst) {
                    let status = *exit_status.lock().unwrap();
                    ctx.emit(Event::SessionExit {
                        session_id: sid,
                        status,
                        reason: "shell selesai".into(),
                        lost: false,
                    });
                }
                let _ = done_tx.send(());
            })
            .ok();
    }

    // Penunggu proses anak. Di Windows ConPTY, reader baru EOF setelah master ditutup.
    let killer = child.clone_killer();
    {
        let master = master.clone();
        let writer = writer.clone();
        let exit_status = exit_status.clone();
        let exit_sent = exit_sent.clone();
        let ctx = ctx.clone();
        let done_tx = done_tx.clone();
        std::thread::Builder::new()
            .name(format!("pty-wait-{sid}"))
            .spawn(move || {
                let st = child.wait().ok().map(|s| s.exit_code() as i32);
                *exit_status.lock().unwrap() = st;
                std::thread::sleep(std::time::Duration::from_millis(150));
                writer.lock().unwrap().take();
                master.lock().unwrap().take();
                std::thread::sleep(std::time::Duration::from_secs(2));
                if !exit_sent.swap(true, Ordering::SeqCst) {
                    ctx.emit(Event::SessionExit {
                        session_id: sid,
                        status: st,
                        reason: "shell selesai".into(),
                        lost: false,
                    });
                }
                let _ = done_tx.send(());
            })
            .ok();
    }
    drop(done_tx);
    let mut killer = killer;

    loop {
        tokio::select! {
            msg = input.recv() => match msg {
                Some(SessionInput::Write(d)) => {
                    let w = writer.clone();
                    // tulis di thread blocking agar runtime tidak tertahan
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some(w) = w.lock().unwrap().as_mut() {
                            let _ = w.write_all(&d);
                            let _ = w.flush();
                        }
                    }).await;
                }
                Some(SessionInput::Resize(s)) => {
                    if let Some(m) = master.lock().unwrap().as_ref() {
                        let _ = m.resize(psize(&s));
                    }
                }
                Some(SessionInput::Exec { req_id, .. }) => {
                    ctx.emit(Event::ExecResult { session_id: sid, req_id, exit_code: None, stdout: vec![], stderr: b"exec tidak didukung untuk terminal lokal".to_vec() });
                }
                Some(SessionInput::Sftp { .. }) => {}
                Some(SessionInput::Close) | None => {
                    let _ = killer.kill();
                    writer.lock().unwrap().take();
                    master.lock().unwrap().take();
                    if !exit_sent.swap(true, Ordering::SeqCst) {
                        ctx.emit(Event::SessionExit { session_id: sid, status: None, reason: "ditutup".into(), lost: false });
                    }
                    return;
                }
            },
            _ = done_rx.recv() => return,
        }
    }
}
