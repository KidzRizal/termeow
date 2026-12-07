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

/// Shell yang terpasang di sistem (untuk pilihan di UI). Linux: /etc/shells.
pub fn available_shells() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    #[cfg(windows)]
    {
        for cand in ["pwsh.exe", "powershell.exe", "cmd.exe"] {
            if which(cand) {
                out.push(cand.to_owned());
            }
        }
    }
    #[cfg(not(windows))]
    {
        const SKIP: [&str; 5] = ["rbash", "git-shell", "nologin", "systemd-home-fallback-shell", "false"];
        let mut seen = std::collections::HashSet::new();
        let list = std::fs::read_to_string("/etc/shells").unwrap_or_default();
        for line in list.lines().map(str::trim).filter(|l| l.starts_with('/')) {
            let p = std::path::Path::new(line);
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if SKIP.contains(&name) || !p.is_file() {
                continue;
            }
            // /bin -> /usr/bin (symlink) dihitung sekali
            let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            if seen.insert(canon) {
                out.push(line.to_owned());
            }
        }
        // utamakan /usr/bin/x daripada /bin/x bila keduanya terdaftar
        out.sort_by_key(|s| (!s.starts_with("/usr/"), s.clone()));
        let def = default_shell();
        if !out.iter().any(|s| same_file(s, &def)) {
            out.insert(0, def);
        }
    }
    out
}

#[cfg(not(windows))]
fn same_file(a: &str, b: &str) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Path absolut shell (cari di PATH bila hanya nama), untuk env `SHELL`.
#[cfg(not(windows))]
fn resolve_shell(shell: &str) -> Option<String> {
    if shell.contains('/') {
        return Some(shell.to_owned());
    }
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p).map(|d| d.join(shell)).find(|f| f.is_file()).map(|f| f.display().to_string())
    })
}

#[cfg(windows)]
fn which(exe: &str) -> bool {
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(exe).is_file())).unwrap_or(false)
}

const TERM_ENV: [(&str, &str); 3] =
    [("TERM", "xterm-256color"), ("COLORTERM", "truecolor"), ("TERM_PROGRAM", "Termeow")];

/// Berjalan di dalam sandbox Flatpak?
fn in_flatpak() -> bool {
    cfg!(target_os = "linux") && std::path::Path::new("/.flatpak-info").exists()
}

/// Shell login pengguna di host (Flatpak): baca dari passwd host, fallback bash.
const HOST_LOGIN_SHELL: &str = r#"s="$(getent passwd "$(id -un)" | cut -d: -f7)"; exec "${s:-/bin/bash}" -l"#;

/// Perintah shell lokal. `shell` = None berarti shell default.
/// Di Flatpak shell dijalankan di host lewat `flatpak-spawn --host` (izin
/// `--talk-name=org.freedesktop.Flatpak`), seperti terminal Flatpak lain; tanpa itu
/// pengguna hanya mendapat shell sandbox tanpa tool sistemnya.
fn shell_command(shell: Option<&str>, args: &[String], cwd: Option<&std::path::Path>, flatpak: bool) -> CommandBuilder {
    if flatpak {
        let mut cmd = CommandBuilder::new("flatpak-spawn");
        cmd.args(["--host", "--watch-bus"]);
        if let Some(c) = cwd {
            cmd.arg(format!("--directory={}", c.display()));
        }
        for (k, v) in TERM_ENV {
            cmd.arg(format!("--env={k}={v}"));
        }
        match shell {
            Some(sh) => {
                cmd.arg(sh);
                cmd.args(args);
            }
            None => cmd.args(["sh", "-c", HOST_LOGIN_SHELL]),
        }
        return cmd;
    }
    let shell = shell.map(str::to_owned).unwrap_or_else(default_shell);
    let mut cmd = CommandBuilder::new(&shell);
    cmd.args(args);
    for (k, v) in TERM_ENV {
        cmd.env(k, v);
    }
    #[cfg(not(windows))]
    {
        // program di dalam shell (fetch, editor, tmux) membaca $SHELL: samakan dengan shell yang dipakai
        if let Some(p) = resolve_shell(&shell) {
            cmd.env("SHELL", p);
        }
        // app desktop kadang tanpa locale -> prompt/ikon Unicode rusak
        let utf8 = ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
            .map(|v| v.to_ascii_lowercase().replace('-', "").contains("utf8"))
            .unwrap_or(false);
        if !utf8 {
            cmd.env("LANG", "C.UTF-8");
        }
    }
    if let Some(c) = cwd {
        cmd.cwd(c);
    }
    cmd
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
    let explicit = target.shell.clone().filter(|s| !s.trim().is_empty());
    let flatpak = in_flatpak();
    let shell = match (&explicit, flatpak) {
        (Some(s), _) => s.clone(),
        (None, true) => "shell login host".to_owned(),
        (None, false) => default_shell(),
    };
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
    let cwd = target
        .cwd
        .clone()
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(Into::into))
        .filter(|c| c.is_dir());
    let cmd = shell_command(explicit.as_deref(), &target.args, cwd.as_deref(), flatpak);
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

#[cfg(test)]
mod shell_tests {
    use super::*;

    fn argv(c: &CommandBuilder) -> Vec<String> {
        c.get_argv().iter().map(|a| a.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn flatpak_runs_host_shell() {
        let d = std::env::temp_dir();
        let c = shell_command(None, &[], Some(&d), true);
        let v = argv(&c);
        assert_eq!(&v[..3], ["flatpak-spawn", "--host", "--watch-bus"]);
        assert!(v.contains(&format!("--directory={}", d.display())));
        assert!(v.contains(&"--env=TERM=xterm-256color".to_string()));
        assert_eq!(&v[v.len() - 3..v.len() - 1], ["sh", "-c"]);

        let c = shell_command(Some("/usr/bin/zsh"), &["-i".into()], None, true);
        let v = argv(&c);
        assert_eq!(&v[v.len() - 2..], ["/usr/bin/zsh", "-i"]);
        assert!(!v.iter().any(|a| a.starts_with("--directory")));
    }

    #[test]
    fn native_runs_shell_directly() {
        let c = shell_command(Some("myshell"), &["-x".into()], None, false);
        assert_eq!(argv(&c), ["myshell", "-x"]);
        assert_eq!(c.get_env("TERM").map(|v| v.to_string_lossy().into_owned()).as_deref(), Some("xterm-256color"));
    }

    #[cfg(not(windows))]
    #[test]
    fn native_sets_shell_env() {
        let c = shell_command(Some("/usr/bin/fish"), &[], None, false);
        assert_eq!(c.get_env("SHELL").map(|v| v.to_string_lossy().into_owned()).as_deref(), Some("/usr/bin/fish"));
        let c = shell_command(Some("sh"), &[], None, false);
        assert!(c.get_env("SHELL").map(|v| v.to_string_lossy().ends_with("/sh")).unwrap_or(false));
    }

    #[cfg(not(windows))]
    #[test]
    fn shells_listed_and_unique() {
        let s = available_shells();
        assert!(!s.is_empty());
        let mut c: Vec<_> = s.iter().map(|x| std::fs::canonicalize(x).unwrap_or_else(|_| x.into())).collect();
        c.sort();
        c.dedup();
        assert_eq!(c.len(), s.len());
    }
}
