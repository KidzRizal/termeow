//! Session supervisor: menjalankan `termeow-core` sebagai sidecar (stdio framed)
//! atau in-process (fallback), lalu meneruskan event ke UI.
//!
//! Output PTY di-batch tiap 16 ms per sesi dan dikirim sebagai base64.

use crate::commands::AppState;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use termeow_proto::codec::{read_frame, write_frame};
use termeow_proto::{Command, Event, SessionId};
use tokio::sync::mpsc;

const FLUSH_EVERY: Duration = Duration::from_millis(16);

#[derive(Clone, serde::Serialize)]
struct OutputPayload {
    sid: SessionId,
    data: String,
}

#[derive(Clone, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum UiEvent {
    Ready { sid: SessionId, banner: Option<String> },
    Error { sid: SessionId, kind: termeow_proto::ErrorKind, message: String },
    Exit { sid: SessionId, status: Option<i32>, reason: String, lost: bool },
    Prompt { sid: SessionId, prompt_id: u64, prompt: termeow_proto::Prompt },
    HostKeySaved { sid: SessionId, host: String, port: u16, fingerprint: String },
}

pub fn start(app: AppHandle, state: Arc<AppState>) {
    tauri::async_runtime::spawn(async move {
        loop {
            let (tx, rx, mode) = spawn_core().await;
            state.set_core(tx, mode.clone());
            tracing::info!("termeow-core aktif (mode: {mode})");
            pump(&app, &state, rx).await;
            // core berhenti: semua sesi dianggap putus, lalu jalankan ulang.
            for sid in state.drain_sessions() {
                let _ = app.emit(
                    "session-event",
                    UiEvent::Exit { sid, status: None, reason: "core berhenti tak terduga".into(), lost: true },
                );
            }
            tracing::warn!("termeow-core berhenti; menjalankan ulang");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
}

/// Lokasi sidecar: di samping exe aplikasi (bundle Tauri & target/<profile>).
/// Folder crash report untuk sidecar (diset saat start).
pub(crate) static CRASH_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn sidecar_path() -> Option<std::path::PathBuf> {
    if std::env::var_os("TERMEOW_IN_PROCESS").is_some() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let name = if cfg!(windows) { "termeow-core.exe" } else { "termeow-core" };
    let p = dir.join(name);
    p.is_file().then_some(p)
}

async fn spawn_core() -> (mpsc::UnboundedSender<Command>, mpsc::UnboundedReceiver<Event>, String) {
    if let Some(path) = sidecar_path() {
        match spawn_sidecar(&path) {
            Ok(r) => return (r.0, r.1, format!("sidecar ({})", path.display())),
            Err(e) => tracing::warn!("gagal menjalankan sidecar {}: {e}; pakai in-process", path.display()),
        }
    }
    let host = termeow_core::spawn_in_process();
    (host.tx, host.rx, "in-process".into())
}

fn spawn_sidecar(
    path: &std::path::Path,
) -> std::io::Result<(mpsc::UnboundedSender<Command>, mpsc::UnboundedReceiver<Event>)> {
    let mut cmd = tokio::process::Command::new(path);
    if let Some(dir) = CRASH_DIR.get() {
        cmd.env(termeow_core::crash::CRASH_DIR_ENV, dir);
    }
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().expect("stdin piped");
    let mut stdout = child.stdout.take().expect("stdout piped");
    let (ctx, mut crx) = mpsc::unbounded_channel::<Command>();
    let (etx, erx) = mpsc::unbounded_channel::<Event>();
    tokio::spawn(async move {
        while let Some(c) = crx.recv().await {
            if write_frame(&mut stdin, &c).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Ok(Some(e)) = read_frame::<_, Event>(&mut stdout).await {
            if etx.send(e).is_err() {
                break;
            }
        }
        let _ = child.kill().await;
    });
    Ok((ctx, erx))
}

async fn pump(app: &AppHandle, state: &Arc<AppState>, mut rx: mpsc::UnboundedReceiver<Event>) {
    let mut pending: HashMap<SessionId, Vec<u8>> = HashMap::new();
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let Some(ev) = ev else { flush(app, &mut pending); return };
                match ev {
                    Event::PtyOutput { session_id, data } => {
                        let buf = pending.entry(session_id).or_default();
                        buf.extend_from_slice(&data);
                        if buf.len() > 256 * 1024 { flush(app, &mut pending); }
                    }
                    other => {
                        // jaga urutan: output sebelum event status
                        flush(app, &mut pending);
                        handle_event(app, state, other);
                    }
                }
            }
            _ = tick.tick() => flush(app, &mut pending),
        }
    }
}

fn flush(app: &AppHandle, pending: &mut HashMap<SessionId, Vec<u8>>) {
    for (sid, data) in pending.drain() {
        if !data.is_empty() {
            let _ = app.emit("term-output", OutputPayload { sid, data: b64(&data) });
        }
    }
}

fn handle_event(app: &AppHandle, state: &Arc<AppState>, ev: Event) {
    let ui = match ev {
        Event::SessionReady { session_id, info } => {
            Some(UiEvent::Ready { sid: session_id, banner: info.server_banner })
        }
        Event::SessionError { session_id, kind, message } => {
            state.remove_session(session_id);
            Some(UiEvent::Error { sid: session_id, kind, message })
        }
        Event::SessionExit { session_id, status, reason, lost } => {
            state.remove_session(session_id);
            Some(UiEvent::Exit { sid: session_id, status, reason, lost })
        }
        Event::Prompt { session_id, prompt_id, prompt } => Some(UiEvent::Prompt { sid: session_id, prompt_id, prompt }),
        Event::HostKeyAccepted { session_id, host, port, key_type, fingerprint_sha256, public_key } => {
            match state.trust_host_key(&host, port, &key_type, &public_key, &fingerprint_sha256) {
                Ok(()) => Some(UiEvent::HostKeySaved { sid: session_id, host, port, fingerprint: fingerprint_sha256 }),
                Err(e) => {
                    tracing::warn!("gagal menyimpan host key: {e}");
                    None
                }
            }
        }
        Event::ExecResult { session_id, exit_code, stdout, stderr, .. } => {
            let _ = app.emit(
                "exec-result",
                serde_json::json!({
                    "sid": session_id,
                    "exit_code": exit_code,
                    "stdout": String::from_utf8_lossy(&stdout),
                    "stderr": String::from_utf8_lossy(&stderr),
                }),
            );
            None
        }
        Event::SessionsCount { active } => {
            let _ = app.emit("sessions-count", active);
            None
        }
        Event::Log { level, message, .. } => {
            tracing::debug!(?level, "core: {message}");
            None
        }
        Event::PtyOutput { .. } => None,
        Event::SftpResult { session_id, req_id, reply } => {
            let _ = app.emit("sftp-result", serde_json::json!({ "sid": session_id, "req_id": req_id, "reply": reply }));
            None
        }
        Event::TransferProgress { transfer_id, done, total, current } => {
            let _ = app.emit(
                "transfer-progress",
                serde_json::json!({ "id": transfer_id, "done": done, "total": total, "current": current }),
            );
            None
        }
        Event::TransferDone { transfer_id, error, cancelled } => {
            let _ = app.emit(
                "transfer-done",
                serde_json::json!({ "id": transfer_id, "error": error, "cancelled": cancelled }),
            );
            None
        }
        Event::ForwardListening { session_id, bound_port } => {
            let _ = app.emit("forward-event", serde_json::json!({ "sid": session_id, "bound_port": bound_port }));
            None
        }
        Event::ForwardConnections { session_id, active } => {
            let _ = app.emit("forward-event", serde_json::json!({ "sid": session_id, "active": active }));
            None
        }
    };
    if let Some(u) = ui {
        let _ = app.emit("session-event", u);
    }
}

/// Base64 standar (tanpa dependensi tambahan).
pub fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn b64_vectors() {
        // RFC 4648 test vectors
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(super::b64(i.as_bytes()), o);
        }
    }
}
