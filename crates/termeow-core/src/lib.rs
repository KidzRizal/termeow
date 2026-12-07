//! termeow-core: sesi SSH (russh), terminal lokal (portable-pty), prompt.
//!
//! Dipakai dua cara (03-architecture.md bagian 3-4):
//! - sidecar desktop: binary `termeow-core` (stdio framed MessagePack)
//! - in-process (Android / fallback): [`run`] dengan [`termeow_proto::channel`]

pub mod charset;
pub mod crash;
mod ctx;
mod forward;
pub mod keys;
mod local;
mod sftp;
mod ssh;

pub use forward::socks5_handshake;
pub use sftp::{join_remote, safe_local_join};

pub use local::{available_shells, default_shell};

use ctx::Ctx;
use std::collections::HashMap;
use std::sync::Arc;
use termeow_proto::{Command, CoreSide, Event, LogLevel, PtySize, SessionId, Target};
use tokio::sync::mpsc;

/// Input untuk satu sesi yang berjalan.
#[derive(Debug)]
pub(crate) enum SessionInput {
    Write(Vec<u8>),
    Resize(PtySize),
    Exec { req_id: u64, command: String },
    Sftp { req_id: u64, op: termeow_proto::SftpOp },
    Close,
}

/// Loop utama core. Selesai saat `Shutdown` diterima atau host menutup channel.
pub async fn run(core: CoreSide) {
    let CoreSide { mut rx, tx } = core;
    let ctx = Arc::new(Ctx::new(tx));
    let mut sessions: HashMap<SessionId, mpsc::UnboundedSender<SessionInput>> = HashMap::new();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<SessionId>();

    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    Command::SessionOpen { session_id, target, size } => {
                        if sessions.contains_key(&session_id) {
                            ctx.log(Some(session_id), LogLevel::Warn, "session_id sudah dipakai");
                            continue;
                        }
                        let (itx, irx) = mpsc::unbounded_channel();
                        sessions.insert(session_id, itx);
                        let ctx2 = ctx.clone();
                        let done = done_tx.clone();
                        tokio::spawn(async move {
                            match target {
                                Target::Ssh(t) => ssh::run_session(ctx2.clone(), session_id, t, size, irx).await,
                                Target::Local(t) => local::run_session(ctx2.clone(), session_id, t, size, irx).await,
                                Target::Sftp(t) => sftp::run_session(ctx2.clone(), session_id, t, irx).await,
                                Target::Forward { ssh, rule } => forward::run_session(ctx2.clone(), session_id, ssh, rule, irx).await,
                                Target::Exec { ssh, command } => ssh::run_exec(ctx2.clone(), session_id, ssh, command, irx).await,
                            }
                            let _ = done.send(session_id);
                        });
                        ctx.emit(Event::SessionsCount { active: sessions.len() as u32 });
                    }
                    Command::PtyWrite { session_id, data } => send(&sessions, session_id, SessionInput::Write(data)),
                    Command::PtyResize { session_id, size } => send(&sessions, session_id, SessionInput::Resize(size)),
                    Command::SessionExec { session_id, req_id, command } => {
                        send(&sessions, session_id, SessionInput::Exec { req_id, command })
                    }
                    Command::Sftp { session_id, req_id, op } => send(&sessions, session_id, SessionInput::Sftp { req_id, op }),
                    Command::TransferCancel { transfer_id } => ctx.cancel_transfer(transfer_id),
                    Command::PromptAnswer { prompt_id, answer } => ctx.answer(prompt_id, answer),
                    Command::SessionClose { session_id } => {
                        send(&sessions, session_id, SessionInput::Close);
                        ctx.cancel_prompts_for(session_id);
                    }
                    Command::Shutdown => break,
                }
            }
            Some(sid) = done_rx.recv() => {
                sessions.remove(&sid);
                ctx.cancel_prompts_for(sid);
                ctx.emit(Event::SessionsCount { active: sessions.len() as u32 });
            }
        }
    }
    for (sid, s) in sessions.drain() {
        let _ = s.send(SessionInput::Close);
        ctx.cancel_prompts_for(sid);
    }
    // beri waktu sesi menutup diri dengan rapi
    let _ =
        tokio::time::timeout(std::time::Duration::from_millis(500), async { while done_rx.recv().await.is_some() {} })
            .await;
}

fn send(sessions: &HashMap<SessionId, mpsc::UnboundedSender<SessionInput>>, sid: SessionId, input: SessionInput) {
    if let Some(s) = sessions.get(&sid) {
        let _ = s.send(input);
    }
}

/// Spawn core in-process di runtime tokio saat ini. Mengembalikan sisi host.
pub fn spawn_in_process() -> termeow_proto::HostSide {
    let (host, core) = termeow_proto::channel();
    tokio::spawn(run(core));
    host
}
