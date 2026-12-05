//! E2E: core vs server SSH in-process (russh server) di 127.0.0.1.
//! Menguji host key unknown/accept/changed, auth password, keyboard-interactive,
//! shell echo, resize, exec, auth gagal, dan terminal lokal.

#[path = "support/fs_sftp.rs"]
mod fs_sftp;

use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;
use termeow_proto::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const USER: &str = "meow";
const PASS: &str = "purr-purr-123";
const OTP: &str = "424242";

/// Folder root SFTP server uji (set per test; default: temp dir proses).
static SFTP_ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
fn sftp_root() -> std::path::PathBuf {
    SFTP_ROOT
        .get_or_init(|| {
            let d = std::env::temp_dir().join(format!("termeow-e2e-sftp-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        })
        .clone()
}

#[derive(Clone, Default)]
struct Srv {
    channels: Arc<std::sync::Mutex<std::collections::HashMap<ChannelId, Channel<Msg>>>>,
    env: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    /// hanya channel shell yang di-echo; channel sftp/direct-tcpip berupa stream
    shells: Arc<std::sync::Mutex<std::collections::HashSet<ChannelId>>>,
}

impl server::Handler for Srv {
    type Error = russh::Error;

    async fn env_request(
        &mut self,
        channel: ChannelId,
        k: &str,
        v: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.env.lock().unwrap().push((k.into(), v.into()));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let ch = self.channels.lock().unwrap().remove(&channel);
        match (name, ch) {
            ("sftp", Some(ch)) => {
                session.channel_success(channel)?;
                let fs = fs_sftp::FsSftp::new(sftp_root(), Default::default());
                tokio::spawn(russh_sftp::server::run(ch.into_stream(), fs));
            }
            _ => session.channel_failure(channel)?,
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _oa: &str,
        _op: u32,
        reply: server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        match tokio::net::TcpStream::connect((host, port as u16)).await {
            Ok(mut sock) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut st = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut st, &mut sock).await;
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let l = TcpListener::bind((address, *port as u16)).await?;
        let bound = l.local_addr()?.port() as u32;
        *port = bound;
        let h = session.handle();
        let addr = address.to_string();
        tokio::spawn(async move {
            while let Ok((mut sock, peer)) = l.accept().await {
                let h = h.clone();
                let addr = addr.clone();
                tokio::spawn(async move {
                    if let Ok(ch) =
                        h.channel_open_forwarded_tcpip(addr, bound, peer.ip().to_string(), peer.port() as u32).await
                    {
                        let mut st = ch.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut st, &mut sock).await;
                    }
                });
            }
        });
        Ok(true)
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == USER && password == PASS {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject { proceed_with_methods: None, partial_success: false })
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _sub: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != "otpuser" {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: false,
            });
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("2FA"),
                instructions: Cow::Borrowed("Masukkan kode"),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Kode OTP: "), false)]),
            }),
            Some(r) => {
                let answers: Vec<Vec<u8>> = r.map(|b| b.to_vec()).collect();
                if answers.len() == 1 && answers[0] == OTP.as_bytes() {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().unwrap().insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _m: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.data(channel, format!("PTY {term} {cols}x{rows}\r\n").into_bytes());
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        self.shells.lock().unwrap().insert(channel);
        let env: Vec<String> = self.env.lock().unwrap().iter().map(|(k, v)| format!("{k}={v}")).collect();
        if !env.is_empty() {
            let _ = session.data(channel, format!("ENV {}\r\n", env.join(" ")).into_bytes());
        }
        let _ = session.data(channel, &b"meow$ "[..]);
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.data(channel, format!("RESIZE {cols}x{rows}\r\n").into_bytes());
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let _ = session.data(channel, format!("ran:{}", String::from_utf8_lossy(data)).into_bytes());
        session.exit_status_request(channel, 7)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if !self.shells.lock().unwrap().contains(&channel) {
            return Ok(());
        }
        if data == b"exit\r" {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        // echo byte mentah (tanpa interpretasi UTF-8) agar uji charset melihat byte asli
        let mut out = b"echo:".to_vec();
        out.extend_from_slice(data);
        let _ = session.data(channel, out);
        Ok(())
    }
}

/// Server satu-koneksi-per-accept di port acak. Mengembalikan (port, fingerprint).
async fn start_server(key: PrivateKey) -> (u16, String) {
    let fp = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let config = Arc::new(server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { break };
            let cfg = config.clone();
            tokio::spawn(async move {
                if let Ok(s) = server::run_stream(cfg, sock, Srv::default()).await {
                    let _ = s.await;
                }
            });
        }
    });
    (port, fp)
}

/// Proxy TCP di depan server; mengirim `true` ke watch memutus semua koneksi
/// secara paksa (simulasi jaringan hilang, tanpa SSH disconnect).
async fn start_server_killable(key: PrivateKey) -> (u16, String, tokio::sync::watch::Sender<bool>) {
    let (up, fp) = start_server(key).await;
    let (kill_tx, kill_rx) = tokio::sync::watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut a, _)) = listener.accept().await else { break };
            let mut kill = kill_rx.clone();
            tokio::spawn(async move {
                let Ok(mut b) = tokio::net::TcpStream::connect(("127.0.0.1", up)).await else { return };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                    _ = kill.wait_for(|k| *k) => {}
                }
                // drop a & b: koneksi tertutup tanpa pesan SSH
            });
        }
    });
    (port, fp, kill_tx)
}

fn host_key() -> PrivateKey {
    PrivateKey::random(&mut rand10::rng(), Algorithm::Ed25519).unwrap()
}

fn target(port: u16, user: &str, auth: Vec<Auth2>, known: Vec<KnownHostEntry>) -> Target {
    Target::Ssh(SshTarget {
        address: "127.0.0.1".into(),
        port,
        username: user.into(),
        auth: auth.into_iter().map(|a| a.0).collect(),
        known_keys: known,
        keepalive_secs: Some(30),
        connect_timeout_secs: 5,
        env: vec![],
        jump: vec![],
        charset: None,
    })
}
struct Auth2(termeow_proto::Auth);
fn pw(p: &str) -> Auth2 {
    Auth2(termeow_proto::Auth::Password(WireSecret::text(p)))
}

struct Client {
    host: HostSide,
}

impl Client {
    fn new() -> Self {
        Self { host: termeow_core::spawn_in_process() }
    }
    fn send(&self, c: Command) {
        self.host.tx.send(c).unwrap();
    }
    /// Tunggu event yang memenuhi predikat (event lain dicatat).
    async fn until<F: FnMut(&Event) -> bool>(&mut self, mut f: F, seen: &mut Vec<Event>) -> Event {
        let r = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let e = self.host.rx.recv().await.expect("core berhenti");
                if f(&e) {
                    return e;
                }
                seen.push(e);
            }
        })
        .await;
        match r {
            Ok(e) => e,
            Err(_) => panic!("timeout menunggu event; terlihat: {seen:#?}"),
        }
    }
    async fn output_contains(&mut self, sid: SessionId, needle: &str) {
        let mut acc = String::new();
        let mut seen = vec![];
        let n = needle.to_owned();
        self.until(
            |e| {
                if let Event::PtyOutput { session_id, data } = e {
                    if *session_id == sid {
                        acc.push_str(&String::from_utf8_lossy(data));
                    }
                }
                acc.contains(&n)
            },
            &mut seen,
        )
        .await;
    }
}

fn size() -> PtySize {
    PtySize { cols: 100, rows: 30 }
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_unknown_hostkey_accept_password_shell_exec() {
    let (port, fp) = start_server(host_key()).await;
    let mut c = Client::new();
    c.send(Command::SessionOpen { session_id: 1, target: target(port, USER, vec![pw(PASS)], vec![]), size: size() });
    let mut seen = vec![];
    let ev = c.until(|e| matches!(e, Event::Prompt { .. }), &mut seen).await;
    let Event::Prompt { prompt_id, prompt: Prompt::HostKey { fingerprint_sha256, status, key_type, .. }, .. } = ev
    else {
        panic!("bukan host key prompt: {ev:?}")
    };
    assert_eq!(status, HostKeyStatus::Unknown);
    assert_eq!(fingerprint_sha256, fp);
    assert_eq!(key_type, "ssh-ed25519");
    c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::AcceptSave });
    let acc = c.until(|e| matches!(e, Event::HostKeyAccepted { .. }), &mut seen).await;
    let Event::HostKeyAccepted { public_key, .. } = acc else { unreachable!() };
    assert!(public_key.starts_with("ssh-ed25519 "));
    c.until(|e| matches!(e, Event::SessionReady { session_id: 1, .. }), &mut seen).await;
    c.output_contains(1, "PTY xterm-256color 100x30").await;
    c.output_contains(1, "meow$ ").await;

    c.send(Command::PtyWrite { session_id: 1, data: b"ls\r".to_vec() });
    c.output_contains(1, "echo:ls").await;
    c.send(Command::PtyResize { session_id: 1, size: PtySize { cols: 120, rows: 40 } });
    c.output_contains(1, "RESIZE 120x40").await;

    c.send(Command::SessionExec { session_id: 1, req_id: 9, command: "uname -a".into() });
    let ev = c.until(|e| matches!(e, Event::ExecResult { .. }), &mut seen).await;
    let Event::ExecResult { req_id, exit_code, stdout, .. } = ev else { unreachable!() };
    assert_eq!((req_id, exit_code), (9, Some(7)));
    assert_eq!(String::from_utf8_lossy(&stdout), "ran:uname -a");

    c.send(Command::PtyWrite { session_id: 1, data: b"exit\r".to_vec() });
    let ev = c.until(|e| matches!(e, Event::SessionExit { session_id: 1, .. }), &mut seen).await;
    let Event::SessionExit { status, lost, .. } = ev else { unreachable!() };
    assert_eq!(status, Some(0));
    assert!(!lost, "exit normal bukan koneksi hilang");
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_known_key_skips_prompt_and_changed_key_blocks() {
    let key = host_key();
    let (port, fp) = start_server(key).await;
    let known = vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: fp.clone() }];
    let mut c = Client::new();
    c.send(Command::SessionOpen { session_id: 1, target: target(port, USER, vec![pw(PASS)], known), size: size() });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { .. } | Event::Prompt { .. }), &mut seen)
        .await
        .clone()
        .eq(&Event::SessionReady { session_id: 1, info: SessionInfo { server_banner: None, kex: None, cipher: None } })
        .then_some(())
        .expect("seharusnya langsung siap tanpa prompt");

    // Kunci lama berbeda (tipe sama) -> CHANGED -> user cancel -> diblokir
    let stale = vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: "SHA256:old".into() }];
    c.send(Command::SessionOpen { session_id: 2, target: target(port, USER, vec![pw(PASS)], stale), size: size() });
    let ev = c.until(|e| matches!(e, Event::Prompt { session_id: 2, .. }), &mut seen).await;
    let Event::Prompt { prompt_id, prompt: Prompt::HostKey { status, old_fingerprints, .. }, .. } = ev else {
        panic!()
    };
    assert_eq!(status, HostKeyStatus::Changed);
    assert_eq!(old_fingerprints, vec!["SHA256:old".to_string()]);
    c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::Cancel });
    let ev = c.until(|e| matches!(e, Event::SessionError { session_id: 2, .. }), &mut seen).await;
    let Event::SessionError { kind, .. } = ev else { unreachable!() };
    assert_eq!(kind, ErrorKind::HostKeyChanged);
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_wrong_password_then_prompt_and_auth_failure() {
    let (port, fp) = start_server(host_key()).await;
    let known = vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: fp }];
    let mut c = Client::new();
    // password tersimpan salah -> prompt password -> jawab benar -> siap
    c.send(Command::SessionOpen {
        session_id: 1,
        target: target(port, USER, vec![pw("salah")], known.clone()),
        size: size(),
    });
    let mut seen = vec![];
    let ev = c.until(|e| matches!(e, Event::Prompt { prompt: Prompt::Password { .. }, .. }), &mut seen).await;
    let Event::Prompt { prompt_id, .. } = ev else { unreachable!() };
    c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::Text(vec![WireSecret::text(PASS)]) });
    c.until(|e| matches!(e, Event::SessionReady { session_id: 1, .. }), &mut seen).await;

    // user cancel prompt -> Cancelled
    c.send(Command::SessionOpen { session_id: 2, target: target(port, USER, vec![], known.clone()), size: size() });
    let ev =
        c.until(|e| matches!(e, Event::Prompt { session_id: 2, prompt: Prompt::Password { .. }, .. }), &mut seen).await;
    let Event::Prompt { prompt_id, .. } = ev else { unreachable!() };
    c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::Cancel });
    let ev = c.until(|e| matches!(e, Event::SessionError { session_id: 2, .. }), &mut seen).await;
    assert!(matches!(ev, Event::SessionError { kind: ErrorKind::Cancelled, .. }));

    // 3x password salah -> AuthFailed dengan daftar metode
    c.send(Command::SessionOpen { session_id: 3, target: target(port, USER, vec![], known), size: size() });
    // Jawab setiap prompt dengan password salah sampai core menyerah
    // (server bisa memutus lebih awal karena batas percobaan auth).
    let ev = loop {
        let ev = c
            .until(
                |e| matches!(e, Event::Prompt { session_id: 3, .. } | Event::SessionError { session_id: 3, .. }),
                &mut seen,
            )
            .await;
        match ev {
            Event::Prompt { prompt_id, .. } => {
                c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::Text(vec![WireSecret::text("nope")]) })
            }
            other => break other,
        }
    };
    let Event::SessionError { kind, message, .. } = ev else { unreachable!() };
    assert_eq!(kind, ErrorKind::AuthFailed);
    assert!(message.contains("password"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_keyboard_interactive_otp() {
    let (port, fp) = start_server(host_key()).await;
    let known = vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: fp }];
    let mut c = Client::new();
    c.send(Command::SessionOpen { session_id: 1, target: target(port, "otpuser", vec![], known), size: size() });
    let mut seen = vec![];
    let ev = c.until(|e| matches!(e, Event::Prompt { .. }), &mut seen).await;
    let Event::Prompt { prompt_id, prompt: Prompt::KeyboardInteractive { prompts, instructions, .. }, .. } = ev else {
        panic!("{ev:?}")
    };
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].text, "Kode OTP: ");
    assert_eq!(instructions, "Masukkan kode");
    c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::Text(vec![WireSecret::text(OTP)]) });
    c.until(|e| matches!(e, Event::SessionReady { session_id: 1, .. }), &mut seen).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_connection_errors() {
    let mut c = Client::new();
    let mut seen = vec![];
    // port tertutup -> Refused
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    c.send(Command::SessionOpen { session_id: 1, target: target(port, USER, vec![], vec![]), size: size() });
    let ev = c.until(|e| matches!(e, Event::SessionError { .. }), &mut seen).await;
    assert!(matches!(ev, Event::SessionError { kind: ErrorKind::Refused, .. }), "{ev:?}");
    // DNS gagal
    let t = Target::Ssh(SshTarget {
        address: "host-tidak-ada.invalid".into(),
        port: 22,
        username: USER.into(),
        auth: vec![],
        known_keys: vec![],
        keepalive_secs: None,
        connect_timeout_secs: 5,
        env: vec![],
        jump: vec![],
        charset: None,
    });
    c.send(Command::SessionOpen { session_id: 2, target: t, size: size() });
    let ev = c.until(|e| matches!(e, Event::SessionError { session_id: 2, .. }), &mut seen).await;
    assert!(matches!(ev, Event::SessionError { kind: ErrorKind::Dns, .. }), "{ev:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn local_terminal_runs_command() {
    let mut c = Client::new();
    let (shell, args): (&str, Vec<String>) = if cfg!(windows) { ("cmd.exe", vec![]) } else { ("/bin/sh", vec![]) };
    c.send(Command::SessionOpen {
        session_id: 5,
        target: Target::Local(LocalTarget { shell: Some(shell.into()), args, cwd: None }),
        size: size(),
    });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { session_id: 5, .. }), &mut seen).await;
    if cfg!(windows) {
        // ConPTY meminta posisi kursor (DSR) dan menunggu balasan; xterm.js membalas otomatis.
        c.output_contains(5, "\x1b[6n").await;
        c.send(Command::PtyWrite { session_id: 5, data: b"\x1b[1;1R".to_vec() });
    }
    c.send(Command::PtyWrite { session_id: 5, data: b"echo meow-%OS%-$((40+2))\r".to_vec() });
    c.output_contains(5, "meow-").await;
    c.send(Command::PtyWrite { session_id: 5, data: b"exit\r".to_vec() });
    c.until(|e| matches!(e, Event::SessionExit { session_id: 5, .. }), &mut seen).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_connection_drop_reports_lost() {
    let (port, fp, kill) = start_server_killable(host_key()).await;
    let known = vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: fp }];
    let mut c = Client::new();
    c.send(Command::SessionOpen { session_id: 1, target: target(port, USER, vec![pw(PASS)], known), size: size() });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { session_id: 1, .. }), &mut seen).await;
    c.output_contains(1, "meow$ ").await;
    kill.send(true).unwrap();
    let ev = c.until(|e| matches!(e, Event::SessionExit { session_id: 1, .. }), &mut seen).await;
    let Event::SessionExit { lost, status, .. } = ev else { unreachable!() };
    assert!(lost, "koneksi diputus paksa harus dilaporkan lost");
    assert_eq!(status, None);

    // close oleh user -> bukan lost
    let (port, fp) = start_server(host_key()).await;
    let known = vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: fp }];
    c.send(Command::SessionOpen { session_id: 2, target: target(port, USER, vec![pw(PASS)], known), size: size() });
    c.until(|e| matches!(e, Event::SessionReady { session_id: 2, .. }), &mut seen).await;
    c.send(Command::SessionClose { session_id: 2 });
    let ev = c.until(|e| matches!(e, Event::SessionExit { session_id: 2, .. }), &mut seen).await;
    assert!(matches!(ev, Event::SessionExit { lost: false, .. }), "{ev:?}");
}

fn ssh(port: u16, fp: &str) -> SshTarget {
    let Target::Ssh(t) = target(
        port,
        USER,
        vec![pw(PASS)],
        vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: fp.into() }],
    ) else {
        unreachable!()
    };
    t
}

impl Client {
    async fn sftp(&mut self, sid: SessionId, req_id: u64, op: SftpOp) -> SftpReply {
        self.send(Command::Sftp { session_id: sid, req_id, op });
        let mut seen = vec![];
        let ev = self.until(|e| matches!(e, Event::SftpResult { req_id: r, .. } if *r == req_id), &mut seen).await;
        let Event::SftpResult { reply, .. } = ev else { unreachable!() };
        reply
    }
}

fn names(r: &SftpReply) -> Vec<(String, FileKind)> {
    let SftpReply::Entries { entries, .. } = r else { panic!("bukan entries: {r:?}") };
    entries.iter().map(|e| (e.name.clone(), e.kind)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_browse_ops_and_recursive_transfer() {
    let (port, fp) = start_server(host_key()).await;
    let root = sftp_root();
    let mut c = Client::new();
    c.send(Command::SessionOpen { session_id: 1, target: Target::Sftp(ssh(port, &fp)), size: size() });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { session_id: 1, .. }), &mut seen).await;

    assert_eq!(c.sftp(1, 1, SftpOp::Realpath { path: ".".into() }).await, SftpReply::Path { path: "/".into() });
    assert_eq!(c.sftp(1, 2, SftpOp::Mkdir { path: "/proj".into() }).await, SftpReply::Done);

    // upload direktori lokal rekursif (termasuk subfolder dan file 3 MiB)
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("site");
    std::fs::create_dir_all(src.join("css")).unwrap();
    std::fs::write(src.join("index.html"), b"<h1>meow</h1>").unwrap();
    std::fs::write(src.join("css").join("a.css"), b"body{}").unwrap();
    let big: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    c.send(Command::Sftp {
        session_id: 1,
        req_id: 3,
        op: SftpOp::Upload {
            transfer_id: 77,
            local: src.display().to_string(),
            remote: "/proj/site".into(),
            resume: false,
        },
    });
    let mut progress = 0;
    let done = c
        .until(
            |e| {
                if let Event::TransferProgress { transfer_id: 77, done, total, .. } = e {
                    assert!(done <= total);
                    assert_eq!(*total, big.len() as u64 + 13 + 6);
                    progress += 1;
                }
                matches!(e, Event::TransferDone { transfer_id: 77, .. })
            },
            &mut seen,
        )
        .await;
    assert_eq!(done, Event::TransferDone { transfer_id: 77, error: None, cancelled: false });
    assert!(progress >= 1);
    assert_eq!(std::fs::read(root.join("proj/site/big.bin")).unwrap(), big);
    assert_eq!(std::fs::read(root.join("proj/site/css/a.css")).unwrap(), b"body{}");

    // listing: direktori dulu, lalu nama
    let l = c.sftp(1, 4, SftpOp::List { path: "/proj/site".into() }).await;
    assert_eq!(
        names(&l),
        vec![("css".into(), FileKind::Dir), ("big.bin".into(), FileKind::File), ("index.html".into(), FileKind::File)]
    );

    // rename, chmod, symlink
    assert_eq!(
        c.sftp(1, 5, SftpOp::Rename { from: "/proj/site/index.html".into(), to: "/proj/site/home.html".into() }).await,
        SftpReply::Done
    );
    assert_eq!(c.sftp(1, 6, SftpOp::Chmod { path: "/proj/site/home.html".into(), mode: 0o600 }).await, SftpReply::Done);
    let SftpReply::Entry { entry } = c.sftp(1, 7, SftpOp::Stat { path: "/proj/site/home.html".into() }).await else {
        panic!()
    };
    assert_eq!(entry.mode, Some(0o600));
    assert_eq!(
        c.sftp(1, 8, SftpOp::Symlink { target: "home.html".into(), link: "/proj/site/index".into() }).await,
        SftpReply::Done
    );
    let l = c.sftp(1, 9, SftpOp::List { path: "/proj/site".into() }).await;
    let SftpReply::Entries { entries, .. } = &l else { panic!() };
    let link = entries.iter().find(|e| e.name == "index").unwrap();
    assert_eq!((link.kind, link.link_target.as_deref()), (FileKind::Symlink, Some("home.html")));

    // download rekursif ke folder lokal
    let dl = tmp.path().join("dl");
    c.send(Command::Sftp {
        session_id: 1,
        req_id: 10,
        op: SftpOp::Download {
            transfer_id: 78,
            remote: "/proj/site".into(),
            local: dl.display().to_string(),
            resume: false,
        },
    });
    let done = c.until(|e| matches!(e, Event::TransferDone { transfer_id: 78, .. }), &mut seen).await;
    assert_eq!(done, Event::TransferDone { transfer_id: 78, error: None, cancelled: false });
    assert_eq!(std::fs::read(dl.join("big.bin")).unwrap(), big);
    assert_eq!(std::fs::read(dl.join("css").join("a.css")).unwrap(), b"body{}");
    assert!(dl.join("home.html").exists());
    assert!(!dl.join("index").exists(), "symlink remote tidak diikuti saat download");
    assert!(std::fs::read_dir(&dl).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".part")));

    // error jelas untuk path yang tidak ada
    let r = c.sftp(1, 11, SftpOp::List { path: "/nope".into() }).await;
    assert!(matches!(r, SftpReply::Error { code: Some(2), .. }), "{r:?}");

    // hapus rekursif (dengan symlink di dalamnya)
    assert_eq!(c.sftp(1, 12, SftpOp::Remove { path: "/proj".into(), recursive: true }).await, SftpReply::Done);
    assert!(!root.join("proj").exists());

    c.send(Command::SessionClose { session_id: 1 });
    let ev = c.until(|e| matches!(e, Event::SessionExit { session_id: 1, .. }), &mut seen).await;
    assert!(matches!(ev, Event::SessionExit { lost: false, .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_transfer_cancel_cleans_partial_file() {
    let (port, fp) = start_server(host_key()).await;
    let root = sftp_root();
    std::fs::create_dir_all(root.join("c")).unwrap();
    let big: Vec<u8> = vec![7u8; 40 * 1024 * 1024];
    std::fs::write(root.join("c/huge.bin"), &big).unwrap();
    let mut c = Client::new();
    c.send(Command::SessionOpen { session_id: 2, target: Target::Sftp(ssh(port, &fp)), size: size() });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { session_id: 2, .. }), &mut seen).await;
    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("huge.bin");
    c.send(Command::Sftp {
        session_id: 2,
        req_id: 1,
        op: SftpOp::Download {
            transfer_id: 90,
            remote: "/c/huge.bin".into(),
            local: dst.display().to_string(),
            resume: false,
        },
    });
    // tunggu progress pertama yang > 0 lalu batalkan
    c.until(|e| matches!(e, Event::TransferProgress { transfer_id: 90, done, .. } if *done > 0), &mut seen).await;
    // listing tetap dilayani selama transfer berjalan (UI tidak tertahan)
    let l = c.sftp(2, 2, SftpOp::List { path: "/c".into() }).await;
    assert_eq!(names(&l), vec![("huge.bin".into(), FileKind::File)]);
    c.send(Command::TransferCancel { transfer_id: 90 });
    let done = c.until(|e| matches!(e, Event::TransferDone { transfer_id: 90, .. }), &mut seen).await;
    assert_eq!(done, Event::TransferDone { transfer_id: 90, error: None, cancelled: true });
    assert!(!dst.exists());
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0, "file .part harus dihapus");
}

/// Server TCP echo lokal, mengembalikan port.
async fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    p
}

async fn roundtrip(mut s: tokio::net::TcpStream, msg: &[u8]) -> Vec<u8> {
    s.write_all(msg).await.unwrap();
    let mut b = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b)).await.unwrap().unwrap();
    b
}

async fn listening(c: &mut Client, sid: SessionId) -> u16 {
    let mut seen = vec![];
    let ev =
        c.until(|e| matches!(e, Event::ForwardListening { session_id, .. } if *session_id == sid), &mut seen).await;
    let Event::ForwardListening { bound_port, .. } = ev else { unreachable!() };
    bound_port
}

#[tokio::test(flavor = "multi_thread")]
async fn port_forward_local_remote_dynamic() {
    let (port, fp) = start_server(host_key()).await;
    let echo = echo_server().await;
    let mut c = Client::new();

    // -L 127.0.0.1:0 -> 127.0.0.1:echo
    let rule = ForwardRule {
        kind: ForwardKind::Local,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        dest_host: "127.0.0.1".into(),
        dest_port: echo,
    };
    c.send(Command::SessionOpen { session_id: 1, target: Target::Forward { ssh: ssh(port, &fp), rule }, size: size() });
    let lp = listening(&mut c, 1).await;
    assert_ne!(lp, 0);
    let s = tokio::net::TcpStream::connect(("127.0.0.1", lp)).await.unwrap();
    assert_eq!(roundtrip(s, b"halo-local").await, b"halo-local");

    // -R 127.0.0.1:0 (di server) -> 127.0.0.1:echo (lokal)
    let rule = ForwardRule {
        kind: ForwardKind::Remote,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        dest_host: "127.0.0.1".into(),
        dest_port: echo,
    };
    c.send(Command::SessionOpen { session_id: 2, target: Target::Forward { ssh: ssh(port, &fp), rule }, size: size() });
    let rp = listening(&mut c, 2).await;
    assert_ne!(rp, 0);
    let s = tokio::net::TcpStream::connect(("127.0.0.1", rp)).await.unwrap();
    assert_eq!(roundtrip(s, b"halo-remote").await, b"halo-remote");

    // -D SOCKS5
    let rule = ForwardRule {
        kind: ForwardKind::Dynamic,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        dest_host: String::new(),
        dest_port: 0,
    };
    c.send(Command::SessionOpen { session_id: 3, target: Target::Forward { ssh: ssh(port, &fp), rule }, size: size() });
    let dp = listening(&mut c, 3).await;
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", dp)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);
    let mut req = vec![5, 1, 0, 3, 9];
    req.extend_from_slice(b"localhost");
    req.extend_from_slice(&echo.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "SOCKS reply sukses");
    assert_eq!(roundtrip(s, b"halo-socks").await, b"halo-socks");

    // stop -> listener lokal ditutup
    c.send(Command::SessionClose { session_id: 1 });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionExit { session_id: 1, lost: false, .. }), &mut seen).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", lp)).await.is_err(), "port harus dilepas setelah stop");

    // port sudah dipakai -> error jelas
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bp = busy.local_addr().unwrap().port();
    let rule = ForwardRule {
        kind: ForwardKind::Local,
        bind_host: "127.0.0.1".into(),
        bind_port: bp,
        dest_host: "127.0.0.1".into(),
        dest_port: echo,
    };
    c.send(Command::SessionOpen { session_id: 4, target: Target::Forward { ssh: ssh(port, &fp), rule }, size: size() });
    let ev = c.until(|e| matches!(e, Event::SessionError { session_id: 4, .. }), &mut seen).await;
    let Event::SessionError { message, .. } = ev else { unreachable!() };
    assert!(message.contains("Tidak bisa listen"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn jump_host_chain_verifies_each_hop_and_env_is_sent() {
    // bastion (kunci A) -> target (kunci B); target hanya dijangkau lewat bastion
    let (bport, bfp) = start_server(host_key()).await;
    let (tport, tfp) = start_server(host_key()).await;
    let mut c = Client::new();
    let mut t = ssh(tport, &tfp);
    t.env = vec![("LANG".into(), "id_ID.UTF-8".into())];
    t.jump = vec![ssh(bport, &bfp)];
    c.send(Command::SessionOpen { session_id: 1, target: Target::Ssh(t.clone()), size: size() });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { session_id: 1, .. }), &mut seen).await;
    c.output_contains(1, "ENV LANG=id_ID.UTF-8").await;
    c.output_contains(1, "meow$ ").await;
    assert!(!seen.iter().any(|e| matches!(e, Event::Prompt { .. })), "semua hop sudah dikenal: tanpa prompt");

    // host key bastion belum dikenal -> prompt untuk hop bastion (bukan target)
    let mut t2 = t.clone();
    t2.jump[0].known_keys.clear();
    c.send(Command::SessionOpen { session_id: 2, target: Target::Ssh(t2), size: size() });
    let ev = c.until(|e| matches!(e, Event::Prompt { session_id: 2, .. }), &mut seen).await;
    let Event::Prompt { prompt_id, prompt: Prompt::HostKey { port: p, fingerprint_sha256, .. }, .. } = ev else {
        panic!()
    };
    assert_eq!((p, fingerprint_sha256.as_str()), (bport, bfp.as_str()));
    c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::AcceptOnce });
    c.until(|e| matches!(e, Event::SessionReady { session_id: 2, .. }), &mut seen).await;

    // host key target berubah -> diblokir walau bastion valid
    let mut t3 = t.clone();
    t3.known_keys = vec![KnownHostEntry { key_type: "ssh-ed25519".into(), fingerprint_sha256: "SHA256:lama".into() }];
    c.send(Command::SessionOpen { session_id: 3, target: Target::Ssh(t3), size: size() });
    let ev = c.until(|e| matches!(e, Event::Prompt { session_id: 3, .. }), &mut seen).await;
    let Event::Prompt { prompt_id, prompt: Prompt::HostKey { port: p, status, .. }, .. } = ev else { panic!() };
    assert_eq!((p, status), (tport, HostKeyStatus::Changed));
    c.send(Command::PromptAnswer { prompt_id, answer: PromptAnswer::Cancel });
    let ev = c.until(|e| matches!(e, Event::SessionError { session_id: 3, .. }), &mut seen).await;
    assert!(matches!(ev, Event::SessionError { kind: ErrorKind::HostKeyChanged, .. }));

    // lebih dari 5 hop ditolak
    let mut t4 = t.clone();
    t4.jump = vec![ssh(bport, &bfp); 6];
    c.send(Command::SessionOpen { session_id: 4, target: Target::Ssh(t4), size: size() });
    let ev = c.until(|e| matches!(e, Event::SessionError { session_id: 4, .. }), &mut seen).await;
    let Event::SessionError { message, .. } = ev else { unreachable!() };
    assert!(message.contains("maksimal 5"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_target_runs_single_command() {
    let (port, fp) = start_server(host_key()).await;
    let mut c = Client::new();
    c.send(Command::SessionOpen {
        session_id: 1,
        target: Target::Exec { ssh: ssh(port, &fp), command: "echo hi".into() },
        size: size(),
    });
    let mut seen = vec![];
    let ev = c.until(|e| matches!(e, Event::ExecResult { session_id: 1, .. }), &mut seen).await;
    let Event::ExecResult { exit_code, stdout, .. } = ev else { unreachable!() };
    assert_eq!((exit_code, String::from_utf8_lossy(&stdout).to_string()), (Some(7), "ran:echo hi".to_string()));
    c.until(|e| matches!(e, Event::SessionExit { session_id: 1, .. }), &mut seen).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_charset_converts_both_directions() {
    let (port, fp) = start_server(host_key()).await;
    let mut c = Client::new();
    let mut t = ssh(port, &fp);
    t.charset = Some("shift_jis".into());
    c.send(Command::SessionOpen { session_id: 1, target: Target::Ssh(t), size: size() });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { session_id: 1, .. }), &mut seen).await;
    // UI mengirim UTF-8 "日本" -> server menerima Shift_JIS 93 FA 96 7B, meng-echo byte itu,
    // core mendekode kembali menjadi UTF-8 untuk UI.
    c.send(Command::PtyWrite { session_id: 1, data: "日本\r".as_bytes().to_vec() });
    c.output_contains(1, "echo:日本").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_resume_continues_partial_transfers() {
    let (port, fp) = start_server(host_key()).await;
    let root = sftp_root();
    std::fs::create_dir_all(root.join("r")).unwrap();
    // data tidak berulang agar offset yang salah langsung terdeteksi
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    std::fs::write(root.join("r/blob.bin"), &data).unwrap();
    let mut c = Client::new();
    c.send(Command::SessionOpen { session_id: 3, target: Target::Sftp(ssh(port, &fp)), size: size() });
    let mut seen = vec![];
    c.until(|e| matches!(e, Event::SessionReady { session_id: 3, .. }), &mut seen).await;

    // download: .part sisa kegagalan sebelumnya berisi 1,2 MB pertama
    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("blob.bin");
    std::fs::write(tmp.path().join("blob.bin.part"), &data[..1_200_000]).unwrap();
    c.send(Command::Sftp {
        session_id: 3,
        req_id: 1,
        op: SftpOp::Download {
            transfer_id: 70,
            remote: "/r/blob.bin".into(),
            local: dst.display().to_string(),
            resume: true,
        },
    });
    let done = c.until(|e| matches!(e, Event::TransferDone { transfer_id: 70, .. }), &mut seen).await;
    assert_eq!(done, Event::TransferDone { transfer_id: 70, error: None, cancelled: false });
    assert_eq!(std::fs::read(&dst).unwrap(), data, "hasil resume download harus identik");
    assert!(!tmp.path().join("blob.bin.part").exists());

    // upload: file remote terpotong separuh -> dilanjutkan, bukan ditulis ulang
    let up_dir = tempfile::tempdir().unwrap();
    let src = up_dir.path().join("up.bin");
    std::fs::write(&src, &data).unwrap();
    std::fs::write(root.join("r/up.bin"), &data[..1_500_000]).unwrap();
    c.send(Command::Sftp {
        session_id: 3,
        req_id: 2,
        op: SftpOp::Upload {
            transfer_id: 71,
            local: src.display().to_string(),
            remote: "/r/up.bin".into(),
            resume: true,
        },
    });
    let done = c.until(|e| matches!(e, Event::TransferDone { transfer_id: 71, .. }), &mut seen).await;
    assert_eq!(done, Event::TransferDone { transfer_id: 71, error: None, cancelled: false });
    assert_eq!(std::fs::read(root.join("r/up.bin")).unwrap(), data, "hasil resume upload harus identik");

    // resume pada file yang sudah lengkap: dilewati, tetap sukses
    c.send(Command::Sftp {
        session_id: 3,
        req_id: 3,
        op: SftpOp::Upload {
            transfer_id: 72,
            local: src.display().to_string(),
            remote: "/r/up.bin".into(),
            resume: true,
        },
    });
    let done = c.until(|e| matches!(e, Event::TransferDone { transfer_id: 72, .. }), &mut seen).await;
    assert_eq!(done, Event::TransferDone { transfer_id: 72, error: None, cancelled: false });
}
