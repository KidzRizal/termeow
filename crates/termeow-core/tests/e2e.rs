//! E2E: core vs server SSH in-process (russh server) di 127.0.0.1.
//! Menguji host key unknown/accept/changed, auth password, keyboard-interactive,
//! shell echo, resize, exec, auth gagal, dan terminal lokal.

use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;
use termeow_proto::*;
use tokio::net::TcpListener;

const USER: &str = "meow";
const PASS: &str = "purr-purr-123";
const OTP: &str = "424242";

#[derive(Clone)]
struct Srv;

impl server::Handler for Srv {
    type Error = russh::Error;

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
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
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
        if data == b"exit\r" {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let _ = session.data(channel, format!("echo:{}", String::from_utf8_lossy(data)).into_bytes());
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
                if let Ok(s) = server::run_stream(cfg, sock, Srv).await {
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
