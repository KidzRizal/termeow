//! Sesi SSH interaktif (russh). Verifikasi host key ketat (US-01 AC2/AC3),
//! urutan auth: key -> password -> prompt (keyboard-interactive / password).

use crate::ctx::Ctx;
use crate::SessionInput;
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, MethodKind};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use termeow_proto::{
    Auth, ErrorKind, Event, HostKeyStatus, KiPrompt, LogLevel, Prompt, PromptAnswer, PtySize, SessionId, SessionInfo,
    SshTarget,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const TERM: &str = "xterm-256color";
const MAX_PROMPT_ATTEMPTS: usize = 3;

/// Hasil keputusan host key, dipakai untuk pesan error yang tepat.
#[derive(Default)]
struct HkState {
    rejected: Option<ErrorKind>,
    banner: Option<String>,
}

pub(crate) struct Handler {
    ctx: Arc<Ctx>,
    sid: SessionId,
    host: String,
    port: u16,
    known: Vec<termeow_proto::KnownHostEntry>,
    state: Arc<Mutex<HkState>>,
    /// Channel forwarded-tcpip dari server (remote port forwarding).
    fwd_tx: mpsc::UnboundedSender<russh::Channel<client::Msg>>,
}

pub fn fingerprint(key: &russh::keys::PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // Hanya diterima bila sesi ini memang meminta tcpip_forward (penerima ada).
        if self.fwd_tx.send(channel).is_ok() {
            reply.accept().await;
        } else {
            reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await;
        }
        Ok(())
    }

    async fn auth_banner(&mut self, banner: &str, _s: &mut client::Session) -> Result<(), Self::Error> {
        self.state.lock().unwrap().banner = Some(banner.to_owned());
        // tampilkan banner di terminal (CRLF agar rapi di xterm)
        let text = banner.replace("\r\n", "\n").replace('\n', "\r\n");
        self.ctx.emit(Event::PtyOutput { session_id: self.sid, data: text.into_bytes() });
        Ok(())
    }

    async fn check_server_key(&mut self, server_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let key = server_key.public_key();
        let key_type = key.algorithm().as_str().to_owned();
        let fp = fingerprint(&key);
        let same_type: Vec<_> = self.known.iter().filter(|k| k.key_type == key_type).collect();
        if same_type.iter().any(|k| k.fingerprint_sha256 == fp) {
            return Ok(true);
        }
        // Kunci lain untuk host ini sudah dikenal: tipe sama = BERUBAH (blokir keras).
        let status = if !same_type.is_empty() { HostKeyStatus::Changed } else { HostKeyStatus::Unknown };
        let old_fingerprints = if status == HostKeyStatus::Changed {
            same_type.iter().map(|k| k.fingerprint_sha256.clone()).collect()
        } else {
            self.known.iter().map(|k| format!("{} {}", k.key_type, k.fingerprint_sha256)).collect()
        };
        let answer = self
            .ctx
            .ask(
                self.sid,
                Prompt::HostKey {
                    host: self.host.clone(),
                    port: self.port,
                    key_type: key_type.clone(),
                    fingerprint_sha256: fp.clone(),
                    status,
                    old_fingerprints,
                },
            )
            .await;
        match answer {
            PromptAnswer::AcceptSave => {
                let public_key = key.to_openssh().unwrap_or_default();
                self.ctx.emit(Event::HostKeyAccepted {
                    session_id: self.sid,
                    host: self.host.clone(),
                    port: self.port,
                    key_type,
                    fingerprint_sha256: fp,
                    public_key,
                });
                Ok(true)
            }
            PromptAnswer::AcceptOnce => Ok(true),
            _ => {
                self.state.lock().unwrap().rejected = Some(if status == HostKeyStatus::Changed {
                    ErrorKind::HostKeyChanged
                } else {
                    ErrorKind::HostKeyRejected
                });
                Ok(false)
            }
        }
    }
}

pub(crate) fn fail(ctx: &Ctx, sid: SessionId, kind: ErrorKind, message: impl Into<String>) {
    ctx.emit(Event::SessionError { session_id: sid, kind, message: message.into() });
}

fn classify(e: &russh::Error) -> ErrorKind {
    use russh::Error as E;
    match e {
        E::NoCommonAlgo { .. } => ErrorKind::Algorithm,
        E::ConnectionTimeout | E::InactivityTimeout => ErrorKind::Timeout,
        E::Disconnect | E::HUP => ErrorKind::Disconnected,
        _ => ErrorKind::Other,
    }
}

pub(crate) type SshHandle = Handle<Handler>;

/// Koneksi SSH yang sudah terautentikasi. `hops` menahan koneksi jump host
/// tetap hidup selama sesi berjalan.
pub(crate) struct Connected {
    pub handle: Arc<SshHandle>,
    pub banner: Option<String>,
    pub forwarded: mpsc::UnboundedReceiver<russh::Channel<client::Msg>>,
    #[allow(dead_code)]
    hops: Vec<SshHandle>,
}

/// Jump host (CON-08) lalu target. Setiap hop: handshake + verifikasi host key
/// dengan known_keys miliknya sendiri + autentikasi dengan kredensialnya sendiri.
/// Saat gagal, `SessionError` sudah dikirim dan `None` dikembalikan.
pub(crate) async fn connect(
    ctx: &Arc<Ctx>,
    sid: SessionId,
    t: &SshTarget,
    input: &mut mpsc::UnboundedReceiver<SessionInput>,
) -> Option<Connected> {
    if t.jump.len() > termeow_proto::MAX_JUMP_HOPS {
        fail(ctx, sid, ErrorKind::Other, format!("Jump host maksimal {} hop", termeow_proto::MAX_JUMP_HOPS));
        return None;
    }
    let mut hops: Vec<SshHandle> = vec![];
    let chain: Vec<&SshTarget> = t.jump.iter().chain(std::iter::once(t)).collect();
    let n = chain.len();
    for (idx, hop) in chain.into_iter().enumerate() {
        let last = idx + 1 == n;
        let res = if let Some(prev) = hops.last() {
            let label = format!("{}:{}", hop.address, hop.port);
            match prev.channel_open_direct_tcpip(hop.address.clone(), hop.port as u32, "127.0.0.1", 0).await {
                Ok(ch) => handshake(ctx, sid, hop, ch.into_stream(), input).await,
                Err(e) => {
                    fail(ctx, sid, ErrorKind::Refused, format!("Jump host tidak bisa membuka koneksi ke {label}: {e}"));
                    None
                }
            }
        } else {
            match tcp_connect(ctx, sid, hop).await {
                Some(st) => handshake(ctx, sid, hop, st, input).await,
                None => None,
            }
        };
        let (h, banner, forwarded) = res?;
        if last {
            return Some(Connected { handle: Arc::new(h), banner, forwarded, hops });
        }
        if n > 1 {
            ctx.log(Some(sid), LogLevel::Info, format!("jump host {} terhubung", hop.address));
        }
        hops.push(h);
    }
    unreachable!()
}

async fn tcp_connect(ctx: &Arc<Ctx>, sid: SessionId, t: &SshTarget) -> Option<tokio::net::TcpStream> {
    let timeout = Duration::from_secs(t.connect_timeout_secs.clamp(1, 120) as u64);
    let addr_label = format!("{}:{}", t.address, t.port);

    // 1) DNS
    let addrs: Vec<_> = match tokio::time::timeout(timeout, tokio::net::lookup_host((t.address.as_str(), t.port))).await
    {
        Ok(Ok(a)) => a.collect(),
        Ok(Err(_)) => {
            fail(ctx, sid, ErrorKind::Dns, format!("Host tidak ditemukan: {}", t.address));
            return None;
        }
        Err(_) => {
            fail(ctx, sid, ErrorKind::Timeout, format!("DNS timeout untuk {}", t.address));
            return None;
        }
    };
    if addrs.is_empty() {
        fail(ctx, sid, ErrorKind::Dns, format!("Host tidak ditemukan: {}", t.address));
        return None;
    }

    // 2) TCP (coba setiap alamat)
    let mut stream = None;
    let mut last_err = None;
    for a in &addrs {
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(a)).await {
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => last_err = Some(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
        }
    }
    let Some(stream) = stream else {
        let e = last_err.unwrap();
        let (kind, msg) = match e.kind() {
            std::io::ErrorKind::TimedOut => {
                (ErrorKind::Timeout, format!("Tidak bisa menjangkau {addr_label} (timeout {} s)", timeout.as_secs()))
            }
            std::io::ErrorKind::ConnectionRefused => (ErrorKind::Refused, format!("Koneksi ditolak oleh {addr_label}")),
            _ => (ErrorKind::Other, format!("Gagal terhubung ke {addr_label}: {e}")),
        };
        fail(ctx, sid, kind, msg);
        return None;
    };
    let _ = stream.set_nodelay(true);
    Some(stream)
}

async fn handshake<S>(
    ctx: &Arc<Ctx>,
    sid: SessionId,
    t: &SshTarget,
    stream: S,
    input: &mut mpsc::UnboundedReceiver<SessionInput>,
) -> Option<(SshHandle, Option<String>, mpsc::UnboundedReceiver<russh::Channel<client::Msg>>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // 3) Handshake SSH + verifikasi host key
    let config = Arc::new(client::Config {
        keepalive_interval: t.keepalive_secs.filter(|s| *s > 0).map(|s| Duration::from_secs(s as u64)),
        keepalive_max: 3,
        inactivity_timeout: None,
        ..Default::default()
    });
    let state = Arc::new(Mutex::new(HkState::default()));
    let (fwd_tx, fwd_rx) = mpsc::unbounded_channel();
    let handler = Handler {
        fwd_tx,
        ctx: ctx.clone(),
        sid,
        host: t.address.clone(),
        port: t.port,
        known: t.known_keys.clone(),
        state: state.clone(),
    };
    let connect = client::connect_stream(config, stream, handler);
    // host key prompt bisa lama (menunggu user): tanpa timeout di sini.
    let mut handle = tokio::select! {
        r = connect => match r {
            Ok(h) => h,
            Err(e) => {
                if let Some(kind) = state.lock().unwrap().rejected {
                    let msg = if kind == ErrorKind::HostKeyChanged {
                        "Host key BERUBAH. Koneksi diblokir untuk mencegah serangan man-in-the-middle."
                    } else {
                        "Host key tidak diterima. Koneksi dibatalkan."
                    };
                    fail(ctx, sid, kind, msg);
                    return None;
                }
                let kind = classify(&e);
                let msg = match &e {
                    russh::Error::NoCommonAlgo { kind, ours, theirs } => {
                        format!("Algoritma tidak cocok ({kind:?}). Server hanya mendukung: {}", theirs.join(", ")) + &format!(" (kita: {})", ours.join(", "))
                    }
                    _ => format!("Handshake SSH gagal: {e}"),
                };
                fail(ctx, sid, kind, msg);
                return None;
            }
        },
        _ = wait_close(input) => {
            fail(ctx, sid, ErrorKind::Cancelled, "Dibatalkan");
            return None;
        }
    };

    // 4) Autentikasi
    if let Err((kind, msg)) = authenticate(ctx, sid, &mut handle, t, input).await {
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        fail(ctx, sid, kind, msg);
        return None;
    }
    let banner = state.lock().unwrap().banner.clone();
    Some((handle, banner, fwd_rx))
}

/// Tunggu sebentar sampai task russh menandai koneksi tertutup.
pub(crate) async fn connection_dropped(handle: &SshHandle) -> bool {
    for _ in 0..20 {
        if handle.is_closed() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

pub(crate) async fn run_session(
    ctx: Arc<Ctx>,
    sid: SessionId,
    t: SshTarget,
    size: PtySize,
    mut input: mpsc::UnboundedReceiver<SessionInput>,
) {
    let Some(conn) = connect(&ctx, sid, &t, &mut input).await else { return };
    let (handle, banner) = (conn.handle.clone(), conn.banner.clone());
    drop(conn.forwarded); // sesi shell tidak menerima forwarded-tcpip

    // 5) PTY + shell
    let channel = match handle.channel_open_session().await {
        Ok(c) => c,
        Err(e) => return fail(&ctx, sid, ErrorKind::Other, format!("Gagal membuka channel: {e}")),
    };
    if let Err(e) = channel.request_pty(false, TERM, size.cols as u32, size.rows as u32, 0, 0, &[]).await {
        return fail(&ctx, sid, ErrorKind::Pty, format!("Gagal meminta PTY: {e}"));
    }
    for (k, v) in &t.env {
        // Server bisa menolak (AcceptEnv); bukan error fatal.
        if channel.set_env(false, k.clone(), v.clone()).await.is_err() {
            ctx.log(Some(sid), LogLevel::Warn, format!("set env {k} gagal"));
        }
    }
    if let Err(e) = channel.request_shell(true).await {
        return fail(&ctx, sid, ErrorKind::Other, format!("Gagal membuka shell: {e}"));
    }
    ctx.emit(Event::SessionReady {
        session_id: sid,
        info: SessionInfo { server_banner: banner, kex: None, cipher: None },
    });

    let mut codec = crate::charset::Codec::new(t.charset.as_deref());
    let (mut rd, wr) = channel.split();
    let mut exit_code: Option<i32> = None;
    let mut closed_by_user = false;
    let reason;
    loop {
        tokio::select! {
            msg = rd.wait() => match msg {
                Some(ChannelMsg::Data { data }) => ctx.emit(Event::PtyOutput { session_id: sid, data: codec.decode(&data) }),
                Some(ChannelMsg::ExtendedData { data, .. }) => ctx.emit(Event::PtyOutput { session_id: sid, data: codec.decode(&data) }),
                Some(ChannelMsg::ExitStatus { exit_status }) => exit_code = Some(exit_status as i32),
                Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                    ctx.log(Some(sid), LogLevel::Info, format!("remote signal: {signal_name:?}"));
                }
                Some(ChannelMsg::Eof) => {}
                Some(ChannelMsg::Close) => { reason = "koneksi ditutup".to_string(); break; }
                None => {
                    reason = if handle.is_closed() { "koneksi terputus".to_string() } else { "channel ditutup".to_string() };
                    break;
                }
                Some(_) => {}
            },
            inp = input.recv() => match inp {
                Some(SessionInput::Write(d)) => {
                    let d = codec.encode(&d);
                    if let Err(e) = wr.data_bytes(d).await {
                        reason = format!("gagal menulis: {e}");
                        break;
                    }
                }
                Some(SessionInput::Resize(s)) => { let _ = wr.window_change(s.cols as u32, s.rows as u32, 0, 0).await; }
                Some(SessionInput::Exec { req_id, command }) => {
                    let h = handle.clone();
                    let ctx2 = ctx.clone();
                    tokio::spawn(async move { exec(ctx2, sid, h, req_id, command).await });
                }
                Some(SessionInput::Sftp { .. }) => {}
                Some(SessionInput::Close) | None => {
                    let _ = wr.eof().await;
                    closed_by_user = true;
                    reason = "ditutup".to_string();
                    break;
                }
            }
        }
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    // Putus = bukan ditutup user, tidak ada exit-status, dan koneksi SSH ikut mati
    // (russh mengirim Close sintetis ke channel saat socket hilang). Beri waktu
    // singkat agar task sesi russh selesai menandai handle tertutup.
    let lost = !closed_by_user && exit_code.is_none() && connection_dropped(&handle).await;
    let reason = if lost { "koneksi terputus".to_string() } else { reason };
    ctx.emit(Event::SessionExit { session_id: sid, status: exit_code, reason, lost });
}

/// Sesi satu perintah (KEY-03 install key, snippet ke banyak host): connect,
/// exec, kirim ExecResult (req_id 0), lalu SessionExit.
pub(crate) async fn run_exec(
    ctx: Arc<Ctx>,
    sid: SessionId,
    t: SshTarget,
    command: String,
    mut input: mpsc::UnboundedReceiver<SessionInput>,
) {
    let Some(conn) = connect(&ctx, sid, &t, &mut input).await else { return };
    drop(conn.forwarded);
    ctx.emit(Event::SessionReady {
        session_id: sid,
        info: SessionInfo { server_banner: conn.banner.clone(), kex: None, cipher: None },
    });
    exec(ctx.clone(), sid, conn.handle.clone(), 0, command).await;
    let _ = conn.handle.disconnect(Disconnect::ByApplication, "", "en").await;
    ctx.emit(Event::SessionExit { session_id: sid, status: None, reason: "selesai".into(), lost: false });
}

pub(crate) async fn wait_close(input: &mut mpsc::UnboundedReceiver<SessionInput>) {
    loop {
        match input.recv().await {
            Some(SessionInput::Close) | None => return,
            _ => {}
        }
    }
}

async fn exec(ctx: Arc<Ctx>, sid: SessionId, handle: Arc<SshHandle>, req_id: u64, command: String) {
    let res = async {
        let mut ch = handle.channel_open_session().await?;
        ch.exec(true, command.into_bytes()).await?;
        let (mut out, mut err, mut code) = (vec![], vec![], None);
        while let Some(m) = ch.wait().await {
            match m {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, .. } => err.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status as i32),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok::<_, russh::Error>((out, err, code))
    }
    .await;
    let (stdout, stderr, exit_code) = match res {
        Ok(v) => v,
        Err(e) => (vec![], e.to_string().into_bytes(), None),
    };
    ctx.emit(Event::ExecResult { session_id: sid, req_id, exit_code, stdout, stderr });
}

type AuthErr = (ErrorKind, String);

async fn authenticate(
    ctx: &Arc<Ctx>,
    sid: SessionId,
    h: &mut Handle<Handler>,
    t: &SshTarget,
    input: &mut mpsc::UnboundedReceiver<SessionInput>,
) -> Result<(), AuthErr> {
    let mut tried: Vec<&'static str> = vec![];
    match authenticate_inner(ctx, sid, h, t, input, &mut tried).await {
        Ok(()) => Ok(()),
        Err((kind, msg)) if kind == ErrorKind::Cancelled || kind == ErrorKind::AuthFailed || tried.is_empty() => {
            Err((kind, msg))
        }
        // Server memutus di tengah autentikasi (mis. MaxAuthTries terlampaui).
        Err(_) => {
            tried.dedup();
            Err((
                ErrorKind::AuthFailed,
                format!(
                    "Autentikasi ditolak (metode dicoba: {}). Server memutus koneksi setelah terlalu banyak percobaan.",
                    tried.join(", ")
                ),
            ))
        }
    }
}

async fn authenticate_inner(
    ctx: &Arc<Ctx>,
    sid: SessionId,
    h: &mut Handle<Handler>,
    t: &SshTarget,
    input: &mut mpsc::UnboundedReceiver<SessionInput>,
    tried: &mut Vec<&'static str>,
) -> Result<(), AuthErr> {
    let user = t.username.clone();
    if user.is_empty() {
        return Err((ErrorKind::AuthFailed, "Username kosong".into()));
    }
    let mut remaining: Option<Vec<MethodKind>> = None;
    let allows = |rem: &Option<Vec<MethodKind>>, m: MethodKind| rem.as_ref().map(|r| r.contains(&m)).unwrap_or(true);
    let net = |e: russh::Error| (classify(&e), format!("Koneksi terputus saat autentikasi: {e}"));

    let mut methods = t.auth.clone();
    if !methods.iter().any(|a| matches!(a, Auth::Prompt)) {
        methods.push(Auth::Prompt);
    }

    for method in methods {
        match method {
            Auth::Key { private_key, passphrase } => {
                if !allows(&remaining, MethodKind::PublicKey) {
                    continue;
                }
                let pem = Zeroizing::new(private_key.as_str().unwrap_or_default().to_owned());
                let pass = passphrase.as_ref().and_then(|p| p.as_str()).map(|s| Zeroizing::new(s.to_owned()));
                let key = match decode_secret_key(&pem, pass.as_deref().map(|s| s.as_str())) {
                    Ok(k) => Some(k),
                    Err(russh::keys::Error::KeyIsEncrypted) | Err(_) if pass.is_none() => {
                        // minta passphrase (maks 3x)
                        let mut got = None;
                        for _ in 0..MAX_PROMPT_ATTEMPTS {
                            match ctx.ask(sid, Prompt::Passphrase { key_label: "private key".into() }).await {
                                PromptAnswer::Text(v) if !v.is_empty() => {
                                    let p = Zeroizing::new(v[0].as_str().unwrap_or_default().to_owned());
                                    if let Ok(k) = decode_secret_key(&pem, Some(p.as_str())) {
                                        got = Some(k);
                                        break;
                                    }
                                    ctx.emit(Event::PtyOutput {
                                        session_id: sid,
                                        data: b"\r\nPassphrase salah.\r\n".to_vec(),
                                    });
                                }
                                _ => return Err((ErrorKind::Cancelled, "Dibatalkan".into())),
                            }
                        }
                        got
                    }
                    Err(e) => {
                        ctx.log(Some(sid), LogLevel::Warn, format!("private key tidak valid: {e}"));
                        None
                    }
                };
                let Some(key) = key else { continue };
                tried.push("publickey");
                let hash = h.best_supported_rsa_hash().await.ok().flatten().flatten();
                let r = h
                    .authenticate_publickey(&user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                    .await
                    .map_err(net)?;
                match r {
                    russh::client::AuthResult::Success => return Ok(()),
                    russh::client::AuthResult::Failure { remaining_methods, .. } => {
                        remaining = Some(remaining_methods.to_vec())
                    }
                }
            }
            Auth::Password(pw) => {
                if !allows(&remaining, MethodKind::Password) {
                    continue;
                }
                tried.push("password");
                let p = Zeroizing::new(pw.as_str().unwrap_or_default().to_owned());
                let r = h.authenticate_password(&user, p.as_str()).await.map_err(net)?;
                match r {
                    russh::client::AuthResult::Success => return Ok(()),
                    russh::client::AuthResult::Failure { remaining_methods, .. } => {
                        remaining = Some(remaining_methods.to_vec())
                    }
                }
            }
            Auth::Prompt => {
                // keyboard-interactive dulu (menangani OTP + password), lalu password.
                if allows(&remaining, MethodKind::KeyboardInteractive) {
                    tried.push("keyboard-interactive");
                    match keyboard_interactive(ctx, sid, h, &user).await? {
                        KiOutcome::Success => return Ok(()),
                        KiOutcome::Failed(rem) => remaining = Some(rem),
                    }
                }
                if allows(&remaining, MethodKind::Password) {
                    tried.push("password (prompt)");
                    for attempt in 0..MAX_PROMPT_ATTEMPTS {
                        let ans = tokio::select! {
                            a = ctx.ask(sid, Prompt::Password { host: t.address.clone(), username: user.clone() }) => a,
                            _ = wait_close(input) => return Err((ErrorKind::Cancelled, "Dibatalkan".into())),
                        };
                        let PromptAnswer::Text(v) = ans else {
                            return Err((ErrorKind::Cancelled, "Dibatalkan".into()));
                        };
                        let p = Zeroizing::new(v.first().and_then(|s| s.as_str()).unwrap_or_default().to_owned());
                        let r = h.authenticate_password(&user, p.as_str()).await.map_err(net)?;
                        match r {
                            russh::client::AuthResult::Success => return Ok(()),
                            russh::client::AuthResult::Failure { remaining_methods, .. } => {
                                remaining = Some(remaining_methods.to_vec());
                                if attempt + 1 < MAX_PROMPT_ATTEMPTS {
                                    ctx.emit(Event::PtyOutput {
                                        session_id: sid,
                                        data: b"Permission denied, coba lagi.\r\n".to_vec(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    tried.dedup();
    Err((
        ErrorKind::AuthFailed,
        format!(
            "Autentikasi ditolak (metode dicoba: {})",
            if tried.is_empty() { "-".into() } else { tried.join(", ") }
        ),
    ))
}

enum KiOutcome {
    Success,
    Failed(Vec<MethodKind>),
}

async fn keyboard_interactive(
    ctx: &Arc<Ctx>,
    sid: SessionId,
    h: &mut Handle<Handler>,
    user: &str,
) -> Result<KiOutcome, AuthErr> {
    let net = |e: russh::Error| (classify(&e), format!("Koneksi terputus saat autentikasi: {e}"));
    let mut resp = h.authenticate_keyboard_interactive_start(user, None::<String>).await.map_err(net)?;
    for _round in 0..10 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(KiOutcome::Success),
            KeyboardInteractiveAuthResponse::Failure { remaining_methods, .. } => {
                return Ok(KiOutcome::Failed(remaining_methods.to_vec()))
            }
            KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                let answers: Vec<String> = if prompts.is_empty() {
                    vec![]
                } else {
                    let p = Prompt::KeyboardInteractive {
                        name,
                        instructions,
                        prompts: prompts.iter().map(|p| KiPrompt { text: p.prompt.clone(), echo: p.echo }).collect(),
                    };
                    match ctx.ask(sid, p).await {
                        PromptAnswer::Text(v) => {
                            let mut a: Vec<String> =
                                v.iter().map(|s| s.as_str().unwrap_or_default().to_owned()).collect();
                            a.resize(prompts.len(), String::new());
                            a
                        }
                        _ => return Err((ErrorKind::Cancelled, "Dibatalkan".into())),
                    }
                };
                resp = h.authenticate_keyboard_interactive_respond(answers).await.map_err(net)?;
            }
        }
    }
    Ok(KiOutcome::Failed(vec![]))
}
