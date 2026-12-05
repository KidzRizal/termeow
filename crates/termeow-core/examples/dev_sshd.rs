//! Server SSH untuk pengembangan/uji manual Termeow (JANGAN dipakai produksi).
//! Shell sungguhan lewat PTY lokal (cmd.exe / $SHELL).
//!
//!   cargo run -p termeow-core --example dev_sshd -- 2222
//!   login: meow / purr-purr-123   (atau user "otp" + kode 424242 via keyboard-interactive)
//!   host key disimpan di ./dev_sshd_host_key agar fingerprint stabil.

use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const USER: &str = "meow";
const PASS: &str = "purr-purr-123";

struct Pty {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
}

#[derive(Default)]
struct Conn {
    ptys: Arc<Mutex<HashMap<ChannelId, Pty>>>,
    size: (u16, u16),
}

fn shell() -> String {
    if cfg!(windows) {
        "cmd.exe".into()
    } else {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())
    }
}

impl server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        println!("auth password user={user} ok={}", user == USER && password == PASS);
        Ok(if user == USER && password == PASS { Auth::Accept } else { Auth::reject() })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _s: &str,
        resp: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != "otp" {
            return Ok(Auth::reject());
        }
        Ok(match resp {
            None => Auth::Partial {
                name: Cow::Borrowed("Termeow dev 2FA"),
                instructions: Cow::Borrowed("Kode uji: 424242"),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Kode OTP: "), false)]),
            },
            Some(r) => {
                let a: Vec<Vec<u8>> = r.map(|b| b.to_vec()).collect();
                if a.first().map(|x| x.as_slice()) == Some(b"424242") {
                    Auth::Accept
                } else {
                    Auth::reject()
                }
            }
        })
    }

    async fn channel_open_session(
        &mut self,
        _c: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        _ch: ChannelId,
        _t: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _m: &[(russh::Pty, u32)],
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.size = (cols as u16, rows as u16);
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let (cols, rows) = if self.size.0 > 0 { self.size } else { (80, 24) };
        let pair = native_pty_system()
            .openpty(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 })
            .map_err(|e| russh::Error::IO(std::io::Error::other(e.to_string())))?;
        let mut cmd = CommandBuilder::new(shell());
        cmd.env("TERM", "xterm-256color");
        let mut child =
            pair.slave.spawn_command(cmd).map_err(|e| russh::Error::IO(std::io::Error::other(e.to_string())))?;
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().unwrap();
        let writer = pair.master.take_writer().unwrap();
        self.ptys.lock().unwrap().insert(channel, Pty { master: pair.master, writer });
        let handle = session.handle();
        let ptys = self.ptys.clone();
        let rt = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let data = buf[..n].to_vec();
                        let h = handle.clone();
                        if rt.block_on(async move { h.data(channel, data).await }).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let handle = session.handle();
        std::thread::spawn(move || {
            let code = child.wait().map(|s| s.exit_code()).unwrap_or(1);
            std::thread::sleep(Duration::from_millis(100));
            ptys.lock().unwrap().remove(&channel);
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let _ = handle.exit_status_request(channel, code).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let _ = session.data(channel, format!("exec: {}\r\n", String::from_utf8_lossy(data)).into_bytes());
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], _s: &mut Session) -> Result<(), Self::Error> {
        if let Some(p) = self.ptys.lock().unwrap().get_mut(&channel) {
            let _ = p.writer.write_all(data);
            let _ = p.writer.flush();
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(p) = self.ptys.lock().unwrap().get(&channel) {
            let _ = p.master.resize(PtySize { rows: rows as u16, cols: cols as u16, pixel_width: 0, pixel_height: 0 });
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(2222);
    let key_path = std::path::Path::new("dev_sshd_host_key");
    let key = match std::fs::read_to_string(key_path).ok().and_then(|s| PrivateKey::from_openssh(s).ok()) {
        Some(k) => k,
        None => {
            let k = PrivateKey::random(&mut rand10::rng(), Algorithm::Ed25519).unwrap();
            std::fs::write(key_path, k.to_openssh(russh::keys::ssh_key::LineEnding::LF).unwrap().as_bytes()).unwrap();
            k
        }
    };
    println!("dev_sshd 127.0.0.1:{port}  host key {}", key.public_key().fingerprint(HashAlg::Sha256));
    println!("login: {USER} / {PASS}   |  keyboard-interactive: otp / 424242");
    let config = Arc::new(server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(300),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(3600)),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
    loop {
        let (sock, addr) = listener.accept().await.expect("accept");
        println!("koneksi dari {addr}");
        let cfg = config.clone();
        tokio::spawn(async move {
            if let Ok(s) = server::run_stream(cfg, sock, Conn::default()).await {
                let _ = s.await;
            }
        });
    }
}
