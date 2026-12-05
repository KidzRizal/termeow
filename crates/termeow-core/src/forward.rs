//! Port forwarding (PFW-01): local (-L), remote (-R), dynamic SOCKS5 (-D).
//! Satu sesi = satu rule di atas satu koneksi SSH (bisa lewat jump host).
//! Bind default 127.0.0.1; konfirmasi 0.0.0.0 dilakukan di UI (US-05 AC2).

use crate::ctx::Ctx;
use crate::ssh::{self, SshHandle};
use crate::SessionInput;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use termeow_proto::{ErrorKind, Event, ForwardKind, ForwardRule, LogLevel, SessionId, SessionInfo, SshTarget};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub(crate) async fn run_session(
    ctx: Arc<Ctx>,
    sid: SessionId,
    t: SshTarget,
    rule: ForwardRule,
    mut input: mpsc::UnboundedReceiver<SessionInput>,
) {
    if rule.kind != ForwardKind::Dynamic && (rule.dest_host.is_empty() || rule.dest_port == 0) {
        return ssh::fail(&ctx, sid, ErrorKind::Other, "Tujuan forward belum diisi");
    }
    let Some(mut conn) = ssh::connect(&ctx, sid, &t, &mut input).await else { return };
    let h = conn.handle.clone();
    let active = Arc::new(AtomicU32::new(0));

    // Siapkan sisi listen.
    let mut listener = None;
    let bound_port;
    match rule.kind {
        ForwardKind::Local | ForwardKind::Dynamic => {
            match TcpListener::bind((rule.bind_host.as_str(), rule.bind_port)).await {
                Ok(l) => {
                    bound_port = l.local_addr().map(|a| a.port()).unwrap_or(rule.bind_port);
                    listener = Some(l);
                }
                Err(e) => {
                    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
                    return ssh::fail(
                        &ctx,
                        sid,
                        ErrorKind::Other,
                        format!("Tidak bisa listen di {}:{}: {e}", rule.bind_host, rule.bind_port),
                    );
                }
            }
        }
        ForwardKind::Remote => match h.tcpip_forward(rule.bind_host.clone(), rule.bind_port as u32).await {
            Ok(p) => bound_port = if p != 0 { p as u16 } else { rule.bind_port },
            Err(e) => {
                let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
                return ssh::fail(
                    &ctx,
                    sid,
                    ErrorKind::Other,
                    format!("Server menolak remote forward {}:{}: {e}", rule.bind_host, rule.bind_port),
                );
            }
        },
    }
    ctx.emit(Event::SessionReady {
        session_id: sid,
        info: SessionInfo { server_banner: conn.banner.clone(), kex: None, cipher: None },
    });
    ctx.emit(Event::ForwardListening { session_id: sid, bound_port });

    let mut closed_by_user = false;
    loop {
        tokio::select! {
            acc = async { listener.as_ref().unwrap().accept().await }, if listener.is_some() => {
                let Ok((sock, peer)) = acc else { continue };
                let _ = sock.set_nodelay(true);
                let (ctx2, h2, rule2, act) = (ctx.clone(), h.clone(), rule.clone(), active.clone());
                tokio::spawn(async move {
                    count(&ctx2, sid, &act, 1);
                    let r = match rule2.kind {
                        ForwardKind::Local => local_conn(&h2, sock, peer, &rule2.dest_host, rule2.dest_port).await,
                        _ => socks_conn(&h2, sock, peer).await,
                    };
                    if let Err(e) = r {
                        ctx2.log(Some(sid), LogLevel::Debug, format!("forward {peer}: {e}"));
                    }
                    count(&ctx2, sid, &act, -1);
                });
            }
            ch = conn.forwarded.recv(), if rule.kind == ForwardKind::Remote => {
                let Some(ch) = ch else { break };
                let (ctx2, rule2, act) = (ctx.clone(), rule.clone(), active.clone());
                tokio::spawn(async move {
                    count(&ctx2, sid, &act, 1);
                    match TcpStream::connect((rule2.dest_host.as_str(), rule2.dest_port)).await {
                        Ok(mut sock) => {
                            let mut st = ch.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut st, &mut sock).await;
                        }
                        Err(e) => ctx2.log(Some(sid), LogLevel::Warn, format!("remote forward: tujuan {}:{} gagal: {e}", rule2.dest_host, rule2.dest_port)),
                    }
                    count(&ctx2, sid, &act, -1);
                });
            }
            inp = input.recv() => match inp {
                Some(SessionInput::Close) | None => { closed_by_user = true; break; }
                Some(_) => {}
            },
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                if h.is_closed() { break; }
            }
        }
    }
    drop(listener);
    if rule.kind == ForwardKind::Remote && !h.is_closed() {
        let _ = h.cancel_tcpip_forward(rule.bind_host.clone(), bound_port as u32).await;
    }
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    let lost = !closed_by_user && ssh::connection_dropped(&h).await;
    ctx.emit(Event::SessionExit {
        session_id: sid,
        status: None,
        reason: if lost { "koneksi terputus".into() } else { "dihentikan".into() },
        lost,
    });
}

fn count(ctx: &Ctx, sid: SessionId, a: &AtomicU32, d: i32) {
    let n = if d > 0 { a.fetch_add(1, Ordering::Relaxed) + 1 } else { a.fetch_sub(1, Ordering::Relaxed) - 1 };
    ctx.emit(Event::ForwardConnections { session_id: sid, active: n });
}

async fn local_conn(
    h: &SshHandle,
    mut sock: TcpStream,
    peer: std::net::SocketAddr,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let ch = h
        .channel_open_direct_tcpip(host.to_string(), port as u32, peer.ip().to_string(), peer.port() as u32)
        .await
        .map_err(|e| e.to_string())?;
    let mut st = ch.into_stream();
    tokio::io::copy_bidirectional(&mut st, &mut sock).await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn socks_conn(h: &SshHandle, mut sock: TcpStream, peer: std::net::SocketAddr) -> Result<(), String> {
    let (host, port) = socks5_handshake(&mut sock).await.map_err(|e| e.to_string())?;
    match h.channel_open_direct_tcpip(host.clone(), port as u32, peer.ip().to_string(), peer.port() as u32).await {
        Ok(ch) => {
            // sukses; BND.ADDR 0.0.0.0:0
            sock.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.map_err(|e| e.to_string())?;
            let mut st = ch.into_stream();
            tokio::io::copy_bidirectional(&mut st, &mut sock).await.map_err(|e| e.to_string())?;
            Ok(())
        }
        Err(e) => {
            let _ = sock.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await; // connection refused
            Err(format!("{host}:{port}: {e}"))
        }
    }
}

/// SOCKS5 (RFC 1928) tanpa autentikasi, hanya CONNECT. Mengembalikan tujuan.
pub async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> std::io::Result<(String, u16)> {
    use std::io::{Error, ErrorKind as K};
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Err(Error::new(K::InvalidData, "bukan SOCKS5"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?;
        return Err(Error::new(K::InvalidData, "tidak ada metode no-auth"));
    }
    s.write_all(&[5, 0]).await?;
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?; // command not supported
        return Err(Error::new(K::InvalidData, "hanya CONNECT"));
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            s.read_exact(&mut d).await?;
            String::from_utf8(d).map_err(|_| Error::new(K::InvalidData, "domain bukan UTF-8"))?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(Error::new(K::InvalidData, "tipe alamat tidak didukung"));
        }
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    Ok((host, u16::from_be_bytes(p)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn socks5_parses_domain_and_ipv4() {
        let (mut a, mut b) = tokio::io::duplex(256);
        let t = tokio::spawn(async move { socks5_handshake(&mut b).await });
        a.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        a.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [5, 0]);
        let mut req = vec![5, 1, 0, 3, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&443u16.to_be_bytes());
        a.write_all(&req).await.unwrap();
        assert_eq!(t.await.unwrap().unwrap(), ("example.com".into(), 443));

        let (mut a, mut b) = tokio::io::duplex(256);
        let t = tokio::spawn(async move { socks5_handshake(&mut b).await });
        a.write_all(&[5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 7, 0, 22]).await.unwrap();
        assert_eq!(t.await.unwrap().unwrap(), ("10.0.0.7".into(), 22));
    }

    #[tokio::test]
    async fn socks5_rejects_bind_and_auth_only() {
        let (mut a, mut b) = tokio::io::duplex(256);
        let t = tokio::spawn(async move { socks5_handshake(&mut b).await });
        a.write_all(&[5, 1, 2]).await.unwrap(); // hanya user/pass
        assert!(t.await.unwrap().is_err());
        let (mut a, mut b) = tokio::io::duplex(256);
        let t = tokio::spawn(async move { socks5_handshake(&mut b).await });
        a.write_all(&[5, 1, 0, 5, 2, 0, 1, 1, 2, 3, 4, 0, 80]).await.unwrap(); // BIND
        assert!(t.await.unwrap().is_err());
    }
}
