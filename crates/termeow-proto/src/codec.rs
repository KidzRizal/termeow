//! Framing: `u32 LE panjang | MessagePack`. Batas 16 MiB per frame.

use serde::{de::DeserializeOwned, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame terlalu besar: {0} byte")]
    TooLarge(usize),
    #[error("encode: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("decode: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
}

pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, CodecError> {
    let body = rmp_serde::to_vec_named(msg)?;
    if body.len() > MAX_FRAME {
        return Err(CodecError::TooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, CodecError> {
    Ok(rmp_serde::from_slice(body)?)
}

pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> Result<(), CodecError> {
    let buf = encode(msg)?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// `Ok(None)` saat EOF bersih di batas frame.
pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<Option<T>, CodecError> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(CodecError::TooLarge(n));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body).await?;
    Ok(Some(decode(&body)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;

    #[tokio::test]
    async fn roundtrip_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        let cmds = vec![
            Command::PtyWrite { session_id: 7, data: b"ls -la\r".to_vec() },
            Command::SessionOpen {
                session_id: 1,
                target: Target::Ssh(SshTarget {
                    address: "example.org".into(),
                    port: 22,
                    username: "root".into(),
                    auth: vec![Auth::Password(WireSecret::text("pw")), Auth::Prompt],
                    known_keys: vec![],
                    keepalive_secs: Some(30),
                    connect_timeout_secs: 15,
                    env: vec![],
                    jump: vec![],
                    charset: None,
                }),
                size: PtySize { cols: 80, rows: 24 },
            },
            Command::PromptAnswer { prompt_id: 3, answer: PromptAnswer::AcceptOnce },
            Command::Shutdown,
        ];
        for c in &cmds {
            write_frame(&mut a, c).await.unwrap();
        }
        drop(a);
        let mut got = vec![];
        while let Some(c) = read_frame::<_, Command>(&mut b).await.unwrap() {
            got.push(c);
        }
        assert_eq!(got, cmds);
    }

    #[tokio::test]
    async fn rejects_oversized_and_garbage() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(u32::MAX).to_le_bytes()).await.unwrap();
        assert!(matches!(read_frame::<_, Command>(&mut b).await, Err(CodecError::TooLarge(_))));
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&3u32.to_le_bytes()).await.unwrap();
        a.write_all(&[0xc1, 0xc1, 0xc1]).await.unwrap();
        assert!(matches!(read_frame::<_, Command>(&mut b).await, Err(CodecError::Decode(_))));
    }
}
