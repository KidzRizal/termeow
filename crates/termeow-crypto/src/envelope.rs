//! Entity envelope v1:
//! `version(1B=0x01) | key_version(u32 LE) | nonce(24B) | ciphertext || tag(16B)`
//! AAD = "termeow/entity/v1" | vault_id | entity_id | entity_type | revision.
//! Plaintext dipadding ke kelipatan 256 byte (padmé untuk > 4 KiB).

use crate::{CryptoError, Key256, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::Zeroizing;

pub const ENVELOPE_VERSION: u8 = 0x01;
const HEADER: usize = 1 + 4 + 24;

/// Data yang diikat ke ciphertext.
#[derive(Debug, Clone, Copy)]
pub struct EntityAad<'a> {
    pub vault_id: &'a str,
    pub entity_id: &'a str,
    pub entity_type: &'a str,
    pub revision: u64,
}

impl EntityAad<'_> {
    fn encode(&self) -> Vec<u8> {
        // Setiap bagian diberi panjang (u32 LE) supaya tidak ambigu.
        let mut v = b"termeow/entity/v1".to_vec();
        for part in [self.vault_id, self.entity_id, self.entity_type] {
            v.extend_from_slice(&(part.len() as u32).to_le_bytes());
            v.extend_from_slice(part.as_bytes());
        }
        v.extend_from_slice(&self.revision.to_le_bytes());
        v
    }
}

/// Panjang terpadding: kelipatan 256 hingga 4 KiB, padmé setelahnya.
fn padded_len(n: usize) -> usize {
    if n <= 4096 {
        return n.div_ceil(256).max(1) * 256;
    }
    // padmé (Nikitin et al.)
    let e = (usize::BITS - 1 - n.leading_zeros()) as usize; // floor(log2 n)
    let s = (usize::BITS - 1 - e.leading_zeros()) as usize + 1; // floor(log2 e)+1
    let last_bits = e - s;
    let mask = (1usize << last_bits) - 1;
    (n + mask) & !mask
}

/// Padding: plaintext | 0x80 | 0x00.. (ISO/IEC 7816-4).
fn pad(pt: &[u8]) -> Zeroizing<Vec<u8>> {
    let target = padded_len(pt.len() + 1);
    let mut v = Zeroizing::new(Vec::with_capacity(target));
    v.extend_from_slice(pt);
    v.push(0x80);
    v.resize(target, 0);
    v
}

fn unpad(mut v: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    while let Some(&b) = v.last() {
        v.pop();
        match b {
            0x00 => continue,
            0x80 => return Ok(v),
            _ => break,
        }
    }
    Err(CryptoError::Format("padding rusak"))
}

pub fn seal_entity(vk: &Key256, key_version: u32, aad: &EntityAad, plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(vk.as_bytes().into());
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let padded = pad(plaintext);
    let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: &padded, aad: &aad.encode() }).expect("encrypt");
    let mut out = Vec::with_capacity(HEADER + ct.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&key_version.to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Mengembalikan (key_version, plaintext).
pub fn open_entity(
    vk_for: impl Fn(u32) -> Option<Key256>,
    aad: &EntityAad,
    envelope: &[u8],
) -> Result<(u32, Zeroizing<Vec<u8>>)> {
    if envelope.len() < HEADER + 16 {
        return Err(CryptoError::Format("envelope terlalu pendek"));
    }
    if envelope[0] != ENVELOPE_VERSION {
        return Err(CryptoError::Version(envelope[0]));
    }
    let kv = u32::from_le_bytes(envelope[1..5].try_into().unwrap());
    let vk = vk_for(kv).ok_or(CryptoError::Format("key_version tidak dikenal"))?;
    let cipher = XChaCha20Poly1305::new(vk.as_bytes().into());
    let pt = cipher
        .decrypt(XNonce::from_slice(&envelope[5..29]), Payload { msg: &envelope[29..], aad: &aad.encode() })
        .map_err(|_| CryptoError::Decrypt)?;
    Ok((kv, unpad(Zeroizing::new(pt))?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aad(rev: u64) -> EntityAad<'static> {
        EntityAad { vault_id: "v1", entity_id: "e1", entity_type: "host", revision: rev }
    }

    #[test]
    fn roundtrip_and_binding() {
        let vk = Key256::random();
        let env = seal_entity(&vk, 1, &aad(3), b"hello");
        let (kv, pt) = open_entity(|v| (v == 1).then(|| vk.clone()), &aad(3), &env).unwrap();
        assert_eq!(kv, 1);
        assert_eq!(&pt[..], b"hello");
        // revisi berbeda (replay) harus gagal
        assert!(open_entity(|_| Some(vk.clone()), &aad(2), &env).is_err());
        // tipe berbeda harus gagal
        let other = EntityAad { entity_type: "group", ..aad(3) };
        assert!(open_entity(|_| Some(vk.clone()), &other, &env).is_err());
        // key_version tidak dikenal
        assert!(open_entity(|v| (v == 9).then(|| vk.clone()), &aad(3), &env).is_err());
        // versi envelope salah
        let mut bad = env.clone();
        bad[0] = 2;
        assert_eq!(open_entity(|_| Some(vk.clone()), &aad(3), &bad).unwrap_err(), CryptoError::Version(2));
    }

    #[test]
    fn padding_hides_length() {
        let vk = Key256::random();
        let a = seal_entity(&vk, 1, &aad(1), b"pw");
        let b = seal_entity(&vk, 1, &aad(1), b"a-much-longer-password-value");
        assert_eq!(a.len(), b.len());
        assert_eq!(a.len(), HEADER + 256 + 16);
        let big = vec![b'x'; 300];
        assert_eq!(seal_entity(&vk, 1, &aad(1), &big).len(), HEADER + 512 + 16);
    }

    #[test]
    fn padding_edge_cases() {
        for n in [0usize, 1, 254, 255, 256, 4095, 4096, 5000, 70000] {
            let pt: Vec<u8> = (0..n).map(|i| (i % 251) as u8 | 0x80).collect();
            let p = pad(&pt);
            assert!(p.len() > n);
            assert_eq!(&unpad(p).unwrap()[..], &pt[..]);
        }
        assert!(padded_len(5000) >= 5000);
        assert!(padded_len(70000) >= 70000 && padded_len(70000) < 70000 + 70000 / 8);
    }
}
