//! Primitive kripto Termeow (09-vault-security.md).
//!
//! Hanya primitive standar: XChaCha20-Poly1305, Argon2id, HKDF-SHA256,
//! HMAC-SHA256, BIP39 untuk recovery key. Setiap format punya byte versi.

mod envelope;
mod kdf;
mod key;
mod recovery;

pub use envelope::{open_entity, seal_entity, EntityAad, ENVELOPE_VERSION};
pub use kdf::{derive_subkey, header_mac, labels, verify_header_mac, Argon2Params};
pub use key::{Key256, SecretString};
pub use recovery::{RecoveryKey, RECOVERY_WORDS};

/// Kesalahan kripto. Pesan sengaja tidak memuat material rahasia.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("dekripsi gagal (kunci salah atau data rusak)")]
    Decrypt,
    #[error("format tidak dikenal: {0}")]
    Format(&'static str),
    #[error("versi tidak didukung: {0}")]
    Version(u8),
    #[error("KDF gagal: {0}")]
    Kdf(String),
    #[error("recovery key tidak valid")]
    Recovery,
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Bungkus `plaintext` (mis. LMK atau VK) dengan `kek` + AAD.
/// Format: nonce(24B) | ciphertext || tag(16B).
pub fn wrap(kek: &Key256, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use rand::RngCore;
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .expect("encrypt tidak bisa gagal untuk ukuran wajar");
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Kebalikan [`wrap`].
pub fn unwrap(kek: &Key256, wrapped: &[u8], aad: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    if wrapped.len() < 24 + 16 {
        return Err(CryptoError::Format("wrapped terlalu pendek"));
    }
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let (nonce, ct) = wrapped.split_at(24);
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(zeroize::Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// Bungkus satu kunci 256-bit.
pub fn wrap_key(kek: &Key256, key: &Key256, aad: &[u8]) -> Vec<u8> {
    wrap(kek, key.as_bytes(), aad)
}

/// Buka bungkusan satu kunci 256-bit.
pub fn unwrap_key(kek: &Key256, wrapped: &[u8], aad: &[u8]) -> Result<Key256> {
    let pt = unwrap(kek, wrapped, aad)?;
    Key256::from_slice(&pt).ok_or(CryptoError::Format("panjang kunci salah"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_roundtrip_and_aad_binding() {
        let kek = Key256::random();
        let k = Key256::random();
        let w = wrap_key(&kek, &k, b"slot-a");
        assert_eq!(unwrap_key(&kek, &w, b"slot-a").unwrap(), k);
        assert_eq!(unwrap_key(&kek, &w, b"slot-b"), Err(CryptoError::Decrypt));
        assert_eq!(unwrap_key(&Key256::random(), &w, b"slot-a"), Err(CryptoError::Decrypt));
        let mut bad = w.clone();
        bad[30] ^= 1;
        assert_eq!(unwrap_key(&kek, &bad, b"slot-a"), Err(CryptoError::Decrypt));
        assert!(unwrap_key(&kek, &w[..20], b"slot-a").is_err());
    }
}
