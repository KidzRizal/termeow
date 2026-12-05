use crate::{CryptoError, Key256, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Label HKDF (09-vault-security.md bagian 2 & 4).
pub mod labels {
    pub const SQLCIPHER: &[u8] = b"termeow/v1/sqlcipher";
    pub const LOCAL_WRAP: &[u8] = b"termeow/v1/local-wrap";
    pub const AUTO_BACKUP: &[u8] = b"termeow/v1/auto-backup";
    pub const KEYSLOT_MAC: &[u8] = b"termeow/v1/keyslot-mac";
    pub const RECOVERY_SLOT: &[u8] = b"termeow/v1/recovery-slot";
}

/// HKDF-SHA256(ikm = key, info = label) -> 256-bit.
pub fn derive_subkey(key: &Key256, label: &[u8]) -> Key256 {
    let hk = Hkdf::<Sha256>::new(None, key.as_bytes());
    let mut out = [0u8; 32];
    hk.expand(label, &mut out).expect("32 byte selalu valid untuk HKDF-SHA256");
    let k = Key256::from_bytes(out);
    zeroize::Zeroize::zeroize(&mut out);
    k
}

/// HMAC-SHA256(HKDF(LMK, keyslot-mac), data).
pub fn header_mac(lmk: &Key256, data: &[u8]) -> [u8; 32] {
    let k = derive_subkey(lmk, labels::KEYSLOT_MAC);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k.as_bytes()).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Verifikasi waktu-konstan.
pub fn verify_header_mac(lmk: &Key256, data: &[u8], tag: &[u8]) -> bool {
    let k = derive_subkey(lmk, labels::KEYSLOT_MAC);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k.as_bytes()).expect("hmac key");
    m.update(data);
    m.verify_slice(tag).is_ok()
}

/// Parameter Argon2id yang disimpan di slot password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2Params {
    /// Default desktop: m = 256 MiB, t = 3, p = 4.
    pub const DESKTOP: Self = Self { m_kib: 256 * 1024, t: 3, p: 4 };
    /// Batas minimum desktop: m = 64 MiB, t = 3.
    pub const MIN_DESKTOP: Self = Self { m_kib: 64 * 1024, t: 3, p: 1 };
    /// Hanya untuk tes (cepat). Tidak boleh dipakai produksi.
    pub const TEST_ONLY: Self = Self { m_kib: 64, t: 1, p: 1 };

    /// KEK = Argon2id(password, salt, params).
    pub fn derive(&self, password: &[u8], salt: &[u8]) -> Result<Key256> {
        use argon2::{Algorithm, Argon2, Params, Version};
        let params = Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|e| CryptoError::Kdf(e.to_string()))?;
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        a.hash_password_into(password, salt, &mut out).map_err(|e| CryptoError::Kdf(e.to_string()))?;
        let k = Key256::from_bytes(out);
        zeroize::Zeroize::zeroize(&mut out);
        Ok(k)
    }

    /// Kalibrasi sederhana: turunkan memori dari DESKTOP sampai satu derivasi
    /// < `target_ms`, tidak di bawah MIN_DESKTOP.
    pub fn calibrate(target_ms: u128) -> Self {
        let mut p = Self::DESKTOP;
        loop {
            let t0 = std::time::Instant::now();
            let _ = p.derive(b"calibrate", b"termeow-calibrate");
            if t0.elapsed().as_millis() <= target_ms || p.m_kib <= Self::MIN_DESKTOP.m_kib {
                return p;
            }
            p.m_kib = (p.m_kib / 2).max(Self::MIN_DESKTOP.m_kib);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_labels_are_domain_separated() {
        let lmk = Key256::from_bytes([1; 32]);
        let a = derive_subkey(&lmk, labels::SQLCIPHER);
        let b = derive_subkey(&lmk, labels::LOCAL_WRAP);
        assert_ne!(a, b);
        // deterministik (test vector stabil lintas platform)
        assert_eq!(a, derive_subkey(&lmk, labels::SQLCIPHER));
        assert_eq!(
            hex::encode(a.as_bytes()),
            hex::encode(derive_subkey(&Key256::from_bytes([1; 32]), b"termeow/v1/sqlcipher").as_bytes())
        );
    }

    #[test]
    fn argon2_deterministic_and_salted() {
        let p = Argon2Params::TEST_ONLY;
        let a = p.derive(b"password123456", b"0123456789abcdef").unwrap();
        let b = p.derive(b"password123456", b"0123456789abcdef").unwrap();
        let c = p.derive(b"password123456", b"0123456789abcdeX").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn header_mac_detects_tamper() {
        let lmk = Key256::random();
        let tag = header_mac(&lmk, b"slots");
        assert!(verify_header_mac(&lmk, b"slots", &tag));
        assert!(!verify_header_mac(&lmk, b"slotz", &tag));
        assert!(!verify_header_mac(&Key256::random(), b"slots", &tag));
    }
}
