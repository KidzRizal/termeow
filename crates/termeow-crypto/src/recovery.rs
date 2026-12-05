//! Recovery key: 256-bit acak, ditampilkan sebagai 24 kata BIP39 (Inggris).

use crate::{derive_subkey, labels, CryptoError, Key256, Result};
use rand::seq::index::sample;
use zeroize::Zeroizing;

pub const RECOVERY_WORDS: usize = 24;

pub struct RecoveryKey(Key256);

impl RecoveryKey {
    pub fn generate() -> Self {
        Self(Key256::random())
    }

    pub fn words(&self) -> Zeroizing<Vec<String>> {
        let m = bip39::Mnemonic::from_entropy(self.0.as_bytes()).expect("32 byte entropy valid");
        Zeroizing::new(m.words().map(str::to_owned).collect())
    }

    /// Parse dari teks bebas (spasi/baris baru, huruf besar/kecil diabaikan).
    pub fn parse(text: &str) -> Result<Self> {
        let norm = Zeroizing::new(text.split_whitespace().map(|w| w.to_lowercase()).collect::<Vec<_>>().join(" "));
        if norm.split(' ').count() != RECOVERY_WORDS {
            return Err(CryptoError::Recovery);
        }
        let m =
            bip39::Mnemonic::parse_in(bip39::Language::English, norm.as_str()).map_err(|_| CryptoError::Recovery)?;
        let (ent, len) = m.to_entropy_array();
        let k = Key256::from_slice(&ent[..len]).ok_or(CryptoError::Recovery)?;
        Ok(Self(k))
    }

    /// KEK untuk slot `recovery`.
    pub fn slot_kek(&self) -> Key256 {
        derive_subkey(&self.0, labels::RECOVERY_SLOT)
    }

    /// Indeks 3 kata acak (0-based, terurut) untuk konfirmasi onboarding.
    pub fn challenge_indices() -> [usize; 3] {
        let mut v = sample(&mut rand::rngs::OsRng, RECOVERY_WORDS, 3).into_vec();
        v.sort_unstable();
        [v[0], v[1], v[2]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_roundtrip() {
        let rk = RecoveryKey::generate();
        let words = rk.words();
        assert_eq!(words.len(), 24);
        let text = words.join("  \n").to_uppercase();
        let back = RecoveryKey::parse(&text).unwrap();
        assert_eq!(back.slot_kek(), rk.slot_kek());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(RecoveryKey::parse("abandon abandon").is_err());
        let rk = RecoveryKey::generate();
        let mut w = rk.words().clone();
        // ganti kata terakhir → checksum salah (hampir pasti)
        w[23] = if w[23] == "zoo" { "abandon".into() } else { "zoo".into() };
        let r = RecoveryKey::parse(&w.join(" "));
        if let Ok(k) = r {
            assert_ne!(k.slot_kek(), rk.slot_kek());
        }
    }

    #[test]
    fn challenge_is_three_distinct_sorted() {
        for _ in 0..50 {
            let c = RecoveryKey::challenge_indices();
            assert!(c[0] < c[1] && c[1] < c[2] && c[2] < 24);
        }
    }
}
