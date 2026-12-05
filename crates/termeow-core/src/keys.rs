//! Generate & inspeksi kunci SSH (KEY-01). Format OpenSSH; PuTTY .ppk diterima saat import.

use russh::keys::ssh_key::{self, Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    Rsa4096,
}

impl KeyKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ed25519" => Some(Self::Ed25519),
            "ecdsa-p256" => Some(Self::EcdsaP256),
            "ecdsa-p384" => Some(Self::EcdsaP384),
            "rsa-4096" => Some(Self::Rsa4096),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct KeyInfo {
    pub key_type: String,
    pub public_openssh: String,
    pub fingerprint_sha256: String,
    pub encrypted: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("format private key tidak dikenali: {0}")]
    Parse(String),
    #[error("passphrase diperlukan")]
    NeedPassphrase,
    #[error("passphrase salah")]
    WrongPassphrase,
    #[error("gagal membuat kunci: {0}")]
    Generate(String),
}

fn info(k: &PrivateKey, encrypted: bool) -> KeyInfo {
    let pk = k.public_key();
    KeyInfo {
        key_type: pk.algorithm().as_str().to_owned(),
        public_openssh: pk.to_openssh().unwrap_or_default(),
        fingerprint_sha256: pk.fingerprint(HashAlg::Sha256).to_string(),
        encrypted,
    }
}

/// Buat kunci baru. Mengembalikan (private PEM OpenSSH tanpa enkripsi, info).
/// Private key disimpan di vault yang sudah terenkripsi.
pub fn generate(kind: KeyKind, comment: &str) -> Result<(Zeroizing<String>, KeyInfo), KeyError> {
    let mut rng = rand10::rng();
    let mut key = match kind {
        KeyKind::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519),
        KeyKind::EcdsaP256 => PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }),
        KeyKind::EcdsaP384 => PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 }),
        KeyKind::Rsa4096 => ssh_key::private::RsaKeypair::random(&mut rng, 4096).map(PrivateKey::from),
    }
    .map_err(|e| KeyError::Generate(e.to_string()))?;
    key.set_comment(comment);
    let pem = key.to_openssh(LineEnding::LF).map_err(|e| KeyError::Generate(e.to_string()))?;
    let i = info(&key, false);
    Ok((Zeroizing::new(pem.to_string()), i))
}

/// Validasi private key (OpenSSH/PEM/PuTTY) dan ambil info publiknya.
pub fn inspect(pem: &str, passphrase: Option<&str>) -> Result<KeyInfo, KeyError> {
    let trimmed = pem.trim();
    // OpenSSH: kunci publik terbaca walau terenkripsi.
    if let Ok(k) = PrivateKey::from_openssh(trimmed) {
        if !k.is_encrypted() {
            return Ok(info(&k, false));
        }
        let Some(p) = passphrase.filter(|p| !p.is_empty()) else { return Err(KeyError::NeedPassphrase) };
        let dec = k.decrypt(p).map_err(|_| KeyError::WrongPassphrase)?;
        return Ok(info(&dec, true));
    }
    // PEM lama (PKCS#1/PKCS#8) atau PuTTY: lewat decoder russh.
    match russh::keys::decode_secret_key(trimmed, passphrase.filter(|p| !p.is_empty())) {
        Ok(k) => Ok(info(&k, passphrase.is_some_and(|p| !p.is_empty()))),
        Err(russh::keys::Error::KeyIsEncrypted) => Err(KeyError::NeedPassphrase),
        Err(e) if passphrase.is_some() => Err(KeyError::Parse(format!("{e} (passphrase salah?)"))),
        Err(e) => Err(KeyError::Parse(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_inspect_roundtrip() {
        for kind in [KeyKind::Ed25519, KeyKind::EcdsaP256, KeyKind::EcdsaP384] {
            let (pem, i) = generate(kind, "meow@test").unwrap();
            assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
            assert!(i.public_openssh.ends_with("meow@test"));
            assert!(i.fingerprint_sha256.starts_with("SHA256:"));
            let back = inspect(&pem, None).unwrap();
            assert_eq!(back.fingerprint_sha256, i.fingerprint_sha256);
            // dapat dipakai oleh decoder auth russh
            assert!(russh::keys::decode_secret_key(&pem, None).is_ok());
        }
        let (_, i) = generate(KeyKind::Ed25519, "x").unwrap();
        assert_eq!(i.key_type, "ssh-ed25519");
    }

    #[test]
    fn encrypted_key_requires_passphrase() {
        let (pem, i) = generate(KeyKind::Ed25519, "enc").unwrap();
        let k = PrivateKey::from_openssh(pem.as_str()).unwrap();
        let enc = k.encrypt(&mut rand10::rng(), "rahasia").unwrap();
        let enc_pem = enc.to_openssh(LineEnding::LF).unwrap();
        assert!(matches!(inspect(&enc_pem, None), Err(KeyError::NeedPassphrase)));
        assert!(matches!(inspect(&enc_pem, Some("salah")), Err(KeyError::WrongPassphrase)));
        let ok = inspect(&enc_pem, Some("rahasia")).unwrap();
        assert_eq!(ok.fingerprint_sha256, i.fingerprint_sha256);
        assert!(ok.encrypted);
    }

    #[test]
    fn garbage_rejected() {
        assert!(inspect("not a key", None).is_err());
        assert!(KeyKind::parse("dsa").is_none());
    }
}
