//! Backup terenkripsi `.tmeow-backup` (VLT-09, 09 bagian 8) memakai age v1.
//!
//! payload = CBOR { format, version, created_at, app_version, entities: [{id, type, revision, data}] }
//! - `data` = CBOR entity yang sudah didekripsi dari envelope, lalu seluruh payload
//!   dienkripsi ulang sebagai satu kesatuan: bisa direstore di perangkat/platform
//!   mana pun tanpa LMK lama.
//! - Penerima: password backup (age scrypt) dan/atau recovery key (identitas age
//!   X25519 yang diturunkan deterministik dari RK).

use crate::{Result, VaultError};
use age::secrecy::SecretString as AgeSecret;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use termeow_crypto::{derive_subkey, RecoveryKey};

pub const FORMAT: &str = "termeow-backup";
pub const VERSION: u32 = 1;
/// Batas ukuran file backup yang diterima (DoS pada CBOR/age).
pub const MAX_BACKUP_BYTES: usize = 256 * 1024 * 1024;
/// Work factor scrypt minimal sesuai 09 §8 (2^18). Tes boleh lebih rendah.
pub const SCRYPT_LOG_N: u8 = 18;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupEntity {
    pub id: String,
    #[serde(rename = "type")]
    pub entity_type: String,
    pub revision: u64,
    #[serde(with = "serde_bytes_vec")]
    pub data: Vec<u8>,
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let v = ciborium::Value::deserialize(d)?;
        match v {
            ciborium::Value::Bytes(b) => Ok(b),
            _ => Err(serde::de::Error::custom("data harus bytes")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Payload {
    pub format: String,
    pub version: u32,
    pub created_at: i64,
    pub app_version: String,
    pub source_vault_id: String,
    pub entities: Vec<BackupEntity>,
}

impl Drop for Payload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for e in &mut self.entities {
            e.data.zeroize();
        }
    }
}

/// Ringkasan untuk preview restore (jumlah per tipe).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Preview {
    pub created_at: i64,
    pub app_version: String,
    pub counts: Vec<(String, usize)>,
}

impl Payload {
    pub fn preview(&self) -> Preview {
        let mut counts: Vec<(String, usize)> = vec![];
        for e in &self.entities {
            match counts.iter_mut().find(|(t, _)| *t == e.entity_type) {
                Some(c) => c.1 += 1,
                None => counts.push((e.entity_type.clone(), 1)),
            }
        }
        counts.sort();
        Preview { created_at: self.created_at, app_version: self.app_version.clone(), counts }
    }
}

/// Identitas age X25519 deterministik dari recovery key.
pub fn recovery_identity(rk: &RecoveryKey) -> age::x25519::Identity {
    identity_from_key(&derive_subkey(&rk.slot_kek(), b"termeow/v1/backup-age-x25519"))
}

/// Identitas age X25519 dari kunci 256-bit (scalar X25519 di-clamp oleh age).
pub fn identity_from_key(k: &termeow_crypto::Key256) -> age::x25519::Identity {
    bech32_secret(k.as_bytes()).parse().expect("bech32 age secret key valid")
}

/// Enkripsi bytes polos ke satu penerima X25519 (backup otomatis).
pub fn encrypt_to(r: &age::x25519::Recipient, pt: &[u8]) -> Result<Vec<u8>> {
    let enc = age::Encryptor::with_recipients(std::iter::once(r as &dyn age::Recipient))
        .map_err(|e| VaultError::Invalid(e.to_string()))?;
    let mut out = vec![];
    let mut w = enc.wrap_output(&mut out).map_err(VaultError::Io)?;
    w.write_all(pt).map_err(VaultError::Io)?;
    w.finish().map_err(VaultError::Io)?;
    Ok(out)
}

pub fn decrypt_with(file: &[u8], id: &age::x25519::Identity) -> Result<Payload> {
    if file.len() > MAX_BACKUP_BYTES {
        return Err(VaultError::Corrupt("file backup terlalu besar".into()));
    }
    let dec = age::Decryptor::new(file).map_err(|e| VaultError::Corrupt(e.to_string()))?;
    let mut r = dec
        .decrypt(std::iter::once(id as &dyn age::Identity))
        .map_err(|_| VaultError::Corrupt("backup otomatis bukan milik vault ini".into()))?;
    finish_payload(&mut r)
}

fn finish_payload(reader: &mut impl Read) -> Result<Payload> {
    let mut pt = zeroize::Zeroizing::new(Vec::new());
    reader
        .take(MAX_BACKUP_BYTES as u64 + 1)
        .read_to_end(&mut pt)
        .map_err(|e| VaultError::Corrupt(format!("backup rusak (MAC gagal): {e}")))?;
    let p: Payload = ciborium::from_reader(pt.as_slice()).map_err(|e| VaultError::Corrupt(e.to_string()))?;
    if p.format != FORMAT {
        return Err(VaultError::Corrupt("format backup salah".into()));
    }
    if p.version != VERSION {
        return Err(VaultError::Corrupt(format!("versi backup {} tidak didukung", p.version)));
    }
    Ok(p)
}

/// Encode 32 byte sebagai `AGE-SECRET-KEY-1...` (bech32, huruf besar).
fn bech32_secret(key: &[u8; 32]) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let hrp = "age-secret-key-";
    // konversi 8-bit -> 5-bit
    let mut data = vec![];
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in key {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let polymod = |v: &[u8]| {
        const G: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        let mut chk = 1u32;
        for &x in v {
            let top = chk >> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ x as u32;
            for (i, g) in G.iter().enumerate() {
                if (top >> i) & 1 == 1 {
                    chk ^= g;
                }
            }
        }
        chk
    };
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v.extend(&data);
    v.extend([0u8; 6]);
    let pm = polymod(&v) ^ 1;
    let mut out = format!("{hrp}1");
    for d in &data {
        out.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        out.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    out.to_uppercase()
}

pub enum Recipient<'a> {
    Password(&'a str),
    RecoveryKey(&'a RecoveryKey),
}

pub fn encrypt(payload: &Payload, recipients: &[Recipient], scrypt_log_n: u8) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(VaultError::Invalid("backup butuh minimal satu penerima".into()));
    }
    let mut pt = zeroize::Zeroizing::new(Vec::new());
    ciborium::into_writer(payload, &mut *pt).map_err(|e| VaultError::Invalid(e.to_string()))?;
    let mut rs: Vec<Box<dyn age::Recipient + Send>> = vec![];
    for r in recipients {
        match r {
            Recipient::Password(p) => {
                if p.chars().count() < crate::MIN_PASSWORD_LEN {
                    return Err(VaultError::Invalid(format!(
                        "password backup minimal {} karakter",
                        crate::MIN_PASSWORD_LEN
                    )));
                }
                let mut sr = age::scrypt::Recipient::new(AgeSecret::from(p.to_string()));
                sr.set_work_factor(scrypt_log_n);
                rs.push(Box::new(sr));
            }
            Recipient::RecoveryKey(rk) => rs.push(Box::new(recovery_identity(rk).to_public())),
        }
    }
    // age: penerima scrypt harus satu-satunya penerima dalam satu file.
    if rs.len() > 1 && recipients.iter().any(|r| matches!(r, Recipient::Password(_))) {
        return Err(VaultError::Invalid("password backup tidak bisa digabung dengan penerima lain".into()));
    }
    let enc = age::Encryptor::with_recipients(rs.iter().map(|r| r.as_ref() as &dyn age::Recipient))
        .map_err(|e| VaultError::Invalid(e.to_string()))?;
    let mut out = vec![];
    let mut w = enc.wrap_output(&mut out).map_err(VaultError::Io)?;
    w.write_all(&pt).map_err(VaultError::Io)?;
    w.finish().map_err(VaultError::Io)?;
    Ok(out)
}

pub enum Secret<'a> {
    Password(&'a str),
    RecoveryKey(&'a RecoveryKey),
}

pub fn decrypt(file: &[u8], secret: Secret) -> Result<Payload> {
    if file.len() > MAX_BACKUP_BYTES {
        return Err(VaultError::Corrupt("file backup terlalu besar".into()));
    }
    let dec = age::Decryptor::new(file).map_err(|e| VaultError::Corrupt(format!("bukan file backup Termeow: {e}")))?;
    let wrong = || match secret {
        Secret::Password(_) => VaultError::WrongPassword,
        Secret::RecoveryKey(_) => VaultError::WrongRecoveryKey,
    };
    let mut reader = match &secret {
        Secret::Password(p) => {
            let mut id = age::scrypt::Identity::new(AgeSecret::from(p.to_string()));
            id.set_max_work_factor(22);
            dec.decrypt(std::iter::once(&id as &dyn age::Identity))
        }
        Secret::RecoveryKey(rk) => {
            let id = recovery_identity(rk);
            dec.decrypt(std::iter::once(&id as &dyn age::Identity))
        }
    }
    .map_err(|e| match e {
        age::DecryptError::DecryptionFailed
        | age::DecryptError::NoMatchingKeys
        | age::DecryptError::KeyDecryptionFailed => wrong(),
        other => VaultError::Corrupt(other.to_string()),
    })?;
    finish_payload(&mut reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> Payload {
        Payload {
            format: FORMAT.into(),
            version: VERSION,
            created_at: 1,
            app_version: "0.1.0".into(),
            source_vault_id: "v".into(),
            entities: vec![
                BackupEntity { id: "a".into(), entity_type: "host".into(), revision: 2, data: vec![1, 2, 3] },
                BackupEntity { id: "b".into(), entity_type: "host".into(), revision: 1, data: vec![4] },
                BackupEntity { id: "c".into(), entity_type: "tag".into(), revision: 1, data: vec![] },
            ],
        }
    }

    /// Tulis contoh untuk uji interop dengan age CLI: TERMEOW_AGE_OUT=<dir>
    #[test]
    fn write_interop_samples() {
        let Some(dir) = std::env::var_os("TERMEOW_AGE_OUT") else { return };
        let dir = std::path::PathBuf::from(dir);
        let rk = RecoveryKey::generate();
        std::fs::write(
            dir.join("pw.age"),
            encrypt(&payload(), &[Recipient::Password("kata sandi backup")], 18).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("rk.age"), encrypt(&payload(), &[Recipient::RecoveryKey(&rk)], 18).unwrap()).unwrap();
        let id = recovery_identity(&rk);
        use age::secrecy::ExposeSecret;
        std::fs::write(dir.join("rk.key"), id.to_string().expose_secret()).unwrap();
        std::fs::write(dir.join("payload.cbor"), {
            let mut v = vec![];
            ciborium::into_writer(&payload(), &mut v).unwrap();
            v
        })
        .unwrap();
    }

    #[test]
    fn recovery_key_identity_is_deterministic_and_valid() {
        let rk = RecoveryKey::generate();
        let a = recovery_identity(&rk).to_public().to_string();
        let b = recovery_identity(&RecoveryKey::parse(&rk.words().join(" ")).unwrap()).to_public().to_string();
        assert_eq!(a, b);
        assert!(a.starts_with("age1"));
        assert_ne!(a, recovery_identity(&RecoveryKey::generate()).to_public().to_string());
    }

    #[test]
    fn password_roundtrip_and_wrong_password() {
        let f = encrypt(&payload(), &[Recipient::Password("kata sandi backup")], 10).unwrap();
        assert!(f.starts_with(b"age-encryption.org/v1\n"));
        let p = decrypt(&f, Secret::Password("kata sandi backup")).unwrap();
        assert_eq!(p, payload());
        assert_eq!(p.preview().counts, vec![("host".into(), 2), ("tag".into(), 1)]);
        assert!(matches!(decrypt(&f, Secret::Password("salah salah salah")), Err(VaultError::WrongPassword)));
        assert!(encrypt(&payload(), &[Recipient::Password("pendek")], 10).is_err());
    }

    #[test]
    fn recovery_key_roundtrip_and_tamper() {
        let rk = RecoveryKey::generate();
        let mut f = encrypt(&payload(), &[Recipient::RecoveryKey(&rk)], 10).unwrap();
        assert_eq!(decrypt(&f, Secret::RecoveryKey(&rk)).unwrap(), payload());
        assert!(matches!(
            decrypt(&f, Secret::RecoveryKey(&RecoveryKey::generate())),
            Err(VaultError::WrongRecoveryKey)
        ));
        let n = f.len();
        f[n - 5] ^= 1;
        assert!(matches!(decrypt(&f, Secret::RecoveryKey(&rk)), Err(VaultError::Corrupt(_))));
        assert!(matches!(decrypt(b"bukan backup", Secret::RecoveryKey(&rk)), Err(VaultError::Corrupt(_))));
    }
}
