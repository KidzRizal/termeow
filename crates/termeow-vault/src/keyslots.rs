//! File `vault.keyslots` (CBOR, versi 1), gaya LUKS. Lihat 09 bagian 4.

use crate::{Result, VaultError};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use termeow_crypto::{header_mac, unwrap_key, verify_header_mac, wrap_key, Argon2Params, Key256, RecoveryKey};

pub const MAGIC: &str = "TMEOW-KS";
pub const VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    Standard,
    Protected,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotType {
    Os,
    Password,
    Recovery,
    Biometric,
    Fido2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    pub alg: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    #[serde(with = "serde_bytes_vec")]
    pub salt: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot {
    pub id: String,
    #[serde(rename = "type")]
    pub slot_type: SlotType,
    pub kdf: Option<Kdf>,
    #[serde(with = "serde_bytes_vec")]
    pub wrapped_lmk: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySlots {
    pub magic: String,
    pub version: u8,
    pub vault_db_id: String,
    pub created_at: i64,
    pub mode: SecurityMode,
    pub slots: Vec<Slot>,
    #[serde(with = "serde_bytes_vec")]
    pub header_mac: Vec<u8>,
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let b: ciborium::value::Value = Deserialize::deserialize(d)?;
        match b {
            ciborium::value::Value::Bytes(b) => Ok(b),
            _ => Err(serde::de::Error::custom("expected bytes")),
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn slot_aad(vault_db_id: &str, slot_id: &str, t: SlotType) -> Vec<u8> {
    let t = match t {
        SlotType::Os => "os",
        SlotType::Password => "password",
        SlotType::Recovery => "recovery",
        SlotType::Biometric => "biometric",
        SlotType::Fido2 => "fido2",
    };
    format!("termeow/keyslot/v1|{vault_db_id}|{slot_id}|{t}").into_bytes()
}

fn random_salt() -> Vec<u8> {
    use rand::RngCore;
    let mut s = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut s);
    s
}

impl KeySlots {
    pub fn new(mode: SecurityMode) -> Self {
        Self {
            magic: MAGIC.into(),
            version: VERSION,
            vault_db_id: uuid::Uuid::now_v7().to_string(),
            created_at: now(),
            mode,
            slots: vec![],
            header_mac: vec![],
        }
    }

    /// Byte kanonik yang di-MAC (semua kecuali header_mac).
    fn canonical(&self) -> Vec<u8> {
        let mut c = self.clone();
        c.header_mac.clear();
        let mut out = vec![];
        ciborium::into_writer(&c, &mut out).expect("cbor");
        out
    }

    pub fn seal(&mut self, lmk: &Key256) {
        self.header_mac = header_mac(lmk, &self.canonical()).to_vec();
    }

    pub fn verify(&self, lmk: &Key256) -> bool {
        verify_header_mac(lmk, &self.canonical(), &self.header_mac)
    }

    pub fn add_password_slot(&mut self, lmk: &Key256, password: &str, params: Argon2Params) -> Result<()> {
        let salt = random_salt();
        let kek = params.derive(password.as_bytes(), &salt)?;
        let id = uuid::Uuid::now_v7().to_string();
        let wrapped = wrap_key(&kek, lmk, &slot_aad(&self.vault_db_id, &id, SlotType::Password));
        self.slots.retain(|s| s.slot_type != SlotType::Password);
        self.slots.push(Slot {
            id,
            slot_type: SlotType::Password,
            kdf: Some(Kdf { alg: "argon2id".into(), m_kib: params.m_kib, t: params.t, p: params.p, salt }),
            wrapped_lmk: wrapped,
            created_at: now(),
        });
        Ok(())
    }

    pub fn add_recovery_slot(&mut self, lmk: &Key256, rk: &RecoveryKey) {
        let id = uuid::Uuid::now_v7().to_string();
        let wrapped = wrap_key(&rk.slot_kek(), lmk, &slot_aad(&self.vault_db_id, &id, SlotType::Recovery));
        self.slots.retain(|s| s.slot_type != SlotType::Recovery);
        self.slots.push(Slot { id, slot_type: SlotType::Recovery, kdf: None, wrapped_lmk: wrapped, created_at: now() });
    }

    pub fn has_slot(&self, t: SlotType) -> bool {
        self.slots.iter().any(|s| s.slot_type == t)
    }

    pub fn unlock_password(&self, password: &str) -> Result<Key256> {
        let slot = self.slots.iter().find(|s| s.slot_type == SlotType::Password).ok_or(VaultError::WrongPassword)?;
        let kdf = slot.kdf.as_ref().ok_or_else(|| VaultError::Corrupt("slot password tanpa kdf".into()))?;
        if kdf.alg != "argon2id" {
            return Err(VaultError::Corrupt(format!("kdf tidak dikenal: {}", kdf.alg)));
        }
        let params = Argon2Params { m_kib: kdf.m_kib, t: kdf.t, p: kdf.p };
        let kek = params.derive(password.as_bytes(), &kdf.salt)?;
        let lmk = unwrap_key(&kek, &slot.wrapped_lmk, &slot_aad(&self.vault_db_id, &slot.id, SlotType::Password))
            .map_err(|_| VaultError::WrongPassword)?;
        self.check_mac(&lmk)?;
        Ok(lmk)
    }

    pub fn unlock_recovery(&self, rk: &RecoveryKey) -> Result<Key256> {
        let slot = self.slots.iter().find(|s| s.slot_type == SlotType::Recovery).ok_or(VaultError::WrongRecoveryKey)?;
        let lmk =
            unwrap_key(&rk.slot_kek(), &slot.wrapped_lmk, &slot_aad(&self.vault_db_id, &slot.id, SlotType::Recovery))
                .map_err(|_| VaultError::WrongRecoveryKey)?;
        self.check_mac(&lmk)?;
        Ok(lmk)
    }

    fn check_mac(&self, lmk: &Key256) -> Result<()> {
        if self.verify(lmk) {
            Ok(())
        } else {
            Err(VaultError::Corrupt("header_mac tidak cocok (slot diubah)".into()))
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![];
        ciborium::into_writer(self, &mut out).expect("cbor");
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() > 1 << 20 {
            return Err(VaultError::Corrupt("file terlalu besar".into()));
        }
        let ks: KeySlots = ciborium::from_reader(b).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        if ks.magic != MAGIC {
            return Err(VaultError::Corrupt("magic salah".into()));
        }
        if ks.version != VERSION {
            return Err(VaultError::Corrupt(format!("versi {} tidak didukung", ks.version)));
        }
        Ok(ks)
    }

    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(b) => Self::from_bytes(&b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::NotFound),
            Err(e) => Err(e.into()),
        }
    }

    /// Tulis atomik: `.tmp` + fsync + rename; salinan lama ke `.prev`.
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("keyslots.tmp");
        let prev = path.with_extension("keyslots.prev");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&self.to_bytes())?;
            f.sync_all()?;
        }
        if path.exists() {
            let _ = std::fs::copy(path, &prev);
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make() -> (KeySlots, Key256, RecoveryKey) {
        let lmk = Key256::random();
        let rk = RecoveryKey::generate();
        let mut ks = KeySlots::new(SecurityMode::Protected);
        ks.add_password_slot(&lmk, "correct horse battery", Argon2Params::TEST_ONLY).unwrap();
        ks.add_recovery_slot(&lmk, &rk);
        ks.seal(&lmk);
        (ks, lmk, rk)
    }

    #[test]
    fn unlock_with_each_factor() {
        let (ks, lmk, rk) = make();
        let ks = KeySlots::from_bytes(&ks.to_bytes()).unwrap();
        assert_eq!(ks.unlock_password("correct horse battery").unwrap(), lmk);
        assert!(matches!(ks.unlock_password("wrong password!!"), Err(VaultError::WrongPassword)));
        assert_eq!(ks.unlock_recovery(&rk).unwrap(), lmk);
        assert!(matches!(ks.unlock_recovery(&RecoveryKey::generate()), Err(VaultError::WrongRecoveryKey)));
    }

    #[test]
    fn tampering_detected() {
        let (mut ks, _lmk, _rk) = make();
        ks.mode = SecurityMode::Standard; // downgrade mode oleh penyerang
        assert!(matches!(ks.unlock_password("correct horse battery"), Err(VaultError::Corrupt(_))));
        // menukar slot id → AAD tidak cocok → password dianggap salah
        let (mut ks2, _, _) = make();
        ks2.slots[0].id = "other".into();
        assert!(ks2.unlock_password("correct horse battery").is_err());
    }

    #[test]
    fn rejects_bad_files() {
        assert!(KeySlots::from_bytes(b"").is_err());
        assert!(KeySlots::from_bytes(b"garbage garbage").is_err());
        let (mut ks, _, _) = make();
        ks.magic = "NOPE".into();
        assert!(KeySlots::from_bytes(&ks.to_bytes()).is_err());
        let (mut ks, _, _) = make();
        ks.version = 2;
        assert!(KeySlots::from_bytes(&ks.to_bytes()).is_err());
    }
}
