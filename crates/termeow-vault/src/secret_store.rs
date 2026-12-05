//! Adapter OS secret store untuk slot `os` (09 bagian 4).
//! Windows: Credential Manager (DPAPI, scope user). Linux: Secret Service.
//! Store hanya memegang kunci pembungkus acak 256-bit; LMK tetap terbungkus di file slot.

use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("entri secret store tidak ada")]
    NotFound,
    #[error("secret store tidak tersedia: {0}")]
    Unavailable(String),
}

pub trait SecretStore: Send + Sync {
    fn name(&self) -> &'static str;
    fn set(&self, key: &str, secret: &[u8]) -> Result<(), StoreError>;
    fn get(&self, key: &str) -> Result<Vec<u8>, StoreError>;
    fn delete(&self, key: &str) -> Result<(), StoreError>;
}

/// Store in-memory untuk tes.
#[derive(Default)]
pub struct MemoryStore(Mutex<HashMap<String, Vec<u8>>>);

impl SecretStore for MemoryStore {
    fn name(&self) -> &'static str {
        "memory"
    }
    fn set(&self, key: &str, secret: &[u8]) -> Result<(), StoreError> {
        self.0.lock().unwrap().insert(key.into(), secret.to_vec());
        Ok(())
    }
    fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.0.lock().unwrap().get(key).cloned().ok_or(StoreError::NotFound)
    }
    fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.0.lock().unwrap().remove(key).map(|_| ()).ok_or(StoreError::NotFound)
    }
}

/// Store yang selalu tidak tersedia (Linux headless tanpa Secret Service, tes).
pub struct NoStore;
impl SecretStore for NoStore {
    fn name(&self) -> &'static str {
        "none"
    }
    fn set(&self, _: &str, _: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("tidak ada secret store".into()))
    }
    fn get(&self, _: &str) -> Result<Vec<u8>, StoreError> {
        Err(StoreError::Unavailable("tidak ada secret store".into()))
    }
    fn delete(&self, _: &str) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("tidak ada secret store".into()))
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub struct OsStore;

#[cfg(any(windows, target_os = "linux"))]
impl OsStore {
    const SERVICE: &'static str = "termeow";
    fn entry(key: &str) -> Result<keyring::Entry, StoreError> {
        keyring::Entry::new(Self::SERVICE, key).map_err(|e| StoreError::Unavailable(e.to_string()))
    }
}

#[cfg(any(windows, target_os = "linux"))]
impl SecretStore for OsStore {
    fn name(&self) -> &'static str {
        if cfg!(windows) {
            "Windows Credential Manager"
        } else {
            "Secret Service"
        }
    }
    fn set(&self, key: &str, secret: &[u8]) -> Result<(), StoreError> {
        Self::entry(key)?.set_secret(secret).map_err(|e| StoreError::Unavailable(e.to_string()))
    }
    fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        match Self::entry(key)?.get_secret() {
            Ok(v) => Ok(v),
            Err(keyring::Error::NoEntry) => Err(StoreError::NotFound),
            Err(e) => Err(StoreError::Unavailable(e.to_string())),
        }
    }
    fn delete(&self, key: &str) -> Result<(), StoreError> {
        match Self::entry(key)?.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Err(StoreError::NotFound),
            Err(e) => Err(StoreError::Unavailable(e.to_string())),
        }
    }
}

/// Store default platform.
pub fn platform_store() -> Box<dyn SecretStore> {
    #[cfg(any(windows, target_os = "linux"))]
    {
        Box::new(OsStore)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Box::new(NoStore)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Uji nyata Windows Credential Manager (entri unik, dihapus lagi).
    #[test]
    fn windows_credential_manager_roundtrip() {
        let st = OsStore;
        let key = format!("test-{}", uuid::Uuid::now_v7());
        let secret = [7u8; 32];
        st.set(&key, &secret).unwrap();
        assert_eq!(st.get(&key).unwrap(), secret);
        st.delete(&key).unwrap();
        assert_eq!(st.get(&key), Err(StoreError::NotFound));
        assert_eq!(st.delete(&key), Err(StoreError::NotFound));
    }
}
