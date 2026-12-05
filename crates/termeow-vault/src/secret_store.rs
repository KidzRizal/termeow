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

/// Jalankan operasi keyring dengan batas waktu. Di Linux, Secret Service bisa memunculkan
/// prompt unlock (koleksi terkunci) yang menunggu tanpa batas; jangan sampai app ikut beku.
#[cfg(any(windows, target_os = "linux"))]
fn with_timeout<T: Send + 'static>(
    limit: std::time::Duration,
    f: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit)
        .unwrap_or_else(|_| Err(StoreError::Unavailable("secret store tidak merespons (terkunci?)".into())))
}

/// Cukup lama untuk pengguna mengetik password keyring pada prompt OS.
#[cfg(any(windows, target_os = "linux"))]
const OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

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
        let (key, secret) = (key.to_owned(), zeroize::Zeroizing::new(secret.to_vec()));
        with_timeout(OP_TIMEOUT, move || {
            Self::entry(&key)?.set_secret(&secret).map_err(|e| StoreError::Unavailable(e.to_string()))
        })
    }
    fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        let key = key.to_owned();
        with_timeout(OP_TIMEOUT, move || match Self::entry(&key)?.get_secret() {
            Ok(v) => Ok(v),
            Err(keyring::Error::NoEntry) => Err(StoreError::NotFound),
            Err(e) => Err(StoreError::Unavailable(e.to_string())),
        })
    }
    fn delete(&self, key: &str) -> Result<(), StoreError> {
        let key = key.to_owned();
        with_timeout(OP_TIMEOUT, move || match Self::entry(&key)?.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Err(StoreError::NotFound),
            Err(e) => Err(StoreError::Unavailable(e.to_string())),
        })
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

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;

    /// Uji nyata Secret Service (gnome-keyring/KWallet). Dilewati bila tidak ada session bus
    /// (mis. CI tanpa DBus); `tools/linux/test.sh` menjalankannya dengan gnome-keyring.
    #[test]
    #[cfg(target_os = "linux")]
    fn linux_secret_service_roundtrip() {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            eprintln!("lewati: tidak ada DBus session");
            return;
        }
        let st = OsStore;
        let key = format!("test-{}", uuid::Uuid::now_v7());
        let secret = [9u8; 32];
        st.set(&key, &secret).unwrap();
        assert_eq!(st.get(&key).unwrap(), secret);
        st.delete(&key).unwrap();
        assert_eq!(st.get(&key), Err(StoreError::NotFound));
    }

    #[test]
    fn timeout_turns_hang_into_unavailable() {
        let r: Result<(), _> = with_timeout(std::time::Duration::from_millis(50), || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            Ok(())
        });
        assert!(matches!(r, Err(StoreError::Unavailable(_))));
    }

    /// Uji nyata Windows Credential Manager (entri unik, dihapus lagi).
    #[test]
    #[cfg(windows)]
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
