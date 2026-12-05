//! Vault Termeow (09-vault-security.md).
//!
//! - `vault.keyslots`: LMK dibungkus per faktor unlock (password, recovery).
//! - `vault.db`: SQLCipher 4 dengan DB_KEY = HKDF(LMK, sqlcipher).
//! - Setiap entity: envelope v1 (XChaCha20-Poly1305, VK, AAD id|type|vault|rev).
//!
//! Tidak ada rahasia/kunci tersimpan polos di disk.

pub mod backup;
mod keyslots;
mod model;
mod resolve;
mod search;
mod secret_serde;
pub mod secret_store;
mod store;
mod throttle;

pub use keyslots::{KeySlots, SecurityMode, SlotType};
pub use model::*;
pub use resolve::{resolve_chain, resolve_host, ResolvedHost, MAX_JUMP_HOPS};
pub use search::fuzzy_score;
pub use secret_store::{platform_store, SecretStore};
pub use store::{Vault, VaultPaths};
pub use termeow_crypto::{Argon2Params, RecoveryKey, SecretString};
pub use throttle::UnlockThrottle;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault belum dibuat")]
    NotFound,
    #[error("vault sudah ada")]
    AlreadyExists,
    #[error("password salah")]
    WrongPassword,
    #[error("recovery key salah")]
    WrongRecoveryKey,
    #[error("file key slot rusak: {0}")]
    Corrupt(String),
    #[error("password terlalu pendek (minimal {0} karakter)")]
    WeakPassword(usize),
    #[error("entity tidak ditemukan: {0}")]
    EntityNotFound(String),
    #[error("data tidak valid: {0}")]
    Invalid(String),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("secret store: {0}")]
    SecretStore(String),
    #[error("vault tidak punya slot OS (mode Protected)")]
    NoOsSlot,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("kripto: {0}")]
    Crypto(#[from] termeow_crypto::CryptoError),
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// Panjang minimal master password (09 bagian 4).
pub const MIN_PASSWORD_LEN: usize = 12;
