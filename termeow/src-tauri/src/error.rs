use serde::Serialize;

/// Error yang dikirim ke UI: kode stabil + pesan (Bahasa Indonesia). Tanpa rahasia.
#[derive(Debug, Serialize, Clone)]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
    pub fn locked() -> Self {
        Self::new("locked", "Vault terkunci")
    }
    pub fn invalid(m: impl Into<String>) -> Self {
        Self::new("invalid", m)
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl From<termeow_vault::VaultError> for AppError {
    fn from(e: termeow_vault::VaultError) -> Self {
        use termeow_vault::VaultError as V;
        let code = match &e {
            V::NotFound => "vault_not_found",
            V::AlreadyExists => "vault_exists",
            V::WrongPassword => "wrong_password",
            V::WrongRecoveryKey => "wrong_recovery",
            V::WeakPassword(_) => "weak_password",
            V::Corrupt(_) => "corrupt",
            V::EntityNotFound(_) => "not_found",
            V::Invalid(_) => "invalid",
            _ => "internal",
        };
        Self::new(code, e.to_string())
    }
}

impl From<termeow_core::keys::KeyError> for AppError {
    fn from(e: termeow_core::keys::KeyError) -> Self {
        use termeow_core::keys::KeyError as K;
        let code = match e {
            K::NeedPassphrase => "need_passphrase",
            K::WrongPassphrase => "wrong_passphrase",
            _ => "invalid_key",
        };
        Self::new(code, e.to_string())
    }
}

impl From<tauri::Error> for AppError {
    fn from(e: tauri::Error) -> Self {
        Self::new("internal", e.to_string())
    }
}
