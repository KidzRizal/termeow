//! DTO untuk WebView. Field rahasia hanya muncul sebagai `has_*` (VLT-10, 09 bagian 6).
//! Input rahasia dari UI satu arah: `Option<String>`, None = tidak diubah, "" = hapus.

use serde::{Deserialize, Serialize};
use termeow_vault as v;

#[derive(Debug, Serialize)]
pub struct HostDto {
    pub id: String,
    pub group_id: Option<String>,
    pub alias: String,
    pub address: String,
    pub protocol: v::Protocol,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_id: Option<String>,
    pub key_id: Option<String>,
    pub keepalive_secs: Option<u32>,
    pub has_password: bool,
    pub tag_ids: Vec<String>,
    pub color: Option<String>,
    pub notes: Option<String>,
    pub pinned: bool,
    pub local_shell: Option<String>,
    pub jump_host_ids: Vec<String>,
    pub env: Vec<(String, String)>,
    pub charset: Option<String>,
}

impl From<&v::Host> for HostDto {
    fn from(h: &v::Host) -> Self {
        Self {
            id: h.id.clone(),
            group_id: h.group_id.clone(),
            alias: h.alias.clone(),
            address: h.address.clone(),
            protocol: h.protocol,
            port: h.port,
            username: h.username.clone(),
            identity_id: h.identity_id.clone(),
            key_id: h.key_id.clone(),
            keepalive_secs: h.keepalive_secs,
            has_password: h.password.as_ref().is_some_and(|p| !p.is_empty()),
            tag_ids: h.tag_ids.clone(),
            color: h.color.clone(),
            notes: h.notes.clone(),
            pinned: h.pinned,
            local_shell: h.local_shell.clone(),
            jump_host_ids: h.jump_host_ids.clone(),
            env: h.env.clone(),
            charset: h.charset.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct HostInput {
    #[serde(default)]
    pub id: String,
    pub group_id: Option<String>,
    pub alias: String,
    pub address: String,
    #[serde(default)]
    pub protocol: v::Protocol,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_id: Option<String>,
    pub key_id: Option<String>,
    pub keepalive_secs: Option<u32>,
    /// None = tidak diubah, Some("") = hapus.
    pub password: Option<String>,
    #[serde(default)]
    pub tag_ids: Vec<String>,
    pub color: Option<String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    pub local_shell: Option<String>,
    #[serde(default)]
    pub jump_host_ids: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub charset: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GroupDto {
    #[serde(default)]
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub color: Option<String>,
    #[serde(default)]
    pub defaults: v::HostDefaults,
}

impl From<&v::Group> for GroupDto {
    fn from(g: &v::Group) -> Self {
        Self {
            id: g.id.clone(),
            parent_id: g.parent_id.clone(),
            name: g.name.clone(),
            color: g.color.clone(),
            defaults: g.defaults.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TagDto {
    #[serde(default)]
    pub id: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct IdentityDto {
    pub id: String,
    pub label: String,
    pub username: String,
    pub has_password: bool,
    pub key_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct IdentityInput {
    #[serde(default)]
    pub id: String,
    pub label: String,
    pub username: String,
    pub password: Option<String>,
    pub key_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct KeyDto {
    pub id: String,
    pub label: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
    pub has_passphrase: bool,
}

impl From<&v::SshKey> for KeyDto {
    fn from(k: &v::SshKey) -> Self {
        Self {
            id: k.id.clone(),
            label: k.label.clone(),
            key_type: k.key_type.clone(),
            public_key: k.public_key.clone(),
            fingerprint_sha256: k.fingerprint_sha256.clone(),
            has_passphrase: k.passphrase.is_some(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct KnownHostDto {
    pub id: String,
    pub host_pattern: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub added_at: i64,
}

#[derive(Debug, Serialize)]
pub struct AllData {
    pub hosts: Vec<HostDto>,
    pub groups: Vec<GroupDto>,
    pub tags: Vec<TagDto>,
    pub identities: Vec<IdentityDto>,
    pub keys: Vec<KeyDto>,
    pub known_hosts: Vec<KnownHostDto>,
}

#[derive(Debug, Serialize)]
pub struct VaultStatus {
    pub exists: bool,
    pub unlocked: bool,
    pub mode: Option<v::SecurityMode>,
    pub store_available: bool,
    pub store_name: String,
    pub retry_after_secs: Option<u64>,
    /// Onboarding belum selesai: recovery key belum dikonfirmasi.
    pub pending_recovery_confirm: bool,
    pub data_dir: String,
}

#[derive(Debug, Serialize)]
pub struct RecoveryChallenge {
    pub words: Vec<String>,
    /// Indeks (0-based) 3 kata yang harus diketik ulang.
    pub confirm_indices: [usize; 3],
}

#[derive(Debug, Serialize)]
pub struct AppInfo {
    pub version: &'static str,
    pub core_mode: String,
    pub default_shell: String,
    pub shells: Vec<String>,
    pub os: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_dto_never_contains_password() {
        let h = v::Host {
            alias: "a".into(),
            address: "b".into(),
            password: Some("TOP-SECRET-PW".into()),
            ..Default::default()
        };
        let json = serde_json::to_string(&HostDto::from(&h)).unwrap();
        assert!(!json.contains("TOP-SECRET-PW"));
        assert!(json.contains("\"has_password\":true"));
        let k =
            v::SshKey { private_key: Some("PRIVATE-PEM".into()), passphrase: Some("PP".into()), ..Default::default() };
        let json = serde_json::to_string(&KeyDto::from(&k)).unwrap();
        assert!(!json.contains("PRIVATE-PEM") && !json.contains("\"PP\""));
    }
}
