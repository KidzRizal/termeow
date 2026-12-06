//! Entity vault M1 (07-data-model-protocol-ux.md bagian 1).
//! Seluruh struct diserialisasi ke CBOR lalu dienkripsi (envelope v1), jadi
//! semua field — termasuk alias/address — tidak pernah tersimpan polos.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use termeow_crypto::SecretString;

pub trait Entity: Serialize + DeserializeOwned + Clone {
    const TYPE: &'static str;
    fn id(&self) -> &str;
    fn set_id(&mut self, id: String);
}

macro_rules! entity {
    ($t:ty, $name:literal) => {
        impl Entity for $t {
            const TYPE: &'static str = $name;
            fn id(&self) -> &str {
                &self.id
            }
            fn set_id(&mut self, id: String) {
                self.id = id;
            }
        }
    };
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Ssh,
    Local,
}

/// Setting yang diwariskan host <- group <- parent group <- default aplikasi.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDefaults {
    pub username: Option<String>,
    pub port: Option<u16>,
    pub identity_id: Option<String>,
    pub keepalive_secs: Option<u32>,
    /// Jump host (urutan hop, id host) yang diwariskan ke host di grup ini.
    #[serde(default)]
    pub jump_host_ids: Vec<String>,
    /// Variabel lingkungan; host menimpa grup per nama.
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Group {
    #[serde(default)]
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub color: Option<String>,
    #[serde(default)]
    pub defaults: HostDefaults,
}
entity!(Group, "group");

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Host {
    #[serde(default)]
    pub id: String,
    pub group_id: Option<String>,
    pub alias: String,
    pub address: String,
    pub protocol: Protocol,
    /// Override; kosong = warisan.
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_id: Option<String>,
    pub keepalive_secs: Option<u32>,
    /// Kredensial langsung di host (opsional, alternatif identity).
    #[serde(default, with = "crate::secret_serde")]
    pub password: Option<SecretString>,
    pub key_id: Option<String>,
    #[serde(default)]
    pub tag_ids: Vec<String>,
    pub color: Option<String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    /// Untuk protocol = local: path shell (None = default OS).
    pub local_shell: Option<String>,
    /// Jump host (CON-08), urutan dari terdekat ke klien. Kosong = warisan grup.
    #[serde(default)]
    pub jump_host_ids: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Encoding terminal remote (CON-06); None = UTF-8.
    #[serde(default)]
    pub charset: Option<String>,
}
entity!(Host, "host");

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardKind {
    #[default]
    Local,
    Remote,
    Dynamic,
}

/// Rule port forwarding tersimpan per host (PFW-01).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PfRule {
    #[serde(default)]
    pub id: String,
    pub host_id: String,
    pub label: String,
    pub kind: ForwardKind,
    pub bind_host: String,
    pub bind_port: u16,
    #[serde(default)]
    pub dest_host: String,
    #[serde(default)]
    pub dest_port: u16,
    /// Jalan otomatis saat sesi terminal ke host ini dibuka.
    #[serde(default)]
    pub auto_start: bool,
}
entity!(PfRule, "pf_rule");

impl PfRule {
    /// Bind selain loopback membuka port ke jaringan: UI wajib minta konfirmasi (US-05 AC2).
    pub fn exposes_network(&self) -> bool {
        let h = self.bind_host.trim();
        !(h == "127.0.0.1" || h == "localhost" || h == "::1" || h.starts_with("127."))
    }

    pub fn validate(&self) -> crate::Result<()> {
        let bad = |m: &str| Err(crate::VaultError::Invalid(m.into()));
        if self.host_id.is_empty() {
            return bad("host belum dipilih");
        }
        if self.bind_host.trim().is_empty() {
            return bad("alamat bind kosong");
        }
        if self.kind != ForwardKind::Dynamic && (self.dest_host.trim().is_empty() || self.dest_port == 0) {
            return bad("tujuan forward belum diisi");
        }
        Ok(())
    }
}

/// Snippet perintah dengan variabel `{{nama}}` (TRM-08).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snippet {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub script: String,
    /// Id `SnippetPackage` (None = tanpa paket).
    #[serde(default)]
    pub package: Option<String>,
}
entity!(Snippet, "snippet");

/// Paket snippet: pengelompokan snippet (TRM-08).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnippetPackage {
    #[serde(default)]
    pub id: String,
    pub name: String,
}
entity!(SnippetPackage, "snippet_package");

impl Snippet {
    /// Nama variabel `{{nama}}` unik sesuai urutan kemunculan.
    pub fn variables(&self) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        let mut rest = self.script.as_str();
        while let Some(i) = rest.find("{{") {
            let after = &rest[i + 2..];
            let Some(j) = after.find("}}") else { break };
            let name = after[..j].trim();
            if !name.is_empty()
                && name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == '.')
                && !out.iter().any(|n| n == name)
            {
                out.push(name.to_owned());
            }
            rest = &after[j + 2..];
        }
        out
    }

    /// Ganti `{{nama}}` dengan nilai. Variabel tanpa nilai = error (pratinjau dulu di UI).
    pub fn render(&self, values: &[(String, String)]) -> crate::Result<String> {
        let mut out = self.script.clone();
        for name in self.variables() {
            let v = values
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| crate::VaultError::Invalid(format!("variabel {{{{{name}}}}} belum diisi")))?;
            // juga bentuk dengan spasi di dalam kurung
            out = out.replace(&format!("{{{{{name}}}}}"), v).replace(&format!("{{{{ {name} }}}}"), v);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Tag {
    #[serde(default)]
    pub id: String,
    pub name: String,
}
entity!(Tag, "tag");

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Identity {
    #[serde(default)]
    pub id: String,
    pub label: String,
    pub username: String,
    #[serde(default, with = "crate::secret_serde")]
    pub password: Option<SecretString>,
    pub key_id: Option<String>,
}
entity!(Identity, "identity");

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshKey {
    #[serde(default)]
    pub id: String,
    pub label: String,
    pub key_type: String,
    #[serde(default, with = "crate::secret_serde")]
    pub private_key: Option<SecretString>,
    pub public_key: String,
    #[serde(default, with = "crate::secret_serde")]
    pub passphrase: Option<SecretString>,
    pub fingerprint_sha256: String,
}
entity!(SshKey, "ssh_key");

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownHost {
    #[serde(default)]
    pub id: String,
    /// `host:port` (lowercase).
    pub host_pattern: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
    pub added_at: i64,
}
entity!(KnownHost, "known_host");

#[cfg(test)]
mod snippet_tests {
    use super::*;

    #[test]
    fn variables_and_render() {
        let s = Snippet {
            script: "ssh {{ user }}@{{host}} -p {{port}} && echo {{host}} {{bad name}} {{}}".into(),
            ..Default::default()
        };
        assert_eq!(s.variables(), ["user", "host", "port"]);
        let v = |a: &[(&str, &str)]| a.iter().map(|(k, x)| (k.to_string(), x.to_string())).collect::<Vec<_>>();
        assert_eq!(
            s.render(&v(&[("user", "root"), ("host", "h"), ("port", "22")])).unwrap(),
            "ssh root@h -p 22 && echo h {{bad name}} {{}}"
        );
        assert!(s.render(&v(&[("user", "root")])).is_err());
        assert_eq!(Snippet { script: "uptime".into(), ..Default::default() }.render(&[]).unwrap(), "uptime");
    }
}

impl KnownHost {
    pub fn pattern(host: &str, port: u16) -> String {
        format!("{}:{}", host.trim().to_lowercase(), port)
    }
}

/// Setting aplikasi (satu entity, id tetap "app").
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    #[serde(default = "Settings::fixed_id")]
    pub id: String,
    pub language: String,
    pub theme: String,
    pub font_family: String,
    pub font_size: u16,
    pub scrollback: u32,
    pub cursor_blink: bool,
    pub copy_on_select: bool,
    pub confirm_multiline_paste: bool,
    pub auto_lock_minutes: u32,
    pub default_local_shell: Option<String>,
    /// Onboarding: recovery key sudah dikonfirmasi pengguna (3 kata).
    #[serde(default)]
    pub recovery_confirmed: bool,
    /// Kunci vault saat layar OS terkunci (US-07 AC3).
    #[serde(default = "yes")]
    pub lock_on_os_lock: bool,
    /// Crash reporting (PLT-03): default OFF. DSN Sentry/GlitchTip milik pengguna.
    #[serde(default)]
    pub crash_reports: bool,
    #[serde(default)]
    pub crash_dsn: Option<String>,
    /// Samarkan hostname/IP di laporan (default ya).
    #[serde(default = "yes")]
    pub crash_scrub_hosts: bool,
    /// Auto update (PLT-01): default aktif, kanal stable.
    #[serde(default = "yes")]
    pub auto_update: bool,
    #[serde(default)]
    pub update_beta: bool,
}

fn yes() -> bool {
    true
}
entity!(Settings, "settings");

impl Settings {
    pub const ID: &'static str = "app";
    fn fixed_id() -> String {
        Self::ID.into()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            id: Self::ID.into(),
            language: "id".into(),
            theme: "meow-dark".into(),
            font_family: "Cascadia Mono, Consolas, monospace".into(),
            font_size: 14,
            scrollback: 10_000,
            cursor_blink: true,
            copy_on_select: false,
            confirm_multiline_paste: true,
            auto_lock_minutes: 5,
            default_local_shell: None,
            recovery_confirmed: false,
            lock_on_os_lock: true,
            crash_reports: false,
            crash_dsn: None,
            crash_scrub_hosts: true,
            auto_update: true,
            update_beta: false,
        }
    }
}
