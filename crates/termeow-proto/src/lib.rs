//! Protokol internal host <-> core (03-architecture.md bagian 4).
//!
//! UI tidak pernah berbicara langsung ke core. Host mengirim [`Command`],
//! core membalas [`Event`]. Transport:
//! - desktop: stdin/stdout framed (u32 LE length + MessagePack), lihat [`codec`]
//! - Android / fallback: `tokio::mpsc` in-process, lihat [`channel`]

pub mod codec;
pub mod transport;

pub use transport::{channel, CoreSide, HostSide};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub type SessionId = u64;
pub type PromptId = u64;

/// Byte rahasia yang hanya melintas host -> core (tidak pernah ke WebView).
/// Debug disensor, di-zeroize saat drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WireSecret(#[serde(with = "serde_bytes")] pub Vec<u8>);

impl WireSecret {
    pub fn text(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }
}

impl std::fmt::Debug for WireSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WireSecret(<{} bytes redacted>)", self.0.len())
    }
}

/// Kredensial yang sudah di-resolve dari vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Auth {
    Password(WireSecret),
    /// Private key OpenSSH (PEM) + passphrase opsional.
    Key {
        private_key: WireSecret,
        passphrase: Option<WireSecret>,
    },
    /// Tanpa kredensial tersimpan: core akan memunculkan prompt password.
    Prompt,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownHostEntry {
    pub key_type: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshTarget {
    pub address: String,
    pub port: u16,
    pub username: String,
    pub auth: Vec<Auth>,
    /// Kunci yang sudah dikenal untuk host:port ini (dari vault).
    pub known_keys: Vec<KnownHostEntry>,
    pub keepalive_secs: Option<u32>,
    pub connect_timeout_secs: u32,
    /// Variabel lingkungan untuk shell (CON-06); server bisa menolak (AcceptEnv).
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Jump host berurutan sebelum target (CON-08, maks 5). Host key setiap hop
    /// diverifikasi terpisah dengan `known_keys` milik hop itu.
    #[serde(default)]
    pub jump: Vec<SshTarget>,
    /// Encoding terminal remote (CON-06), label WHATWG mis. "windows-1252",
    /// "shift_jis", "gbk". None/"utf-8" = tanpa konversi.
    #[serde(default)]
    pub charset: Option<String>,
}

pub const MAX_JUMP_HOPS: usize = 5;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForwardKind {
    /// -L: listen lokal -> dest via server.
    Local,
    /// -R: listen di server -> dest lokal.
    Remote,
    /// -D: SOCKS5 lokal.
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardRule {
    pub kind: ForwardKind,
    pub bind_host: String,
    pub bind_port: u16,
    /// Diabaikan untuk Dynamic.
    pub dest_host: String,
    pub dest_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SftpOp {
    Realpath {
        path: String,
    },
    List {
        path: String,
    },
    Stat {
        path: String,
    },
    Mkdir {
        path: String,
    },
    /// Hapus file / symlink / direktori (rekursif bila `recursive`).
    Remove {
        path: String,
        recursive: bool,
    },
    Rename {
        from: String,
        to: String,
    },
    Chmod {
        path: String,
        mode: u32,
    },
    Symlink {
        target: String,
        link: String,
    },
    /// Upload file atau direktori (rekursif). Progress lewat TransferProgress.
    Upload {
        transfer_id: u64,
        local: String,
        remote: String,
        /// Lanjutkan transfer sebelumnya: file remote yang lebih pendek dilanjutkan
        /// dari ukurannya, file berukuran sama dilewati.
        #[serde(default)]
        resume: bool,
    },
    Download {
        transfer_id: u64,
        remote: String,
        local: String,
        /// Lanjutkan dari `.part` yang tersisa dari kegagalan sebelumnya.
        #[serde(default)]
        resume: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    pub mode: Option<u32>,
    pub mtime: Option<i64>,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SftpReply {
    Done,
    Path { path: String },
    Entries { path: String, entries: Vec<FileEntry> },
    Entry { entry: FileEntry },
    Error { message: String, code: Option<u32> },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalTarget {
    /// Path shell; None = default OS (pwsh/powershell/cmd di Windows, $SHELL di Linux).
    pub shell: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Target {
    Ssh(SshTarget),
    Local(LocalTarget),
    /// Koneksi SSH + subsystem sftp (tanpa PTY).
    Sftp(SshTarget),
    /// Koneksi SSH khusus port forwarding (PFW-01).
    Forward {
        ssh: SshTarget,
        rule: ForwardRule,
    },
    /// Jalankan satu perintah lalu tutup (mis. install public key, KEY-03).
    Exec {
        ssh: SshTarget,
        command: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

/// Perintah host -> core.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Command {
    SessionOpen {
        session_id: SessionId,
        target: Target,
        size: PtySize,
    },
    PtyWrite {
        session_id: SessionId,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    PtyResize {
        session_id: SessionId,
        size: PtySize,
    },
    SessionExec {
        session_id: SessionId,
        req_id: u64,
        command: String,
    },
    PromptAnswer {
        prompt_id: PromptId,
        answer: PromptAnswer,
    },
    SessionClose {
        session_id: SessionId,
    },
    Sftp {
        session_id: SessionId,
        req_id: u64,
        op: SftpOp,
    },
    TransferCancel {
        transfer_id: u64,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PromptAnswer {
    /// Host key: terima dan simpan.
    AcceptSave,
    /// Host key: terima untuk sesi ini saja.
    AcceptOnce,
    /// Jawaban teks (password, passphrase, keyboard-interactive).
    Text(Vec<WireSecret>),
    Cancel,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyStatus {
    Unknown,
    Changed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Prompt {
    HostKey {
        host: String,
        port: u16,
        key_type: String,
        fingerprint_sha256: String,
        status: HostKeyStatus,
        /// Fingerprint lama (jika status = changed).
        old_fingerprints: Vec<String>,
    },
    Password {
        host: String,
        username: String,
    },
    Passphrase {
        key_label: String,
    },
    KeyboardInteractive {
        name: String,
        instructions: String,
        prompts: Vec<KiPrompt>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KiPrompt {
    pub text: String,
    pub echo: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Dns,
    Timeout,
    Refused,
    HostKeyRejected,
    HostKeyChanged,
    AuthFailed,
    Algorithm,
    Disconnected,
    Pty,
    Cancelled,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub server_banner: Option<String>,
    pub kex: Option<String>,
    pub cipher: Option<String>,
}

/// Event core -> host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Event {
    SessionReady {
        session_id: SessionId,
        info: SessionInfo,
    },
    SessionError {
        session_id: SessionId,
        kind: ErrorKind,
        message: String,
    },
    PtyOutput {
        session_id: SessionId,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    SessionExit {
        session_id: SessionId,
        status: Option<i32>,
        reason: String,
        /// true = koneksi hilang (bukan shell selesai / ditutup user) -> kandidat auto-reconnect.
        #[serde(default)]
        lost: bool,
    },
    ExecResult {
        session_id: SessionId,
        req_id: u64,
        exit_code: Option<i32>,
        #[serde(with = "serde_bytes")]
        stdout: Vec<u8>,
        #[serde(with = "serde_bytes")]
        stderr: Vec<u8>,
    },
    Prompt {
        session_id: SessionId,
        prompt_id: PromptId,
        prompt: Prompt,
    },
    /// Host key baru diterima "AcceptSave" → host menyimpan ke vault.
    HostKeyAccepted {
        session_id: SessionId,
        host: String,
        port: u16,
        key_type: String,
        fingerprint_sha256: String,
        public_key: String,
    },
    SftpResult {
        session_id: SessionId,
        req_id: u64,
        reply: SftpReply,
    },
    TransferProgress {
        transfer_id: u64,
        done: u64,
        total: u64,
        current: String,
    },
    TransferDone {
        transfer_id: u64,
        error: Option<String>,
        cancelled: bool,
    },
    /// Port forward aktif; `bound_port` = port sebenarnya (bila bind_port 0).
    ForwardListening {
        session_id: SessionId,
        bound_port: u16,
    },
    ForwardConnections {
        session_id: SessionId,
        active: u32,
    },
    SessionsCount {
        active: u32,
    },
    Log {
        session_id: Option<SessionId>,
        level: LogLevel,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_secret_debug_redacted() {
        let s = WireSecret::text("hunter2");
        assert!(!format!("{s:?}").contains("hunter2"));
        let a = Auth::Password(s);
        assert!(!format!("{a:?}").contains("hunter2"));
    }
}
