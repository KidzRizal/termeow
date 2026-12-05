//! Crash report lokal + scrubber (PLT-03).
//!
//! Panic di app host atau sidecar core ditulis ke `<data>/crashes/*.json` setelah
//! melewati [`scrub`]. Pengiriman ke server (Sentry/GlitchTip milik pengguna) hanya
//! dilakukan app host bila pengguna opt-in; modul ini tidak membuka jaringan.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Env yang dipakai host untuk memberi tahu sidecar lokasi folder crash.
pub const CRASH_DIR_ENV: &str = "TERMEOW_CRASH_DIR";
/// Env opsional: hostname/IP juga disamarkan (default: ya).
pub const SCRUB_HOSTS_ENV: &str = "TERMEOW_CRASH_SCRUB_HOSTS";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrashReport {
    /// UUIDv7 (tanpa strip) = event_id Sentry.
    pub id: String,
    /// "app" atau "core".
    pub process: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    /// detik sejak epoch
    pub timestamp: u64,
    pub message: String,
    pub location: Option<String>,
    pub backtrace: Vec<String>,
}

const REDACTED: &str = "[REDACTED]";

fn is_b64(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
}

/// Ganti setiap token (dipisah whitespace/tanda baca umum) yang memenuhi `pred`.
fn map_tokens(s: &str, mut f: impl FnMut(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut tok = String::new();
    let flush = |tok: &mut String, out: &mut String, f: &mut dyn FnMut(&str) -> Option<String>| {
        if !tok.is_empty() {
            match f(tok) {
                Some(r) => out.push_str(&r),
                None => out.push_str(tok),
            }
            tok.clear();
        }
    };
    for c in s.chars() {
        if c.is_whitespace()
            || matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '<' | '>')
        {
            flush(&mut tok, &mut out, &mut f);
            out.push(c);
        } else {
            tok.push(c);
        }
    }
    flush(&mut tok, &mut out, &mut f);
    out
}

fn looks_like_ipv4(t: &str) -> bool {
    let t = t.split(':').next().unwrap_or(t);
    let parts: Vec<_> = t.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

fn looks_like_ipv6(t: &str) -> bool {
    let t = t.trim_matches(|c| c == '[' || c == ']');
    t.matches(':').count() >= 2 && t.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.') && t.len() >= 3
}

/// Nama host DNS (berisi titik, label huruf/angka/strip, TLD alfabet). File seperti
/// `main.rs`/`lib.rs` dikecualikan lewat daftar ekstensi umum.
fn looks_like_hostname(t: &str) -> bool {
    let t = t.trim_end_matches('.').split(':').next().unwrap_or(t);
    if !t.contains('.') || t.len() > 253 || t.starts_with('.') {
        return false;
    }
    let labels: Vec<_> = t.split('.').collect();
    let tld = labels.last().unwrap();
    const FILE_EXT: &[&str] = &[
        "rs",
        "ts",
        "tsx",
        "js",
        "mjs",
        "json",
        "toml",
        "md",
        "txt",
        "exe",
        "dll",
        "so",
        "html",
        "css",
        "log",
        "png",
        "pdf",
        "lock",
        "xml",
        "ini",
        "reg",
        "csv",
        "db",
        "part",
        "bin",
        "tmeow-backup",
    ];
    if labels.len() < 2 || FILE_EXT.contains(&tld.to_ascii_lowercase().as_str()) {
        return false;
    }
    tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        // nama modul Rust (termeow_core::x) tidak mengandung titik; versi (1.2.3) gagal di TLD alfabet
        && !labels[0].chars().all(|c| c.is_ascii_digit())
}

/// Hapus rahasia dan data identitas dari teks crash. Konservatif: lebih baik
/// menyamarkan terlalu banyak daripada membocorkan.
pub fn scrub(input: &str, scrub_hosts: bool) -> String {
    // 1) blok PEM (private key, sertifikat)
    let mut s = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(i) = rest.find("-----BEGIN ") {
        s.push_str(&rest[..i]);
        let after = &rest[i..];
        match after.find("-----END ").and_then(|e| after[e + 9..].find("-----").map(|x| e + 9 + x + 5)) {
            Some(end) => {
                s.push_str("[REDACTED-PEM]");
                rest = &after[end..];
            }
            None => {
                s.push_str("[REDACTED-PEM]");
                rest = "";
            }
        }
    }
    s.push_str(rest);

    // 2) key=value / key: value untuk nama field sensitif
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "pass",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "authorization",
        "auth",
        "otp",
        "pin",
        "private_key",
        "privatekey",
        "recovery",
        "mnemonic",
        "cookie",
        "session_key",
    ];
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < s.len() {
        let mut hit = None;
        for k in KEYS {
            if lower[i..].starts_with(k) && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            {
                let mut j = i + k.len();
                // izinkan sufiks kecil: password_hash, passwordV2, pass_phrase
                while j < s.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') && j - i < k.len() + 8 {
                    j += 1;
                }
                let mut m = j;
                while m < s.len() && (bytes[m] == b' ' || bytes[m] == b'"' || bytes[m] == b'\'') {
                    m += 1;
                }
                if m < s.len() && (bytes[m] == b'=' || bytes[m] == b':') {
                    m += 1;
                    while m < s.len() && (bytes[m] == b' ' || bytes[m] == b'"' || bytes[m] == b'\'') {
                        m += 1;
                    }
                    // nilai sampai whitespace/kutip/koma/kurung
                    let mut e = m;
                    let quoted = m > 0 && (bytes[m - 1] == b'"' || bytes[m - 1] == b'\'');
                    while e < s.len() {
                        let c = bytes[e];
                        if (quoted && (c == b'"' || c == b'\''))
                            || (!quoted
                                && (c == b' '
                                    || c == b','
                                    || c == b';'
                                    || c == b')'
                                    || c == b'}'
                                    || c == b'"'
                                    || c == b'\''
                                    || c == b'\n'))
                        {
                            break;
                        }
                        e += 1;
                    }
                    if e > m {
                        hit = Some((m, e));
                    }
                }
                break;
            }
        }
        match hit {
            Some((m, e)) => {
                out.push_str(&s[i..m]);
                out.push_str(REDACTED);
                i = e;
            }
            None => {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    // 3) path home pengguna
    let out = scrub_home(&out);

    // 4) token: kunci publik/privat OpenSSH, base64/hex panjang, user@host, email, IP, hostname
    let mut prev_is_keytype = false;
    let out = map_tokens(&out, |t| {
        let was_keytype = prev_is_keytype;
        prev_is_keytype = t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-") || t.starts_with("sk-");
        let core = t.trim_end_matches(['.', ':']);
        if was_keytype && core.len() >= 16 && core.chars().all(is_b64) {
            return Some("[REDACTED-KEY]".into());
        }
        if core.len() >= 32 && core.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some("[REDACTED-HEX]".into());
        }
        if core.len() >= 40
            && core.chars().all(is_b64)
            && core.chars().any(|c| c.is_ascii_digit())
            && core.chars().any(|c| c.is_ascii_uppercase())
        {
            return Some("[REDACTED-B64]".into());
        }
        if let Some((user, host)) = core.split_once('@') {
            if !user.is_empty() && !host.is_empty() && !user.contains('/') && !user.contains(':') {
                return Some(if scrub_hosts { "[USER]@[HOST]".into() } else { format!("[USER]@{host}") });
            }
        }
        if scrub_hosts {
            if looks_like_ipv4(core) {
                return Some("[IP]".into());
            }
            if looks_like_ipv6(core) {
                return Some("[IP]".into());
            }
            if looks_like_hostname(core) {
                return Some("[HOST]".into());
            }
        }
        None
    });

    // 5) deretan >= 12 kata huruf kecil (kemungkinan recovery phrase BIP39)
    scrub_word_runs(&out)
}

fn scrub_home(s: &str) -> String {
    let mut out = s.to_string();
    for (prefix, sep) in
        [("C:\\Users\\", '\\'), ("c:\\users\\", '\\'), ("C:/Users/", '/'), ("/home/", '/'), ("/Users/", '/')]
    {
        let mut res = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(i) = rest.find(prefix) {
            res.push_str(&rest[..i + prefix.len()]);
            let after = &rest[i + prefix.len()..];
            let end =
                after.find(|c: char| c == sep || c.is_whitespace() || c == '"' || c == '\'').unwrap_or(after.len());
            res.push_str("[USER]");
            rest = &after[end..];
        }
        res.push_str(rest);
        out = res;
    }
    out
}

fn scrub_word_runs(s: &str) -> String {
    let words: Vec<&str> = s.split(' ').collect();
    let is_word = |w: &str| (3..=8).contains(&w.len()) && w.chars().all(|c| c.is_ascii_lowercase());
    let mut out: Vec<&str> = Vec::with_capacity(words.len());
    let mut i = 0;
    while i < words.len() {
        let mut j = i;
        while j < words.len() && is_word(words[j]) {
            j += 1;
        }
        if j - i >= 12 {
            out.push("[REDACTED-WORDS]");
            i = j;
        } else {
            out.push(words[i]);
            i += 1;
        }
    }
    out.join(" ")
}

impl CrashReport {
    pub fn from_panic(process: &str, info: &std::panic::PanicHookInfo<'_>, scrub_hosts: bool) -> Self {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "panic".into()
        };
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let backtrace = tidy_backtrace(&bt).into_iter().take(60).map(|l| scrub(&l, scrub_hosts)).collect();
        CrashReport {
            id: uuid::Uuid::now_v7().simple().to_string(),
            process: process.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            message: scrub(&msg, scrub_hosts),
            location: info.location().map(|l| scrub(&format!("{}:{}", l.file(), l.line()), scrub_hosts)),
            backtrace,
        }
    }

    pub fn write_to(&self, dir: &Path) -> std::io::Result<PathBuf> {
        std::fs::create_dir_all(dir)?;
        let p = dir.join(format!("{}.json", self.id));
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(&tmp, &p)?;
        Ok(p)
    }
}

/// Satu baris per frame (`fungsi @ file:baris`), tanpa frame mesin panic/backtrace
/// dan tanpa path toolchain (`/rustc/<hash>/library/...`).
pub fn tidy_backtrace(bt: &str) -> Vec<String> {
    const NOISE: &[&str] = &[
        "std::backtrace",
        "std::panicking",
        "core::panicking",
        "std::sys::backtrace",
        "rust_begin_unwind",
        "termeow_core::crash::",
        "__rust_",
    ];
    let mut frames: Vec<(String, Option<String>)> = vec![];
    for line in bt.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(at) = line.strip_prefix("at ") {
            if let Some(last) = frames.last_mut() {
                if last.1.is_none() && !at.starts_with("/rustc/") {
                    last.1 = Some(at.trim_start_matches(".\\").trim_start_matches("./").to_string());
                }
            }
            continue;
        }
        // "12: nama::fungsi" -> "nama::fungsi"
        let name = match line.split_once(": ") {
            Some((n, rest)) if n.chars().all(|c| c.is_ascii_digit()) => rest,
            _ => line,
        };
        frames.push((name.to_string(), None));
    }
    frames
        .into_iter()
        .filter(|(n, _)| !NOISE.iter().any(|p| n.contains(p)))
        .map(|(n, at)| match at {
            Some(a) => format!("{n} @ {a}"),
            None => n,
        })
        .collect()
}

/// Pasang panic hook yang menulis crash report ke `dir` (hook sebelumnya tetap dipanggil).
pub fn install_panic_hook(process: &'static str, dir: PathBuf, scrub_hosts: bool) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let r = CrashReport::from_panic(process, info, scrub_hosts);
        let _ = r.write_to(&dir);
        prev(info);
    }));
}

/// Laporan yang belum terkirim, terlama dahulu (maks `limit`).
pub fn pending(dir: &Path, limit: usize) -> Vec<(PathBuf, CrashReport)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter_map(|p| {
            let r: CrashReport = serde_json::from_slice(&std::fs::read(&p).ok()?).ok()?;
            Some((p, r))
        })
        .collect();
    v.sort_by(|a, b| a.1.timestamp.cmp(&b.1.timestamp).then(a.1.id.cmp(&b.1.id)));
    v.truncate(limit);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_key_values_and_pem() {
        let s = scrub(
            r#"auth failed password=hunter2 for "passphrase": "s3cr3t phrase" token:abc123, ok
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ
-----END OPENSSH PRIVATE KEY-----
done"#,
            true,
        );
        for leak in ["hunter2", "s3cr3t", "abc123", "b3BlbnNzaC1rZXkt"] {
            assert!(!s.contains(leak), "bocor {leak}: {s}");
        }
        assert!(s.contains("password=[REDACTED]"));
        assert!(s.contains("[REDACTED-PEM]"));
        assert!(s.contains("auth failed") && s.ends_with("done"));
    }

    #[test]
    fn scrubs_identities_hosts_and_keys() {
        let s = scrub(
            "connect root@db.prod.example.com:22 via 10.1.2.3 and [2001:db8::1] key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop fp a3f1c2d4e5b6a7980123456789abcdef0011",
            true,
        );
        for leak in ["root", "db.prod.example.com", "10.1.2.3", "2001:db8", "AAAAC3Nza", "a3f1c2d4e5b6a798"] {
            assert!(!s.contains(leak), "bocor {leak}: {s}");
        }
        // hostname opsional: bisa dibiarkan bila pengguna memilih
        let s = scrub("gagal ke db.example.com port 22", false);
        assert!(s.contains("db.example.com"));
        let s = scrub("gagal ke db.example.com port 22", true);
        assert!(!s.contains("db.example.com"));
    }

    #[test]
    fn keeps_code_locations_readable() {
        let s = scrub(
            "panicked at crates/termeow-core/src/ssh.rs:120:5: index out of bounds: the len is 3 but the index is 7",
            true,
        );
        assert_eq!(
            s,
            "panicked at crates/termeow-core/src/ssh.rs:120:5: index out of bounds: the len is 3 but the index is 7"
        );
        let s = scrub(r"C:\Users\Mocha\AppData\Local\termeow\vault.db /home/kidz/.ssh/id_ed25519", true);
        assert!(!s.contains("Mocha") && !s.contains("kidz"), "{s}");
        assert!(s.contains(r"C:\Users\[USER]\AppData") && s.contains("/home/[USER]/.ssh"));
        assert!(scrub("termeow 0.1.0 tauri 2.13.0", true).contains("2.13.0"));
    }

    #[test]
    fn scrubs_recovery_phrase_like_runs() {
        let words = "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let s = scrub(&format!("kunci: {words} selesai"), true);
        assert!(!s.contains("absorb"), "{s}");
    }

    #[test]
    fn tidies_backtrace() {
        let bt = "   0: std::backtrace_rs::backtrace::win64::trace
             at /rustc/abc/library/std/src/backtrace.rs:85
   4: termeow_core::crash::CrashReport::from_panic
             at .\\crates\\termeow-core\\src\\crash.rs:326
   7: std::panicking::begin_panic_handler
   11: termeow_core::ssh::run
             at .\\crates\\termeow-core\\src\\ssh.rs:19
   12: tokio::runtime::task::poll
             at /rustc/abc/library/core/x.rs:1";
        assert_eq!(
            tidy_backtrace(bt),
            vec![
                "termeow_core::ssh::run @ crates\\termeow-core\\src\\ssh.rs:19".to_string(),
                "tokio::runtime::task::poll".to_string()
            ]
        );
    }

    #[test]
    fn write_and_list_pending() {
        let d = tempfile::tempdir().unwrap();
        let mk = |ts, id: &str| CrashReport {
            id: id.into(),
            process: "core".into(),
            version: "0".into(),
            os: "windows".into(),
            arch: "x86_64".into(),
            timestamp: ts,
            message: "m".into(),
            location: None,
            backtrace: vec![],
        };
        mk(5, "b").write_to(d.path()).unwrap();
        mk(1, "a").write_to(d.path()).unwrap();
        std::fs::write(d.path().join("rusak.json"), b"{").unwrap();
        let p = pending(d.path(), 10);
        assert_eq!(p.iter().map(|x| x.1.id.as_str()).collect::<Vec<_>>(), vec!["a", "b"]);
    }
}
