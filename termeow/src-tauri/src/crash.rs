//! Crash reporting opt-in (PLT-03).
//!
//! - Panic app host & sidecar core -> file JSON tersamarkan di `<data>/crashes/`
//!   (lihat `termeow_core::crash`). Tidak ada request jaringan tanpa opt-in.
//! - Persetujuan + DSN disalin dari Settings (terenkripsi di vault) ke
//!   `<data>/crash-consent.json` agar crash sebelum vault dibuka tetap tercatat dan
//!   bisa dikirim. DSN Sentry bukan rahasia (kunci publik ingest).
//! - Pengiriman: format envelope Sentry, kompatibel dengan GlitchTip/Sentry self-host.
//!   Tidak ada `server_name`, user, alamat host, atau isi terminal.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use termeow_core::crash::{self, CrashReport};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Consent {
    pub enabled: bool,
    pub dsn: Option<String>,
    #[serde(default = "yes")]
    pub scrub_hosts: bool,
}
fn yes() -> bool {
    true
}

pub fn crash_dir(data: &Path) -> PathBuf {
    data.join("crashes")
}
fn consent_path(data: &Path) -> PathBuf {
    data.join("crash-consent.json")
}

pub fn load_consent(data: &Path) -> Consent {
    std::fs::read(consent_path(data)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_consent(data: &Path, c: &Consent) -> std::io::Result<()> {
    let p = consent_path(data);
    if !c.enabled && c.dsn.is_none() {
        let _ = std::fs::remove_file(&p);
        return Ok(());
    }
    std::fs::create_dir_all(data)?;
    std::fs::write(p, serde_json::to_vec(c).map_err(std::io::Error::other)?)
}

/// DSN `scheme://PUBLIC_KEY@host[:port][/path]/PROJECT_ID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dsn {
    pub scheme: String,
    pub public_key: String,
    pub host: String,
    pub path: String,
    pub project_id: String,
}

impl Dsn {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (scheme, rest) = s.split_once("://").ok_or("DSN harus diawali https://")?;
        if scheme != "https" && scheme != "http" {
            return Err("skema DSN harus https (atau http untuk server lokal)".into());
        }
        let (key, rest) = rest.split_once('@').ok_or("DSN tidak memuat public key (KEY@host)")?;
        let public_key = key.split(':').next().unwrap_or("").to_string();
        if public_key.is_empty() || !public_key.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("public key DSN tidak valid".into());
        }
        let rest = rest.trim_end_matches('/');
        let (hostpath, project_id) = rest.rsplit_once('/').ok_or("DSN tidak memuat project id")?;
        if project_id.is_empty() || !project_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err("project id DSN tidak valid".into());
        }
        let (host, path) = match hostpath.split_once('/') {
            Some((h, p)) => (h.to_string(), format!("/{p}")),
            None => (hostpath.to_string(), String::new()),
        };
        if host.is_empty() || host.contains(|c: char| c.is_whitespace() || c == '?' || c == '#') {
            return Err("host DSN tidak valid".into());
        }
        if scheme == "http" {
            let h = host.split(':').next().unwrap_or("");
            if !(h == "127.0.0.1" || h == "localhost" || h == "[::1]") {
                return Err("http hanya diizinkan untuk localhost; gunakan https".into());
            }
        }
        Ok(Dsn { scheme: scheme.into(), public_key, host, path, project_id: project_id.into() })
    }

    pub fn envelope_url(&self) -> String {
        format!("{}://{}{}/api/{}/envelope/", self.scheme, self.host, self.path, self.project_id)
    }

    pub fn auth_header(&self) -> String {
        format!(
            "Sentry sentry_version=7, sentry_key={}, sentry_client=termeow/{}",
            self.public_key,
            env!("CARGO_PKG_VERSION")
        )
    }
}

/// Envelope Sentry satu event (header, item header, payload) dipisah newline.
pub fn envelope(r: &CrashReport, dsn: &Dsn) -> Vec<u8> {
    let frames: Vec<serde_json::Value> = r
        .backtrace
        .iter()
        .rev() // Sentry: frame terdalam terakhir
        .map(|l| serde_json::json!({ "function": l, "in_app": l.contains("termeow") }))
        .collect();
    let event = serde_json::json!({
        "event_id": r.id,
        "timestamp": r.timestamp,
        "platform": "native",
        "level": "fatal",
        "release": format!("termeow@{}", r.version),
        "tags": { "process": r.process },
        "contexts": { "os": { "name": r.os }, "device": { "arch": r.arch } },
        "exception": { "values": [{
            "type": "panic",
            "value": r.message,
            "mechanism": { "type": "panic", "handled": false },
            "stacktrace": { "frames": frames },
        }]},
        "extra": { "location": r.location },
    });
    let header = serde_json::json!({ "event_id": r.id, "sent_at": now_rfc3339_secs() });
    let _ = dsn;
    let mut out = serde_json::to_vec(&header).unwrap();
    out.push(b'\n');
    let payload = serde_json::to_vec(&event).unwrap();
    out.extend_from_slice(
        &serde_json::to_vec(&serde_json::json!({ "type": "event", "length": payload.len() })).unwrap(),
    );
    out.push(b'\n');
    out.extend_from_slice(&payload);
    out.push(b'\n');
    out
}

fn now_rfc3339_secs() -> String {
    // tanpa dependensi chrono: hitung tanggal UTC dari epoch
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // algoritma civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .user_agent(concat!("termeow/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Kirim laporan tertunda bila opt-in. File dihapus setelah diterima (2xx) atau
/// ditolak permanen (4xx selain 429). Mengembalikan jumlah yang terkirim.
pub fn upload_pending(data: &Path) -> Result<usize, String> {
    let c = load_consent(data);
    if !c.enabled {
        return Ok(0);
    }
    let dsn = Dsn::parse(c.dsn.as_deref().ok_or("DSN belum diisi")?)?;
    let a = agent();
    let mut sent = 0;
    for (path, r) in crash::pending(&crash_dir(data), 20) {
        let res = a
            .post(dsn.envelope_url())
            .header("X-Sentry-Auth", dsn.auth_header())
            .header("Content-Type", "application/x-sentry-envelope")
            .send(&envelope(&r, &dsn)[..]);
        match res {
            Ok(resp) => {
                let st = resp.status().as_u16();
                if (200..300).contains(&st) {
                    let _ = std::fs::remove_file(&path);
                    sent += 1;
                } else if st == 429 || st >= 500 {
                    return Err(format!("server crash report sibuk ({st})"));
                } else {
                    tracing::warn!("crash report {} ditolak ({st}); dibuang", r.id);
                    let _ = std::fs::remove_file(&path);
                }
            }
            Err(e) => return Err(format!("gagal mengirim crash report: {e}")),
        }
    }
    Ok(sent)
}

/// Dipanggil sekali saat app start: hook panic app + loop pengiriman berkala.
pub fn init(data: PathBuf) {
    let c = load_consent(&data);
    crash::install_panic_hook("app", crash_dir(&data), c.scrub_hosts);
    std::thread::Builder::new()
        .name("crash-upload".into())
        .spawn(move || loop {
            if let Err(e) = upload_pending(&data) {
                tracing::debug!("{e}");
            }
            std::thread::sleep(Duration::from_secs(60));
        })
        .ok();
}

#[derive(Debug, Serialize)]
pub struct CrashStatus {
    pub pending: usize,
    pub dir: String,
}

#[tauri::command]
pub fn crash_status(state: crate::commands::S<'_>) -> CrashStatus {
    let dir = crash_dir(&state.paths.dir);
    CrashStatus { pending: crash::pending(&dir, 1000).len(), dir: dir.display().to_string() }
}

/// Kirim sekarang (setelah opt-in). Error dikembalikan agar UI bisa menampilkan.
#[tauri::command]
pub async fn crash_send_now(state: crate::commands::S<'_>) -> Result<usize, crate::AppError> {
    let data = state.paths.dir.clone();
    tauri::async_runtime::spawn_blocking(move || upload_pending(&data))
        .await
        .map_err(|e| crate::AppError::new("internal", e.to_string()))?
        .map_err(|e| crate::AppError::new("crash", e))
}

#[tauri::command]
pub fn crash_clear(state: crate::commands::S<'_>) -> usize {
    let dir = crash_dir(&state.paths.dir);
    let all = crash::pending(&dir, usize::MAX);
    for (p, _) in &all {
        let _ = std::fs::remove_file(p);
    }
    all.len()
}

#[tauri::command]
pub fn crash_validate_dsn(dsn: String) -> Result<String, crate::AppError> {
    Dsn::parse(&dsn).map(|d| d.envelope_url()).map_err(crate::AppError::invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn parses_dsn() {
        let d = Dsn::parse("https://abc123@o1.ingest.sentry.io/42").unwrap();
        assert_eq!(d.envelope_url(), "https://o1.ingest.sentry.io/api/42/envelope/");
        let d = Dsn::parse("https://k@glitchtip.example.org:8443/sub/7").unwrap();
        assert_eq!(d.envelope_url(), "https://glitchtip.example.org:8443/sub/api/7/envelope/");
        assert!(d.auth_header().contains("sentry_key=k"));
        assert!(Dsn::parse("http://k@127.0.0.1:9000/1").is_ok());
        for bad in ["", "ftp://k@h/1", "https://h/1", "https://k@h", "http://k@evil.example/1", "https://k k@h/1"] {
            assert!(Dsn::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rfc3339_is_well_formed() {
        let t = now_rfc3339_secs();
        assert_eq!(t.len(), 20);
        assert!(t.ends_with('Z') && t.as_bytes()[10] == b'T');
        assert!(t.starts_with("20"));
    }

    fn sample(id: &str) -> CrashReport {
        CrashReport {
            id: id.into(),
            process: "core".into(),
            version: "0.1.0".into(),
            os: "windows".into(),
            arch: "x86_64".into(),
            timestamp: 1,
            message: "index out of bounds".into(),
            location: Some("src/x.rs:1".into()),
            backtrace: vec!["termeow_core::ssh::run".into(), "tokio::runtime".into()],
        }
    }

    #[test]
    fn opt_in_upload_sends_envelope_and_deletes() {
        let data = tempfile::tempdir().unwrap();
        sample("a1").write_to(&crash_dir(data.path())).unwrap();
        // tanpa opt-in: tidak ada request, file tetap
        assert_eq!(upload_pending(data.path()).unwrap(), 0);
        assert_eq!(crash::pending(&crash_dir(data.path()), 10).len(), 1);

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = vec![];
            let mut tmp = [0u8; 4096];
            loop {
                let n = s.read(&mut tmp).unwrap();
                buf.extend_from_slice(&tmp[..n]);
                let txt = String::from_utf8_lossy(&buf);
                if let Some(h) = txt.find("\r\n\r\n") {
                    let len: usize = txt[..h]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if buf.len() >= h + 4 + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}").unwrap();
            String::from_utf8(buf).unwrap()
        });
        save_consent(
            data.path(),
            &Consent { enabled: true, dsn: Some(format!("http://pubkey@127.0.0.1:{port}/9")), scrub_hosts: true },
        )
        .unwrap();
        assert_eq!(upload_pending(data.path()).unwrap(), 1);
        let req = srv.join().unwrap();
        assert!(req.starts_with("POST /api/9/envelope/ HTTP/1.1"), "{req}");
        assert!(req.contains("sentry_key=pubkey"));
        assert!(req.contains("\"event_id\":\"a1\"") && req.contains("index out of bounds"));
        assert!(!req.to_ascii_lowercase().contains("server_name"));
        assert!(crash::pending(&crash_dir(data.path()), 10).is_empty(), "terkirim -> dihapus");
    }
}
