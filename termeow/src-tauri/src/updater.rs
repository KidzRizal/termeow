//! Auto update (PLT-01) dengan tauri-plugin-updater: manifest + paket ditandatangani
//! Ed25519 (minisign), public key ditanam di binary, downgrade ditolak
//! (`requireSignedVersion`). Lihat docs/06-update-recommendations.md bagian C.
//!
//! Alur: cek berkala -> unduh di latar belakang + verifikasi -> UI menampilkan
//! "Restart untuk update". Tidak pernah memaksa restart saat ada sesi aktif.

use crate::commands::S;
use crate::AppError;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::UpdaterExt;

/// Endpoint default per kanal. `{{target}}`/`{{arch}}` diganti plugin.
const DEFAULT_BASE: &str = "https://github.com/KidzRizal/termeow-releases/releases/latest/download";
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);

/// Kebijakan organisasi/distro (opsional) di `<data>/policy.json`:
/// `{ "updates": false }` atau `{ "update_endpoint": "https://mirror.internal/termeow/{{channel}}.json" }`.
#[derive(Debug, Default, Deserialize)]
struct Policy {
    updates: Option<bool>,
    update_endpoint: Option<String>,
}

fn policy(data: &std::path::Path) -> Policy {
    std::fs::read(data.join("policy.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Build distro/F-Droid: `TERMEOW_DISABLE_UPDATER=1` saat kompilasi mematikan updater internal.
pub const BUILD_DISABLED: bool = option_env!("TERMEOW_DISABLE_UPDATER").is_some();

pub fn endpoint_for(channel: &str, override_url: Option<&str>) -> String {
    let ch = if channel == "beta" { "beta" } else { "stable" };
    match override_url {
        Some(u) => u.replace("{{channel}}", ch),
        None => format!("{DEFAULT_BASE}/{ch}.json"),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpdateState {
    Disabled {
        reason: String,
    },
    Idle,
    Checking,
    UpToDate {
        checked_at: u64,
    },
    Downloading {
        version: String,
        done: u64,
        total: Option<u64>,
    },
    /// Terunduh & terverifikasi; menunggu restart.
    Ready {
        version: String,
        notes: Option<String>,
    },
    Error {
        message: String,
    },
}

pub struct Updates {
    state: Mutex<UpdateState>,
    /// Paket terverifikasi + objek update, siap dipasang.
    ready: Mutex<Option<(tauri_plugin_updater::Update, Vec<u8>)>>,
    /// Pasang saat app ditutup.
    on_exit: Mutex<bool>,
    busy: tokio::sync::Mutex<()>,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            state: Mutex::new(UpdateState::Idle),
            ready: Mutex::new(None),
            on_exit: Mutex::new(false),
            busy: tokio::sync::Mutex::new(()),
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn set_state(app: &AppHandle, s: UpdateState) {
    if let Some(u) = app.try_state::<Updates>() {
        *u.state.lock().unwrap() = s.clone();
    }
    let _ = app.emit("update-state", s);
}

/// Konfigurasi aktif: (kanal, endpoint) atau alasan dimatikan.
fn config(app: &AppHandle) -> Result<(String, String), String> {
    if BUILD_DISABLED {
        return Err("Update dikelola oleh package manager".into());
    }
    if std::path::Path::new("/.flatpak-info").exists() {
        return Err("Update dikelola oleh Flatpak".into());
    }
    let state = app.state::<std::sync::Arc<crate::commands::AppState>>();
    let p = policy(&state.paths.dir);
    if p.updates == Some(false) {
        return Err("Update dinonaktifkan oleh kebijakan organisasi".into());
    }
    // setting disimpan di vault; saat terkunci pakai salinan terakhir (lihat `remember`)
    let (enabled, channel) = *LAST.lock().unwrap();
    if !enabled {
        return Err("Update otomatis dimatikan di Pengaturan".into());
    }
    let ch = if channel { "beta" } else { "stable" };
    // khusus build debug (uji E2E updater ke server lokal); build rilis mengabaikan env ini
    if cfg!(debug_assertions) {
        if let Ok(e) = std::env::var("TERMEOW_TEST_UPDATE_ENDPOINT") {
            return Ok((ch.into(), e));
        }
    }
    Ok((ch.into(), endpoint_for(ch, p.update_endpoint.as_deref())))
}

/// (auto_update, beta) terakhir yang diketahui dari Settings.
static LAST: Mutex<(bool, bool)> = Mutex::new((true, false));

pub fn remember(auto_update: bool, beta: bool) {
    *LAST.lock().unwrap() = (auto_update, beta);
}

/// Cek + unduh + verifikasi. Tidak memasang.
pub async fn check_and_download(app: AppHandle) -> Result<UpdateState, String> {
    let updates = app.state::<Updates>();
    let _guard = updates.busy.lock().await;
    let current = updates.state.lock().unwrap().clone();
    if matches!(current, UpdateState::Ready { .. }) {
        return Ok(current);
    }
    let (_ch, endpoint) = match config(&app) {
        Ok(c) => c,
        Err(reason) => {
            let s = UpdateState::Disabled { reason };
            set_state(&app, s.clone());
            return Ok(s);
        }
    };
    set_state(&app, UpdateState::Checking);
    let run = async {
        let url = endpoint.parse::<tauri::Url>().map_err(|e| e.to_string())?;
        let updater = app
            .updater_builder()
            .endpoints(vec![url])
            .map_err(|e| e.to_string())?
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        let Some(update) = updater.check().await.map_err(|e| e.to_string())? else {
            return Ok(UpdateState::UpToDate { checked_at: now() });
        };
        let version = update.version.clone();
        let notes = update.body.clone();
        let mut done = 0u64;
        let mut last = std::time::Instant::now();
        let app2 = app.clone();
        let v2 = version.clone();
        let bytes = update
            .download(
                move |n, total| {
                    done += n as u64;
                    if last.elapsed() > Duration::from_millis(250) {
                        last = std::time::Instant::now();
                        set_state(&app2, UpdateState::Downloading { version: v2.clone(), done, total });
                    }
                },
                || {},
            )
            .await
            .map_err(|e| e.to_string())?; // download() memverifikasi tanda tangan
        *app.state::<Updates>().ready.lock().unwrap() = Some((update, bytes));
        Ok::<_, String>(UpdateState::Ready { version, notes })
    };
    let s = match run.await {
        Ok(s) => s,
        Err(message) => UpdateState::Error { message },
    };
    set_state(&app, s.clone());
    Ok(s)
}

/// Loop latar belakang: cek 30 detik setelah start, lalu tiap 6 jam.
pub fn start(app: AppHandle) {
    app.manage(Updates::default());
    if let Err(reason) = config(&app) {
        set_state(&app, UpdateState::Disabled { reason });
    }
    // mode uji: tanpa cek otomatis (uji memanggil update_check sendiri)
    if cfg!(debug_assertions) && std::env::var_os("TERMEOW_TEST_UPDATE_ENDPOINT").is_some() {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            let _ = check_and_download(app.clone()).await;
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

fn install_now(app: &AppHandle) -> Result<(), String> {
    let ready = app.state::<Updates>().ready.lock().unwrap().take();
    let Some((update, bytes)) = ready else {
        return Err("Belum ada update yang siap".into());
    };
    // Windows: installer dijalankan lalu proses ini keluar; Linux: perlu restart.
    update.install(bytes).map_err(|e| e.to_string())?;
    app.restart();
}

#[tauri::command]
pub fn update_status(app: AppHandle) -> UpdateState {
    app.state::<Updates>().state.lock().unwrap().clone()
}

#[tauri::command]
pub async fn update_check(app: AppHandle) -> Result<UpdateState, AppError> {
    check_and_download(app).await.map_err(|e| AppError::new("update", e))
}

/// Pasang sekarang. Ditolak bila masih ada sesi aktif kecuali `force` (UI sudah konfirmasi).
#[tauri::command]
pub fn update_install(app: AppHandle, state: S<'_>, force: bool) -> Result<(), AppError> {
    let active = state.session_count();
    if active > 0 && !force {
        return Err(AppError::new("sessions_active", format!("{active} sesi masih aktif")));
    }
    install_now(&app).map_err(|e| AppError::new("update", e))
}

/// Pasang saat app ditutup (tanpa mengganggu sesi).
#[tauri::command]
pub fn update_on_exit(app: AppHandle, enabled: bool) {
    *app.state::<Updates>().on_exit.lock().unwrap() = enabled;
}

/// Dipanggil dari RunEvent::Exit.
pub fn on_app_exit(app: &AppHandle) {
    let Some(u) = app.try_state::<Updates>() else { return };
    if !*u.on_exit.lock().unwrap() {
        return;
    }
    let ready = u.ready.lock().unwrap().take();
    if let Some((update, bytes)) = ready {
        let _ = update.install(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_per_channel_and_override() {
        assert_eq!(endpoint_for("stable", None), format!("{DEFAULT_BASE}/stable.json"));
        assert_eq!(endpoint_for("beta", None), format!("{DEFAULT_BASE}/beta.json"));
        assert_eq!(endpoint_for("nightly??", None), format!("{DEFAULT_BASE}/stable.json"));
        assert_eq!(
            endpoint_for("beta", Some("https://mirror.corp/termeow/{{channel}}.json")),
            "https://mirror.corp/termeow/beta.json"
        );
    }

    #[test]
    fn policy_file_is_optional_and_parsed() {
        let d = tempfile::tempdir().unwrap();
        assert!(policy(d.path()).updates.is_none());
        std::fs::write(d.path().join("policy.json"), br#"{"updates": false}"#).unwrap();
        assert_eq!(policy(d.path()).updates, Some(false));
        std::fs::write(d.path().join("policy.json"), b"{rusak").unwrap();
        assert!(policy(d.path()).updates.is_none());
    }
}
