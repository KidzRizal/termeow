//! Command IPC (tervalidasi serde). Tidak ada command yang mengembalikan rahasia
//! mentah kecuali `secret_reveal` yang memerlukan re-auth master password.

use crate::dto::*;
use crate::{AppError, AppResult};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};
use termeow_proto::{self as proto, Command, PromptAnswer, PtySize, SessionId, WireSecret};
use termeow_vault::{
    self as v, Argon2Params, RecoveryKey, SecretStore, SecurityMode, UnlockThrottle, Vault, VaultPaths,
};
use tokio::sync::mpsc;

pub struct AppState {
    pub(crate) paths: VaultPaths,
    vault: Mutex<Option<Vault>>,
    throttle: Mutex<UnlockThrottle>,
    pending_recovery: Mutex<Option<(Vec<String>, [usize; 3])>>,
    last_activity: Mutex<Instant>,
    core: Mutex<Option<mpsc::UnboundedSender<Command>>>,
    core_mode: Mutex<String>,
    sessions: Mutex<HashSet<SessionId>>,
    next_sid: AtomicU64,
    store: Arc<dyn SecretStore>,
    store_ok: Mutex<Option<bool>>,
}

impl AppState {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            paths: VaultPaths::new(dir),
            vault: Mutex::new(None),
            throttle: Mutex::new(UnlockThrottle::new()),
            pending_recovery: Mutex::new(None),
            last_activity: Mutex::new(Instant::now()),
            core: Mutex::new(None),
            core_mode: Mutex::new(String::new()),
            sessions: Mutex::new(HashSet::new()),
            next_sid: AtomicU64::new(1),
            store: if std::env::var_os("TERMEOW_NO_SECRET_STORE").is_some() {
                Arc::new(v::secret_store::NoStore)
            } else {
                Arc::from(v::platform_store())
            },
            store_ok: Mutex::new(None),
        }
    }

    /// Cek sekali apakah OS secret store bisa dipakai (tulis + baca + hapus entri uji).
    fn store_available(&self) -> bool {
        let mut g = self.store_ok.lock().unwrap();
        *g.get_or_insert_with(|| {
            // probe singkat: keyring terkunci/tanpa prompter jangan menahan onboarding
            let k = format!("probe-{}", uuid::Uuid::now_v7());
            let store = self.store.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let ok = store.set(&k, b"termeow").is_ok() && store.get(&k).ok().as_deref() == Some(b"termeow");
                let _ = store.delete(&k);
                let _ = tx.send(ok);
            });
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or(false)
        })
    }

    pub fn set_core(&self, tx: mpsc::UnboundedSender<Command>, mode: String) {
        *self.core.lock().unwrap() = Some(tx);
        *self.core_mode.lock().unwrap() = mode;
    }

    pub(crate) fn send(&self, c: Command) -> AppResult<()> {
        let g = self.core.lock().unwrap();
        let tx = g.as_ref().ok_or_else(|| AppError::new("core", "Core belum siap"))?;
        tx.send(c).map_err(|_| AppError::new("core", "Core tidak berjalan"))
    }

    pub fn remove_session(&self, sid: SessionId) {
        self.sessions.lock().unwrap().remove(&sid);
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    pub fn drain_sessions(&self) -> Vec<SessionId> {
        self.sessions.lock().unwrap().drain().collect()
    }

    pub(crate) fn with_vault<T>(&self, f: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T> {
        let mut g = self.vault.lock().unwrap();
        let v = g.as_mut().ok_or_else(AppError::locked)?;
        f(v)
    }

    pub fn trust_host_key(&self, host: &str, port: u16, key_type: &str, public_key: &str, fp: &str) -> AppResult<()> {
        self.with_vault(|v| Ok(v.trust_host_key(host, port, key_type, public_key, fp)?))
    }

    pub(crate) fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    fn lock_now(&self) {
        // Drop Vault = koneksi SQLCipher ditutup + kunci di-zeroize.
        self.vault.lock().unwrap().take();
        self.pending_recovery.lock().unwrap().take();
    }
}

pub(crate) type S<'a> = State<'a, Arc<AppState>>;

/// Lokasi data: env TERMEOW_DATA_DIR, Windows %APPDATA%\Termeow, Linux $XDG_DATA_HOME/termeow.
pub fn data_dir(app: &AppHandle) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(d) = std::env::var_os("TERMEOW_DATA_DIR") {
        return Ok(PathBuf::from(d));
    }
    #[cfg(windows)]
    if let Some(a) = std::env::var_os("APPDATA") {
        return Ok(PathBuf::from(a).join("Termeow"));
    }
    #[cfg(target_os = "linux")]
    if let Some(p) = directories::BaseDirs::new() {
        return Ok(p.data_dir().join("termeow"));
    }
    Ok(app.path().app_data_dir()?)
}

/// Auto-lock idle (US-07 AC3). Sesi SSH yang berjalan tetap hidup (mode Protected).
pub fn start_autolock(app: AppHandle, state: Arc<AppState>) {
    tauri::async_runtime::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(3));
        loop {
            t.tick().await;
            let (minutes, on_os_lock) = {
                let g = state.vault.lock().unwrap();
                match g.as_ref() {
                    Some(v) => {
                        let s = v.settings();
                        (s.auto_lock_minutes, s.lock_on_os_lock)
                    }
                    None => continue,
                }
            };
            if on_os_lock && crate::oslock::is_session_locked() == Some(true) {
                state.lock_now();
                let _ = app.emit("vault-locked", "os");
                continue;
            }
            if minutes == 0 {
                continue;
            }
            let idle = state.last_activity.lock().unwrap().elapsed();
            if idle >= Duration::from_secs(minutes as u64 * 60) {
                state.lock_now();
                let _ = app.emit("vault-locked", "idle");
            }
        }
    });
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> AppResult<T> + Send + 'static) -> AppResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| AppError::new("internal", e.to_string()))?
}

// ---------------- app & vault ----------------

#[tauri::command]
pub fn app_info(state: S<'_>) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        core_mode: state.core_mode.lock().unwrap().clone(),
        default_shell: termeow_core::default_shell(),
        shells: termeow_core::available_shells(),
        os: std::env::consts::OS,
    }
}

#[tauri::command]
pub fn vault_status(state: S<'_>) -> VaultStatus {
    let g = state.vault.lock().unwrap();
    let exists = state.paths.exists();
    VaultStatus {
        exists,
        unlocked: g.is_some(),
        mode: g.as_ref().map(|v| v.mode()).or_else(|| exists.then(|| Vault::stored_mode(&state.paths).ok()).flatten()),
        store_available: state.store_available(),
        store_name: state.store.name().to_owned(),
        retry_after_secs: state.throttle.lock().unwrap().remaining().map(|d| d.as_secs() + 1),
        pending_recovery_confirm: state.pending_recovery.lock().unwrap().is_some(),
        data_dir: state.paths.dir.display().to_string(),
    }
}

fn challenge_for(rk: &RecoveryKey) -> RecoveryChallenge {
    RecoveryChallenge { words: rk.words().to_vec(), confirm_indices: RecoveryKey::challenge_indices() }
}

fn password_params() -> Argon2Params {
    if std::env::var_os("TERMEOW_FAST_KDF_FOR_TESTS").is_some() {
        return Argon2Params::MIN_DESKTOP;
    }
    Argon2Params::calibrate(1000)
}

/// Buat vault baru (mode Protected). Mengembalikan recovery key + tantangan konfirmasi.
#[tauri::command]
pub async fn vault_create(state: S<'_>, password: String, mode: SecurityMode) -> AppResult<RecoveryChallenge> {
    let st = state.inner().clone();
    let pw = zeroize::Zeroizing::new(password);
    blocking(move || {
        // Tanpa secret store, mode Standard otomatis menjadi Protected (09 §3).
        let mode = if mode == SecurityMode::Standard && !st.store_available() { SecurityMode::Protected } else { mode };
        let store = (mode == SecurityMode::Standard).then_some(st.store.as_ref());
        let (mut vault, rk) = Vault::create_with(&st.paths, &pw, password_params(), mode, store)?;
        let mut s = vault.settings();
        s.recovery_confirmed = false;
        vault.save_settings(s)?;
        let ch = challenge_for(&rk);
        *st.pending_recovery.lock().unwrap() = Some((ch.words.clone(), ch.confirm_indices));
        *st.vault.lock().unwrap() = Some(vault);
        st.touch();
        Ok(ch)
    })
    .await
}

/// Konfirmasi 3 kata acak (tidak bisa dilewati, 09 bagian 8).
#[tauri::command]
pub fn vault_confirm_recovery(state: S<'_>, answers: Vec<String>) -> AppResult<()> {
    let (words, idx) = state
        .pending_recovery
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| AppError::invalid("Tidak ada recovery key yang menunggu konfirmasi"))?;
    if answers.len() != 3 || idx.iter().zip(&answers).any(|(i, a)| words[*i] != a.trim().to_lowercase()) {
        return Err(AppError::new("recovery_mismatch", "Kata tidak cocok. Periksa lagi recovery key Anda."));
    }
    state.with_vault(|v| {
        let mut s = v.settings();
        s.recovery_confirmed = true;
        Ok(v.save_settings(s)?)
    })?;
    state.pending_recovery.lock().unwrap().take();
    Ok(())
}

fn check_throttle(state: &AppState) -> AppResult<()> {
    if let Some(d) = state.throttle.lock().unwrap().remaining() {
        return Err(AppError::new(
            "throttled",
            format!("Terlalu banyak percobaan. Coba lagi dalam {} detik.", d.as_secs() + 1),
        ));
    }
    Ok(())
}

/// Unlock dengan master password. Jika onboarding recovery belum selesai,
/// recovery key dibuat ulang dan tantangan dikembalikan.
#[tauri::command]
pub async fn vault_unlock(state: S<'_>, password: String) -> AppResult<Option<RecoveryChallenge>> {
    check_throttle(&state)?;
    let st = state.inner().clone();
    let pw = zeroize::Zeroizing::new(password);
    blocking(move || {
        let res = Vault::unlock_password(&st.paths, &pw);
        let mut vault = match res {
            Ok(v) => {
                st.throttle.lock().unwrap().record_success();
                v
            }
            Err(v::VaultError::WrongPassword) => {
                let d = st.throttle.lock().unwrap().record_failure();
                return Err(AppError::new(
                    "wrong_password",
                    format!("Password salah. Tunggu {} detik sebelum mencoba lagi.", d.as_secs()),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let mut challenge = None;
        if !vault.settings().recovery_confirmed {
            let rk = vault.regenerate_recovery(&pw)?;
            let ch = challenge_for(&rk);
            *st.pending_recovery.lock().unwrap() = Some((ch.words.clone(), ch.confirm_indices));
            challenge = Some(ch);
        }
        *st.vault.lock().unwrap() = Some(vault);
        st.touch();
        Ok(challenge)
    })
    .await
}

/// Unlock mode Standard lewat OS secret store (tanpa password).
#[tauri::command]
pub async fn vault_unlock_os(state: S<'_>) -> AppResult<()> {
    let st = state.inner().clone();
    blocking(move || {
        let vault = Vault::unlock_os(&st.paths, st.store.as_ref())?;
        if !vault.settings().recovery_confirmed {
            // onboarding belum selesai: wajib lewat password agar recovery key bisa dibuat ulang
            return Err(AppError::new("need_password", "Selesaikan konfirmasi recovery key dengan master password."));
        }
        *st.vault.lock().unwrap() = Some(vault);
        st.touch();
        Ok(())
    })
    .await
}

/// Ganti mode keamanan (Standard <-> Protected). Re-auth master password.
#[tauri::command]
pub async fn vault_set_mode(state: S<'_>, password: String, mode: SecurityMode) -> AppResult<()> {
    let st = state.inner().clone();
    let pw = zeroize::Zeroizing::new(password);
    blocking(move || {
        if mode == SecurityMode::Standard && !st.store_available() {
            return Err(AppError::new("no_store", "OS secret store tidak tersedia di sistem ini."));
        }
        st.with_vault(|v| Ok(v.set_mode(&pw, mode, st.store.as_ref())?))
    })
    .await
}

/// QR recovery key yang sedang menunggu konfirmasi (matriks n x n).
#[tauri::command]
pub fn recovery_qr(state: S<'_>) -> AppResult<(usize, Vec<bool>)> {
    let g = state.pending_recovery.lock().unwrap();
    let (words, _) = g.as_ref().ok_or_else(|| AppError::invalid("Tidak ada recovery key yang ditampilkan"))?;
    Ok(crate::kit::qr_matrix(words))
}

/// Simpan Emergency Kit PDF (dialog simpan native). Hanya selama recovery key ditampilkan.
#[tauri::command]
pub async fn save_emergency_kit(app: AppHandle, state: S<'_>, lang: String) -> AppResult<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let words = state
        .pending_recovery
        .lock()
        .unwrap()
        .as_ref()
        .map(|(w, _)| zeroize::Zeroizing::new(w.clone()))
        .ok_or_else(|| AppError::invalid("Tidak ada recovery key yang ditampilkan"))?;
    let dlg = app.dialog().file().add_filter("PDF", &["pdf"]).set_file_name("Termeow-Emergency-Kit.pdf");
    let path = tauri::async_runtime::spawn_blocking(move || dlg.blocking_save_file())
        .await
        .map_err(|e| AppError::new("internal", e.to_string()))?;
    let Some(path) = path else { return Ok(None) };
    let path = path.into_path().map_err(|e| AppError::new("io", e.to_string()))?;
    let created = {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        crate::kit::ymd(secs)
    };
    let pdf = crate::kit::emergency_kit_pdf(&words, &created, &lang);
    std::fs::write(&path, pdf).map_err(|e| AppError::new("io", e.to_string()))?;
    Ok(Some(path.display().to_string()))
}

/// Salin password tersimpan ke clipboard sensitif (re-auth; auto-clear 60 dtk).
#[tauri::command]
pub async fn secret_copy(state: S<'_>, kind: String, id: String, password: String) -> AppResult<()> {
    let st = state.inner().clone();
    let pw = zeroize::Zeroizing::new(password);
    blocking(move || {
        let secret = st.with_vault(|v| {
            v.verify_password(&pw)?;
            let s = match kind.as_str() {
                "host" => v.get::<v::Host>(&id)?.password,
                "identity" => v.get::<v::Identity>(&id)?.password,
                _ => return Err(AppError::invalid("jenis rahasia tidak dikenal")),
            };
            s.map(|s| s.expose().to_owned()).ok_or_else(|| AppError::new("not_found", "Tidak ada password tersimpan"))
        })?;
        crate::clip::copy_sensitive(secret).map_err(|e| AppError::new("clipboard", e))
    })
    .await
}

/// Unlock dengan recovery key (lupa master password) lalu WAJIB set password baru.
#[tauri::command]
pub async fn vault_unlock_recovery(state: S<'_>, words: String, new_password: String) -> AppResult<RecoveryChallenge> {
    check_throttle(&state)?;
    let st = state.inner().clone();
    let words = zeroize::Zeroizing::new(words);
    let pw = zeroize::Zeroizing::new(new_password);
    blocking(move || {
        if pw.chars().count() < v::MIN_PASSWORD_LEN {
            return Err(v::VaultError::WeakPassword(v::MIN_PASSWORD_LEN).into());
        }
        let mut vault = match Vault::unlock_recovery(&st.paths, &words) {
            Ok(v) => v,
            Err(e @ v::VaultError::WrongRecoveryKey) => {
                st.throttle.lock().unwrap().record_failure();
                return Err(e.into());
            }
            Err(e) => return Err(e.into()),
        };
        st.throttle.lock().unwrap().record_success();
        vault.reset_password_after_recovery(&pw, password_params())?;
        // recovery key lama sudah dipakai: buat yang baru dan minta konfirmasi.
        let rk = vault.regenerate_recovery(&pw)?;
        let mut s = vault.settings();
        s.recovery_confirmed = false;
        vault.save_settings(s)?;
        let ch = challenge_for(&rk);
        *st.pending_recovery.lock().unwrap() = Some((ch.words.clone(), ch.confirm_indices));
        *st.vault.lock().unwrap() = Some(vault);
        st.touch();
        Ok(ch)
    })
    .await
}

#[tauri::command]
pub fn vault_lock(state: S<'_>) {
    state.lock_now();
}

#[tauri::command]
pub fn vault_touch(state: S<'_>) {
    state.touch();
}

#[tauri::command]
pub async fn vault_change_password(state: S<'_>, old_password: String, new_password: String) -> AppResult<()> {
    let st = state.inner().clone();
    let (old, new) = (zeroize::Zeroizing::new(old_password), zeroize::Zeroizing::new(new_password));
    blocking(move || st.with_vault(|v| Ok(v.change_password(&old, &new, password_params())?))).await
}

#[tauri::command]
pub async fn vault_regenerate_recovery(state: S<'_>, password: String) -> AppResult<RecoveryChallenge> {
    let st = state.inner().clone();
    let pw = zeroize::Zeroizing::new(password);
    blocking(move || {
        let ch = st.with_vault(|v| {
            let rk = v.regenerate_recovery(&pw)?;
            let mut s = v.settings();
            s.recovery_confirmed = false;
            v.save_settings(s)?;
            Ok(challenge_for(&rk))
        })?;
        *st.pending_recovery.lock().unwrap() = Some((ch.words.clone(), ch.confirm_indices));
        Ok(ch)
    })
    .await
}

// ---------------- data ----------------

#[tauri::command]
pub fn list_all(state: S<'_>) -> AppResult<AllData> {
    state.touch();
    state.with_vault(|v| {
        Ok(AllData {
            hosts: v.list::<v::Host>()?.iter().map(HostDto::from).collect(),
            groups: v.list::<v::Group>()?.iter().map(GroupDto::from).collect(),
            tags: v.list::<v::Tag>()?.into_iter().map(|t| TagDto { id: t.id, name: t.name }).collect(),
            identities: v
                .list::<v::Identity>()?
                .into_iter()
                .map(|i| IdentityDto {
                    has_password: i.password.as_ref().is_some_and(|p| !p.is_empty()),
                    id: i.id.clone(),
                    label: i.label.clone(),
                    username: i.username.clone(),
                    key_id: i.key_id.clone(),
                })
                .collect(),
            keys: v.list::<v::SshKey>()?.iter().map(KeyDto::from).collect(),
            known_hosts: v
                .list::<v::KnownHost>()?
                .into_iter()
                .map(|k| KnownHostDto {
                    id: k.id.clone(),
                    host_pattern: k.host_pattern.clone(),
                    key_type: k.key_type.clone(),
                    fingerprint_sha256: k.fingerprint_sha256.clone(),
                    added_at: k.added_at,
                })
                .collect(),
        })
    })
}

pub(crate) fn opt(s: Option<String>) -> Option<String> {
    s.map(|x| x.trim().to_owned()).filter(|x| !x.is_empty())
}

fn apply_secret(cur: &mut Option<termeow_vault::SecretString>, input: Option<String>) {
    match input {
        None => {}
        Some(s) if s.is_empty() => *cur = None,
        Some(s) => *cur = Some(s.into()),
    }
}

#[tauri::command]
pub fn save_host(state: S<'_>, host: HostInput) -> AppResult<String> {
    state.touch();
    if host.alias.trim().is_empty() {
        return Err(AppError::invalid("Alias wajib diisi"));
    }
    if host.protocol == v::Protocol::Ssh && host.address.trim().is_empty() {
        return Err(AppError::invalid("Address wajib diisi"));
    }
    if host.port == Some(0) {
        return Err(AppError::invalid("Port tidak valid"));
    }
    state.with_vault(|v| {
        let mut h = if host.id.is_empty() { v::Host::default() } else { v.get::<v::Host>(&host.id)? };
        h.group_id = opt(host.group_id);
        h.alias = host.alias.trim().to_owned();
        h.address = host.address.trim().to_owned();
        h.protocol = host.protocol;
        h.port = host.port;
        h.username = opt(host.username);
        h.identity_id = opt(host.identity_id);
        h.key_id = opt(host.key_id);
        h.keepalive_secs = host.keepalive_secs;
        apply_secret(&mut h.password, host.password);
        h.tag_ids = host.tag_ids;
        h.color = opt(host.color);
        h.notes = opt(host.notes);
        h.pinned = host.pinned;
        h.local_shell = opt(host.local_shell);
        if host.jump_host_ids.len() > v::MAX_JUMP_HOPS {
            return Err(AppError::invalid("Jump host maksimal 5"));
        }
        if !h.id.is_empty() && host.jump_host_ids.contains(&h.id) {
            return Err(AppError::invalid("Host tidak bisa menjadi jump host dirinya sendiri"));
        }
        h.jump_host_ids = host.jump_host_ids;
        h.charset = match opt(host.charset) {
            Some(cs) if cs.eq_ignore_ascii_case("utf-8") => None,
            Some(cs) if termeow_core::charset::SUPPORTED.contains(&cs.to_ascii_lowercase().as_str()) => {
                Some(cs.to_ascii_lowercase())
            }
            Some(cs) => return Err(AppError::invalid(format!("Charset tidak didukung: {cs}"))),
            None => None,
        };
        h.env = host
            .env
            .into_iter()
            .map(|(k, val)| (k.trim().to_owned(), val))
            .filter(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .collect();
        Ok(v.put(h)?)
    })
}

#[tauri::command]
pub fn delete_host(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| Ok(v.delete::<v::Host>(&id)?))
}

#[tauri::command]
pub fn save_group(state: S<'_>, group: GroupDto) -> AppResult<String> {
    state.touch();
    if group.name.trim().is_empty() {
        return Err(AppError::invalid("Nama grup wajib diisi"));
    }
    state.with_vault(|v| {
        // Cegah siklus parent.
        if let Some(pid) = &group.parent_id {
            let groups: HashMap<String, v::Group> =
                v.list::<v::Group>()?.into_iter().map(|g| (g.id.clone(), g)).collect();
            let mut cur = Some(pid.clone());
            let mut guard = 0;
            while let Some(c) = cur {
                if !group.id.is_empty() && c == group.id {
                    return Err(AppError::invalid("Grup tidak boleh menjadi induk dirinya sendiri"));
                }
                cur = groups.get(&c).and_then(|g| g.parent_id.clone());
                guard += 1;
                if guard > 64 {
                    break;
                }
            }
        }
        Ok(v.put(v::Group {
            id: group.id,
            parent_id: opt(group.parent_id),
            name: group.name.trim().to_owned(),
            color: opt(group.color),
            defaults: group.defaults,
        })?)
    })
}

#[tauri::command]
pub fn delete_group(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| {
        // anak grup & host naik ke induk grup yang dihapus
        let g = v.get::<v::Group>(&id)?;
        for mut c in v.list::<v::Group>()?.into_iter().filter(|c| c.parent_id.as_deref() == Some(id.as_str())) {
            c.parent_id = g.parent_id.clone();
            v.put(c)?;
        }
        for mut h in v.list::<v::Host>()?.into_iter().filter(|h| h.group_id.as_deref() == Some(id.as_str())) {
            h.group_id = g.parent_id.clone();
            v.put(h)?;
        }
        Ok(v.delete::<v::Group>(&id)?)
    })
}

#[tauri::command]
pub fn save_tag(state: S<'_>, tag: TagDto) -> AppResult<String> {
    if tag.name.trim().is_empty() {
        return Err(AppError::invalid("Nama tag wajib diisi"));
    }
    state.with_vault(|v| Ok(v.put(v::Tag { id: tag.id, name: tag.name.trim().to_owned() })?))
}

#[tauri::command]
pub fn delete_tag(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| {
        for mut h in v.list::<v::Host>()?.into_iter().filter(|h| h.tag_ids.contains(&id)) {
            h.tag_ids.retain(|t| t != &id);
            v.put(h)?;
        }
        Ok(v.delete::<v::Tag>(&id)?)
    })
}

#[tauri::command]
pub fn save_identity(state: S<'_>, identity: IdentityInput) -> AppResult<String> {
    if identity.label.trim().is_empty() || identity.username.trim().is_empty() {
        return Err(AppError::invalid("Label dan username wajib diisi"));
    }
    state.with_vault(|v| {
        let mut i = if identity.id.is_empty() { v::Identity::default() } else { v.get::<v::Identity>(&identity.id)? };
        i.label = identity.label.trim().to_owned();
        i.username = identity.username.trim().to_owned();
        i.key_id = opt(identity.key_id);
        apply_secret(&mut i.password, identity.password);
        Ok(v.put(i)?)
    })
}

#[tauri::command]
pub fn delete_identity(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| Ok(v.delete::<v::Identity>(&id)?))
}

#[tauri::command]
pub async fn generate_key(state: S<'_>, label: String, kind: String) -> AppResult<KeyDto> {
    let k = termeow_core::keys::KeyKind::parse(&kind).ok_or_else(|| AppError::invalid("Tipe kunci tidak dikenal"))?;
    let label = if label.trim().is_empty() { "termeow".to_owned() } else { label.trim().to_owned() };
    let st = state.inner().clone();
    blocking(move || {
        let (pem, info) = termeow_core::keys::generate(k, &label)?;
        st.with_vault(|v| {
            let key = v::SshKey {
                id: String::new(),
                label,
                key_type: info.key_type,
                private_key: Some(pem.as_str().into()),
                public_key: info.public_openssh,
                passphrase: None,
                fingerprint_sha256: info.fingerprint_sha256,
            };
            let id = v.put(key)?;
            Ok(KeyDto::from(&v.get::<v::SshKey>(&id)?))
        })
    })
    .await
}

#[tauri::command]
pub fn import_key(state: S<'_>, label: String, private_key: String, passphrase: Option<String>) -> AppResult<KeyDto> {
    let pem = zeroize::Zeroizing::new(private_key);
    let pass = passphrase.filter(|p| !p.is_empty()).map(zeroize::Zeroizing::new);
    let info = termeow_core::keys::inspect(&pem, pass.as_deref().map(|s| s.as_str()))?;
    state.with_vault(|v| {
        let key = v::SshKey {
            id: String::new(),
            label: if label.trim().is_empty() { "imported".into() } else { label.trim().to_owned() },
            key_type: info.key_type,
            private_key: Some(pem.trim().into()),
            public_key: info.public_openssh,
            passphrase: pass.map(|p| p.as_str().into()),
            fingerprint_sha256: info.fingerprint_sha256,
        };
        let id = v.put(key)?;
        Ok(KeyDto::from(&v.get::<v::SshKey>(&id)?))
    })
}

#[tauri::command]
pub fn delete_key(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| Ok(v.delete::<v::SshKey>(&id)?))
}

/// Kunci publik aman ditampilkan/di-copy.
#[tauri::command]
pub fn public_key(state: S<'_>, id: String) -> AppResult<String> {
    state.with_vault(|v| Ok(v.get::<v::SshKey>(&id)?.public_key))
}

#[tauri::command]
pub fn delete_known_host(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| Ok(v.delete::<v::KnownHost>(&id)?))
}

#[tauri::command]
pub fn get_settings(state: S<'_>) -> AppResult<v::Settings> {
    let s = state.with_vault(|v| Ok(v.settings()))?;
    crate::updater::remember(s.auto_update, s.update_beta);
    Ok(s)
}

#[tauri::command]
pub fn save_settings(state: S<'_>, settings: v::Settings) -> AppResult<()> {
    if !(8..=40).contains(&settings.font_size) {
        return Err(AppError::invalid("Ukuran font 8-40"));
    }
    if !(1_000..=200_000).contains(&settings.scrollback) {
        return Err(AppError::invalid("Scrollback 1.000-200.000 baris"));
    }
    let mut settings = settings;
    settings.crash_dsn = opt(settings.crash_dsn.take());
    if let Some(d) = &settings.crash_dsn {
        crate::crash::Dsn::parse(d).map_err(AppError::invalid)?;
    }
    if settings.crash_reports && settings.crash_dsn.is_none() {
        return Err(AppError::invalid("Isi DSN server crash report (Sentry/GlitchTip) untuk mengaktifkan"));
    }
    crate::updater::remember(settings.auto_update, settings.update_beta);
    let consent = crate::crash::Consent {
        enabled: settings.crash_reports,
        dsn: settings.crash_dsn.clone(),
        scrub_hosts: settings.crash_scrub_hosts,
    };
    state.with_vault(|v| {
        let mut s = settings;
        // field internal tidak bisa diubah dari UI
        s.recovery_confirmed = v.settings().recovery_confirmed;
        Ok(v.save_settings(s)?)
    })?;
    // salinan persetujuan di luar vault: crash sebelum unlock tetap bisa dilaporkan
    crate::crash::save_consent(&state.paths.dir, &consent).map_err(|e| AppError::new("io", e.to_string()))
}

/// Reveal password host/identity (VLT-10): wajib re-auth master password.
#[tauri::command]
pub async fn secret_reveal(state: S<'_>, kind: String, id: String, password: String) -> AppResult<String> {
    let st = state.inner().clone();
    let pw = zeroize::Zeroizing::new(password);
    blocking(move || {
        st.with_vault(|v| {
            v.verify_password(&pw)?;
            let secret = match kind.as_str() {
                "host" => v.get::<v::Host>(&id)?.password,
                "identity" => v.get::<v::Identity>(&id)?.password,
                _ => return Err(AppError::invalid("jenis rahasia tidak dikenal")),
            };
            secret
                .map(|s| s.expose().to_owned())
                .ok_or_else(|| AppError::new("not_found", "Tidak ada password tersimpan"))
        })
    })
    .await
}

// ---------------- sesi ----------------

#[derive(serde::Serialize)]
pub struct OpenedSession {
    pub sid: SessionId,
    pub title: String,
}

pub(crate) fn new_sid(state: &AppState) -> SessionId {
    let sid = state.next_sid.fetch_add(1, Ordering::Relaxed);
    state.sessions.lock().unwrap().insert(sid);
    sid
}

pub(crate) fn size(cols: u16, rows: u16) -> PtySize {
    PtySize { cols: cols.clamp(10, 1000), rows: rows.clamp(2, 500) }
}

fn one_target(v: &Vault, r: &v::ResolvedHost) -> AppResult<proto::SshTarget> {
    let mut auth = vec![];
    if let Some((_, pem, pass)) = &r.key {
        auth.push(proto::Auth::Key {
            private_key: WireSecret::text(pem.expose()),
            passphrase: pass.as_ref().map(|p| WireSecret::text(p.expose())),
        });
    }
    if let Some(p) = &r.password {
        if !p.is_empty() {
            auth.push(proto::Auth::Password(WireSecret::text(p.expose())));
        }
    }
    let known_keys = v
        .known_hosts_for(&r.address, r.port)?
        .into_iter()
        .map(|k| proto::KnownHostEntry { key_type: k.key_type, fingerprint_sha256: k.fingerprint_sha256 })
        .collect();
    Ok(proto::SshTarget {
        address: r.address.clone(),
        port: r.port,
        username: r.username.clone(),
        auth,
        known_keys,
        keepalive_secs: r.keepalive_secs.or(Some(30)),
        connect_timeout_secs: 15,
        env: r.env.clone(),
        jump: vec![],
        charset: None,
    })
}

/// Host tersimpan -> target SSH lengkap (jump host + env). Juga mengembalikan alias.
pub(crate) fn host_target(v: &Vault, host_id: &str) -> AppResult<(proto::SshTarget, String, v::Protocol)> {
    let host = v.get::<v::Host>(host_id)?;
    let hosts: HashMap<String, v::Host> = v.list::<v::Host>()?.into_iter().map(|h| (h.id.clone(), h)).collect();
    let groups = v.list::<v::Group>()?.into_iter().map(|g| (g.id.clone(), g)).collect();
    let ids = v.list::<v::Identity>()?.into_iter().map(|i| (i.id.clone(), i)).collect();
    let keys = v.list::<v::SshKey>()?.into_iter().map(|k| (k.id.clone(), k)).collect();
    let (r, hops) = v::resolve_chain(&host, &hosts, &groups, &ids, &keys)?;
    if r.protocol == v::Protocol::Ssh && r.username.is_empty() {
        return Err(AppError::invalid("Username belum diisi (host, identity, atau grup)"));
    }
    let mut t = one_target(v, &r)?;
    t.charset = host.charset.clone().filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("utf-8"));
    for h in &hops {
        t.jump.push(one_target(v, h)?);
    }
    Ok((t, r.alias.clone(), r.protocol))
}

#[tauri::command]
pub fn session_open_host(state: S<'_>, host_id: String, cols: u16, rows: u16) -> AppResult<OpenedSession> {
    state.touch();
    let (target, title) = state.with_vault(|v| {
        let host = v.get::<v::Host>(&host_id)?;
        if host.protocol == v::Protocol::Local {
            let shell = opt(host.local_shell.clone()).or_else(|| v.settings().default_local_shell);
            return Ok((proto::Target::Local(proto::LocalTarget { shell, args: vec![], cwd: None }), host.alias));
        }
        let (t, alias, _) = host_target(v, &host_id)?;
        Ok((proto::Target::Ssh(t), alias))
    })?;
    let sid = new_sid(&state);
    state.send(Command::SessionOpen { session_id: sid, target, size: size(cols, rows) })?;
    Ok(OpenedSession { sid, title })
}

#[tauri::command]
pub fn session_open_local(state: S<'_>, shell: Option<String>, cols: u16, rows: u16) -> AppResult<OpenedSession> {
    state.touch();
    let shell = opt(shell).or_else(|| state.with_vault(|v| Ok(v.settings().default_local_shell)).ok().flatten());
    let title = shell
        .clone()
        .unwrap_or_else(termeow_core::default_shell)
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("local")
        .trim_end_matches(".exe")
        .to_owned();
    let sid = new_sid(&state);
    state.send(Command::SessionOpen {
        session_id: sid,
        target: proto::Target::Local(proto::LocalTarget { shell, args: vec![], cwd: None }),
        size: size(cols, rows),
    })?;
    Ok(OpenedSession { sid, title })
}

/// Parse `user@host[:port]` (IPv6 dalam kurung siku).
pub fn parse_quick(s: &str) -> Option<(String, String, u16)> {
    let s = s.trim().trim_start_matches("ssh://");
    let (user, rest) = s.rsplit_once('@')?;
    if user.is_empty() || rest.is_empty() {
        return None;
    }
    let (host, port) = if let Some(r) = rest.strip_prefix('[') {
        let (h, tail) = r.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if tail.is_empty() => 22,
            None => return None,
        };
        (h.to_owned(), port)
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        (h.to_owned(), p.parse().ok()?)
    } else {
        (rest.to_owned(), 22)
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((user.to_owned(), host, port))
}

/// Koneksi cepat tanpa menyimpan host: password diminta lewat prompt.
#[tauri::command]
pub fn session_quick_connect(state: S<'_>, spec: String, cols: u16, rows: u16) -> AppResult<OpenedSession> {
    state.touch();
    let (user, host, port) = parse_quick(&spec).ok_or_else(|| AppError::invalid("Format: user@host[:port]"))?;
    let known_keys = state.with_vault(|v| {
        Ok(v.known_hosts_for(&host, port)?
            .into_iter()
            .map(|k| proto::KnownHostEntry { key_type: k.key_type, fingerprint_sha256: k.fingerprint_sha256 })
            .collect())
    })?;
    let sid = new_sid(&state);
    let target = proto::SshTarget {
        address: host.clone(),
        port,
        username: user.clone(),
        auth: vec![],
        known_keys,
        keepalive_secs: Some(30),
        connect_timeout_secs: 15,
        env: vec![],
        jump: vec![],
        charset: None,
    };
    state.send(Command::SessionOpen { session_id: sid, target: proto::Target::Ssh(target), size: size(cols, rows) })?;
    Ok(OpenedSession { sid, title: format!("{user}@{host}") })
}

#[tauri::command]
pub fn session_write(state: S<'_>, sid: SessionId, data: String) -> AppResult<()> {
    state.send(Command::PtyWrite { session_id: sid, data: data.into_bytes() })
}

#[tauri::command]
pub fn session_resize(state: S<'_>, sid: SessionId, cols: u16, rows: u16) -> AppResult<()> {
    state.send(Command::PtyResize { session_id: sid, size: size(cols, rows) })
}

#[tauri::command]
pub fn session_close(state: S<'_>, sid: SessionId) -> AppResult<()> {
    state.remove_session(sid);
    state.send(Command::SessionClose { session_id: sid })
}

#[derive(serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PromptAnswerInput {
    AcceptSave,
    AcceptOnce,
    Text { values: Vec<String> },
    Cancel,
}

#[tauri::command]
pub fn prompt_answer(state: S<'_>, prompt_id: u64, answer: PromptAnswerInput) -> AppResult<()> {
    state.touch();
    let a = match answer {
        PromptAnswerInput::AcceptSave => PromptAnswer::AcceptSave,
        PromptAnswerInput::AcceptOnce => PromptAnswer::AcceptOnce,
        PromptAnswerInput::Text { values } => PromptAnswer::Text(
            values.into_iter().map(|s| WireSecret(zeroize::Zeroizing::new(s).as_bytes().to_vec())).collect(),
        ),
        PromptAnswerInput::Cancel => PromptAnswer::Cancel,
    };
    state.send(Command::PromptAnswer { prompt_id, answer: a })
}

#[cfg(test)]
mod tests {
    use super::parse_quick;

    #[test]
    fn quick_connect_parsing() {
        assert_eq!(parse_quick("root@example.org"), Some(("root".into(), "example.org".into(), 22)));
        assert_eq!(parse_quick("ssh://me@10.0.0.1:2222"), Some(("me".into(), "10.0.0.1".into(), 2222)));
        assert_eq!(parse_quick("a@[::1]:2200"), Some(("a".into(), "::1".into(), 2200)));
        assert_eq!(parse_quick("a@[fe80::1]"), Some(("a".into(), "fe80::1".into(), 22)));
        assert_eq!(parse_quick("user.name@corp@host"), Some(("user.name@corp".into(), "host".into(), 22)));
        for bad in ["example.org", "@host", "u@", "u@h:0", "u@h:abc", "u@[::1]x"] {
            assert_eq!(parse_quick(bad), None, "{bad}");
        }
    }
}
