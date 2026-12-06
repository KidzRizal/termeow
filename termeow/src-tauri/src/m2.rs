//! Command IPC M2: SFTP, port forwarding, snippet, import, backup, install key.
//! Semua input tervalidasi; rahasia tetap tidak dikirim ke WebView.

use crate::commands::OpenedSession;
use crate::commands::{blocking, host_target, new_sid, opt, size, AppState, S};
use crate::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tauri::AppHandle;
use termeow_proto::{self as proto, Command, SessionId};
use termeow_vault::{self as v, backup};

static NEXT_REQ: AtomicU64 = AtomicU64::new(1);

pub fn next_req() -> u64 {
    NEXT_REQ.fetch_add(1, Ordering::Relaxed)
}

// ---------------- SFTP ----------------

#[tauri::command]
pub fn sftp_open(state: S<'_>, host_id: String) -> AppResult<OpenedSession> {
    state.touch();
    let (t, title) = state.with_vault(|v| {
        let (t, alias, p) = host_target(v, &host_id)?;
        if p != v::Protocol::Ssh {
            return Err(AppError::invalid("SFTP hanya untuk host SSH"));
        }
        Ok((t, alias))
    })?;
    let sid = new_sid(&state);
    state.send(Command::SessionOpen { session_id: sid, target: proto::Target::Sftp(t), size: size(80, 24) })?;
    Ok(OpenedSession { sid, title })
}

/// Kirim operasi SFTP; hasil datang lewat event `sftp-result` dengan req_id ini.
#[tauri::command]
pub fn sftp_op(state: S<'_>, sid: SessionId, op: proto::SftpOp) -> AppResult<u64> {
    state.touch();
    if let proto::SftpOp::Chmod { mode, .. } = &op {
        if *mode > 0o7777 {
            return Err(AppError::invalid("mode chmod tidak valid"));
        }
    }
    let req_id = next_req();
    state.send(Command::Sftp { session_id: sid, req_id, op })?;
    Ok(req_id)
}

#[tauri::command]
pub fn transfer_cancel(state: S<'_>, transfer_id: u64) -> AppResult<()> {
    state.send(Command::TransferCancel { transfer_id })
}

#[derive(Serialize)]
pub struct LocalEntry {
    pub name: String,
    pub path: String,
    pub kind: proto::FileKind,
    pub size: u64,
    pub mtime: Option<i64>,
}

/// Panel lokal SFTP: daftar isi folder. Hanya metadata (tanpa membaca isi file).
#[tauri::command]
pub async fn local_list(path: Option<String>) -> AppResult<(String, Vec<LocalEntry>)> {
    blocking(move || {
        let dir = match opt(path) {
            Some(p) => std::path::PathBuf::from(p),
            None => directories::UserDirs::new()
                .map(|u| u.home_dir().to_path_buf())
                .unwrap_or_else(|| std::path::PathBuf::from(".")),
        };
        let mut out = vec![];
        for e in std::fs::read_dir(&dir).map_err(|e| AppError::new("io", format!("{}: {e}", dir.display())))? {
            let Ok(e) = e else { continue };
            let Ok(md) = e.metadata() else { continue };
            let kind = if md.is_dir() {
                proto::FileKind::Dir
            } else if md.is_file() {
                proto::FileKind::File
            } else {
                proto::FileKind::Other
            };
            out.push(LocalEntry {
                name: e.file_name().to_string_lossy().into_owned(),
                path: e.path().display().to_string(),
                kind,
                size: md.len(),
                mtime: md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64),
            });
        }
        out.sort_by(|a, b| {
            (b.kind == proto::FileKind::Dir)
                .cmp(&(a.kind == proto::FileKind::Dir))
                .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        let canon = std::fs::canonicalize(&dir).unwrap_or(dir);
        let mut shown = canon.display().to_string();
        if let Some(s) = shown.strip_prefix(r"\\?\") {
            shown = s.to_owned();
        }
        Ok((shown, out))
    })
    .await
}

#[tauri::command]
pub fn local_parent(path: String) -> Option<String> {
    std::path::Path::new(&path).parent().map(|p| p.display().to_string())
}

// ---------------- Port forwarding ----------------

#[derive(Debug, Serialize, Deserialize)]
pub struct PfRuleDto {
    #[serde(default)]
    pub id: String,
    pub host_id: String,
    pub label: String,
    pub kind: v::ForwardKind,
    pub bind_host: String,
    pub bind_port: u16,
    #[serde(default)]
    pub dest_host: String,
    #[serde(default)]
    pub dest_port: u16,
    #[serde(default)]
    pub auto_start: bool,
}

impl From<v::PfRule> for PfRuleDto {
    fn from(r: v::PfRule) -> Self {
        Self {
            id: r.id,
            host_id: r.host_id,
            label: r.label,
            kind: r.kind,
            bind_host: r.bind_host,
            bind_port: r.bind_port,
            dest_host: r.dest_host,
            dest_port: r.dest_port,
            auto_start: r.auto_start,
        }
    }
}

#[tauri::command]
pub fn pf_list(state: S<'_>) -> AppResult<Vec<PfRuleDto>> {
    state.with_vault(|v| Ok(v.list::<v::PfRule>()?.into_iter().map(Into::into).collect()))
}

/// `confirm_exposed` wajib true untuk bind selain loopback (US-05 AC2).
#[tauri::command]
pub fn pf_save(state: S<'_>, rule: PfRuleDto, confirm_exposed: bool) -> AppResult<String> {
    state.touch();
    let r = v::PfRule {
        id: rule.id,
        host_id: rule.host_id,
        label: rule.label.trim().to_owned(),
        kind: rule.kind,
        bind_host: if rule.bind_host.trim().is_empty() { "127.0.0.1".into() } else { rule.bind_host.trim().to_owned() },
        bind_port: rule.bind_port,
        dest_host: rule.dest_host.trim().to_owned(),
        dest_port: rule.dest_port,
        auto_start: rule.auto_start,
    };
    r.validate()?;
    if r.exposes_network() && !confirm_exposed {
        return Err(AppError::new("confirm_exposed", "Bind ke alamat selain 127.0.0.1 membuka port ke jaringan"));
    }
    state.with_vault(|v| {
        v.get::<v::Host>(&r.host_id)?;
        Ok(v.put(r)?)
    })
}

#[tauri::command]
pub fn pf_delete(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| Ok(v.delete::<v::PfRule>(&id)?))
}

#[tauri::command]
pub fn pf_start(state: S<'_>, rule_id: String) -> AppResult<OpenedSession> {
    state.touch();
    let (ssh, rule, title) = state.with_vault(|v| {
        let r = v.get::<v::PfRule>(&rule_id)?;
        let (t, alias, p) = host_target(v, &r.host_id)?;
        if p != v::Protocol::Ssh {
            return Err(AppError::invalid("Port forwarding hanya untuk host SSH"));
        }
        let kind = match r.kind {
            v::ForwardKind::Local => proto::ForwardKind::Local,
            v::ForwardKind::Remote => proto::ForwardKind::Remote,
            v::ForwardKind::Dynamic => proto::ForwardKind::Dynamic,
        };
        let label = if r.label.is_empty() { alias } else { r.label.clone() };
        Ok((
            t,
            proto::ForwardRule {
                kind,
                bind_host: r.bind_host,
                bind_port: r.bind_port,
                dest_host: r.dest_host,
                dest_port: r.dest_port,
            },
            label,
        ))
    })?;
    let sid = new_sid(&state);
    state.send(Command::SessionOpen {
        session_id: sid,
        target: proto::Target::Forward { ssh, rule },
        size: size(80, 24),
    })?;
    Ok(OpenedSession { sid, title })
}

// ---------------- Snippet ----------------

#[derive(Debug, Serialize, Deserialize)]
pub struct SnippetDto {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub script: String,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub variables: Vec<String>,
}

#[tauri::command]
pub fn snippet_list(state: S<'_>) -> AppResult<Vec<SnippetDto>> {
    state.with_vault(|v| {
        Ok(v.list::<v::Snippet>()?
            .into_iter()
            .map(|s| SnippetDto {
                variables: s.variables(),
                id: s.id,
                name: s.name,
                script: s.script,
                package: s.package,
            })
            .collect())
    })
}

#[tauri::command]
pub fn snippet_save(state: S<'_>, snippet: SnippetDto) -> AppResult<String> {
    state.touch();
    if snippet.name.trim().is_empty() || snippet.script.trim().is_empty() {
        return Err(AppError::invalid("Nama dan isi snippet wajib diisi"));
    }
    state.with_vault(|v| {
        let package = opt(snippet.package);
        if let Some(p) = &package {
            v.get::<v::SnippetPackage>(p).map_err(|_| AppError::invalid("Paket snippet tidak ditemukan"))?;
        }
        Ok(v.put(v::Snippet { id: snippet.id, name: snippet.name.trim().to_owned(), script: snippet.script, package })?)
    })
}

#[tauri::command]
pub fn snippet_delete(state: S<'_>, id: String) -> AppResult<()> {
    state.with_vault(|v| Ok(v.delete::<v::Snippet>(&id)?))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SnippetPackageDto {
    #[serde(default)]
    pub id: String,
    pub name: String,
}

#[tauri::command]
pub fn snippet_package_list(state: S<'_>) -> AppResult<Vec<SnippetPackageDto>> {
    state.with_vault(|v| {
        let mut out: Vec<_> =
            v.list::<v::SnippetPackage>()?.into_iter().map(|p| SnippetPackageDto { id: p.id, name: p.name }).collect();
        out.sort_by_key(|p| p.name.to_lowercase());
        Ok(out)
    })
}

#[tauri::command]
pub fn snippet_package_save(state: S<'_>, package: SnippetPackageDto) -> AppResult<String> {
    state.touch();
    let name = package.name.trim().to_owned();
    if name.is_empty() {
        return Err(AppError::invalid("Nama paket wajib diisi"));
    }
    state.with_vault(|v| {
        if v.list::<v::SnippetPackage>()?.iter().any(|p| p.id != package.id && p.name.eq_ignore_ascii_case(&name)) {
            return Err(AppError::invalid("Paket dengan nama itu sudah ada"));
        }
        Ok(v.put(v::SnippetPackage { id: package.id, name })?)
    })
}

/// Hapus paket. `with_snippets` = false: snippet di dalamnya pindah ke "tanpa paket".
#[tauri::command]
pub fn snippet_package_delete(state: S<'_>, id: String, with_snippets: bool) -> AppResult<usize> {
    state.touch();
    state.with_vault(|v| Ok(v.delete_snippet_package(&id, with_snippets)?))
}

/// Pindahkan beberapa snippet ke paket (None = tanpa paket).
#[tauri::command]
pub fn snippet_move(state: S<'_>, ids: Vec<String>, package: Option<String>) -> AppResult<()> {
    state.touch();
    state.with_vault(|v| {
        let package = opt(package);
        if let Some(p) = &package {
            v.get::<v::SnippetPackage>(p).map_err(|_| AppError::invalid("Paket snippet tidak ditemukan"))?;
        }
        for id in ids {
            let mut s = v.get::<v::Snippet>(&id)?;
            s.package = package.clone();
            v.put(s)?;
        }
        Ok(())
    })
}

/// Pratinjau: script dengan variabel terisi (tidak dikirim ke mana pun).
#[tauri::command]
pub fn snippet_render(state: S<'_>, id: String, values: Vec<(String, String)>) -> AppResult<String> {
    state.with_vault(|v| Ok(v.get::<v::Snippet>(&id)?.render(&values)?))
}

/// Jalankan snippet di sesi terminal yang sedang terbuka (diketik + Enter).
#[tauri::command]
pub fn snippet_run(state: S<'_>, id: String, values: Vec<(String, String)>, sids: Vec<SessionId>) -> AppResult<()> {
    state.touch();
    if sids.is_empty() {
        return Err(AppError::invalid("Pilih minimal satu sesi"));
    }
    let text = state.with_vault(|v| Ok(v.get::<v::Snippet>(&id)?.render(&values)?))?;
    let mut data = text.replace("\r\n", "\n").replace('\n', "\r");
    if !data.ends_with('\r') {
        data.push('\r');
    }
    for sid in sids {
        state.send(Command::PtyWrite { session_id: sid, data: data.clone().into_bytes() })?;
    }
    Ok(())
}

// ---------------- Install public key (KEY-03) ----------------

/// Tambahkan public key ke ~/.ssh/authorized_keys di host (idempoten).
/// Hasil lewat event `exec-result` untuk sid yang dikembalikan.
#[tauri::command]
pub fn key_install(state: S<'_>, key_id: String, host_id: String) -> AppResult<OpenedSession> {
    state.touch();
    let (t, title, cmd) = state.with_vault(|v| {
        let k = v.get::<v::SshKey>(&key_id)?;
        let pubkey = k.public_key.trim().to_owned();
        if !pubkey.starts_with("ssh-") && !pubkey.starts_with("ecdsa-") && !pubkey.starts_with("sk-") {
            return Err(AppError::invalid("Public key tidak valid"));
        }
        if pubkey.contains(['\'', '\n', '\r']) {
            return Err(AppError::invalid("Public key mengandung karakter tidak aman"));
        }
        let (t, alias, _) = host_target(v, &host_id)?;
        Ok((t, alias, install_key_command(&pubkey)))
    })?;
    let sid = new_sid(&state);
    state.send(Command::SessionOpen {
        session_id: sid,
        target: proto::Target::Exec { ssh: t, command: cmd },
        size: size(80, 24),
    })?;
    Ok(OpenedSession { sid, title })
}

pub fn install_key_command(pubkey: &str) -> String {
    format!(
        "umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && \
         (grep -qxF '{pubkey}' ~/.ssh/authorized_keys || printf '%s\\n' '{pubkey}' >> ~/.ssh/authorized_keys) && \
         chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && echo TERMEOW_KEY_OK"
    )
}

// ---------------- Import (VLT-03) ----------------

#[derive(Serialize)]
pub struct ImportPreview {
    pub format: &'static str,
    pub hosts: Vec<ImportedHostDto>,
    pub warnings: Vec<String>,
}

#[derive(Serialize)]
pub struct ImportedHostDto {
    pub alias: String,
    pub address: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub jump: Vec<String>,
    pub group: Option<String>,
    pub identity_file: Option<String>,
    pub exists: bool,
}

fn read_import_file(app: &AppHandle) -> AppResult<Option<(String, String)>> {
    use tauri_plugin_dialog::DialogExt;
    let Some(p) = app
        .dialog()
        .file()
        .add_filter("ssh_config / PuTTY .reg / SecureCRT .xml .ini / CSV", &["*", "reg", "xml", "ini", "csv", "txt"])
        .blocking_pick_file()
    else {
        return Ok(None);
    };
    let p = p.into_path().map_err(|e| AppError::new("io", e.to_string()))?;
    let md = std::fs::metadata(&p).map_err(|e| AppError::new("io", e.to_string()))?;
    if md.len() > 8 * 1024 * 1024 {
        return Err(AppError::invalid("File impor terlalu besar (maks 8 MiB)"));
    }
    let bytes = std::fs::read(&p).map_err(|e| AppError::new("io", e.to_string()))?;
    Ok(Some((p.display().to_string(), termeow_import::putty::decode_reg_bytes(&bytes))))
}

/// File yang dipilih dari dialog native disimpan sementara (bukan path dari WebView).
pub struct PendingImport(pub std::sync::Mutex<Option<termeow_import::ImportResult>>);

#[tauri::command]
pub async fn import_pick(
    app: AppHandle,
    state: S<'_>,
    pending: tauri::State<'_, PendingImport>,
) -> AppResult<Option<ImportPreview>> {
    let st = state.inner().clone();
    let app2 = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || read_import_file(&app2))
        .await
        .map_err(|e| AppError::new("internal", e.to_string()))??;
    let Some((path, text)) = picked else { return Ok(None) };
    let fmt = match termeow_import::detect(&text) {
        termeow_import::Format::SshConfig => "ssh_config",
        termeow_import::Format::PuttyReg => "putty",
        termeow_import::Format::SecureCrtXml | termeow_import::Format::SecureCrtIni => "securecrt",
        termeow_import::Format::Csv => "csv",
    };
    let stem = std::path::Path::new(&path).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let res = termeow_import::import_named(&text, &stem);
    let existing: Vec<(String, u16)> = st.with_vault(|v| {
        Ok(v.list::<v::Host>()?.into_iter().map(|h| (h.address.to_lowercase(), h.port.unwrap_or(22))).collect())
    })?;
    let preview = ImportPreview {
        format: fmt,
        hosts: res
            .hosts
            .iter()
            .map(|h| ImportedHostDto {
                exists: existing.contains(&(h.address.to_lowercase(), h.port.unwrap_or(22))),
                alias: h.alias.clone(),
                address: h.address.clone(),
                port: h.port,
                username: h.username.clone(),
                jump: h.jump.clone(),
                group: h.group.clone(),
                identity_file: h.identity_file.clone(),
            })
            .collect(),
        warnings: res.warnings.iter().map(|w| format!("baris {}: {}", w.line, w.message)).collect(),
    };
    *pending.0.lock().unwrap() = Some(res);
    Ok(Some(preview))
}

/// Simpan host terpilih (indeks pratinjau) ke vault. Jump host dipetakan dari
/// alias hasil impor / host yang sudah ada. Grup "Prod/Web" dibuat bertingkat.
#[tauri::command]
pub fn import_commit(
    state: S<'_>,
    pending: tauri::State<'_, PendingImport>,
    indices: Vec<usize>,
    group_name: Option<String>,
) -> AppResult<usize> {
    state.touch();
    let res = pending.0.lock().unwrap().take().ok_or_else(|| AppError::invalid("Tidak ada impor yang tertunda"))?;
    state.with_vault(|v| {
        let mut group_ids: std::collections::HashMap<String, String> = v
            .list::<v::Group>()?
            .into_iter()
            .filter(|g| g.parent_id.is_none())
            .map(|g| (g.name.clone(), g.id))
            .collect();
        let mut ensure_group = |v: &mut termeow_vault::Vault, path: &str| -> AppResult<Option<String>> {
            let mut parent: Option<String> = None;
            let mut key = String::new();
            for part in path.split(['/', '\\']).map(str::trim).filter(|p| !p.is_empty()) {
                key = if key.is_empty() { part.to_owned() } else { format!("{key}/{part}") };
                let id = match group_ids.get(&key) {
                    Some(id) => id.clone(),
                    None => {
                        let id =
                            v.put(v::Group { parent_id: parent.clone(), name: part.to_owned(), ..Default::default() })?;
                        group_ids.insert(key.clone(), id.clone());
                        id
                    }
                };
                parent = Some(id);
            }
            Ok(parent)
        };
        let base_group = match opt(group_name) {
            Some(g) => ensure_group(v, &g)?,
            None => None,
        };
        let mut by_alias: std::collections::HashMap<String, String> =
            v.list::<v::Host>()?.into_iter().map(|h| (h.alias.clone(), h.id)).collect();
        let mut tag_ids: std::collections::HashMap<String, String> =
            v.list::<v::Tag>()?.into_iter().map(|t| (t.name.to_lowercase(), t.id)).collect();
        let chosen: Vec<&termeow_import::ImportedHost> = indices.iter().filter_map(|i| res.hosts.get(*i)).collect();
        // dua tahap: simpan host dulu agar jump host bisa dirujuk lewat alias
        let mut saved = vec![];
        for h in &chosen {
            let group_id = match &h.group {
                Some(g) => ensure_group(v, g)?,
                None => base_group.clone(),
            };
            let mut tags = vec![];
            for t in &h.tags {
                let id = match tag_ids.get(&t.to_lowercase()) {
                    Some(id) => id.clone(),
                    None => {
                        let id = v.put(v::Tag { name: t.clone(), ..Default::default() })?;
                        tag_ids.insert(t.to_lowercase(), id.clone());
                        id
                    }
                };
                tags.push(id);
            }
            let id = v.put(v::Host {
                group_id,
                alias: h.alias.clone(),
                address: h.address.clone(),
                port: h.port,
                username: h.username.clone(),
                keepalive_secs: h.keepalive_secs,
                env: h.env.clone(),
                tag_ids: tags,
                notes: h.identity_file.as_ref().map(|f| format!("IdentityFile: {f}")),
                ..Default::default()
            })?;
            by_alias.insert(h.alias.clone(), id.clone());
            saved.push((id, h.jump.clone()));
        }
        for (id, jump) in &saved {
            if jump.is_empty() {
                continue;
            }
            let ids: Vec<String> = jump.iter().filter_map(|a| by_alias.get(a).cloned()).collect();
            if ids.len() == jump.len() {
                let mut h = v.get::<v::Host>(id)?;
                h.jump_host_ids = ids;
                v.put(h)?;
            }
        }
        Ok(saved.len())
    })
}

// ---------------- Backup (VLT-09) ----------------

fn scrypt_log_n() -> u8 {
    if std::env::var_os("TERMEOW_FAST_KDF_FOR_TESTS").is_some() {
        10
    } else {
        backup::SCRYPT_LOG_N
    }
}

/// Ekspor backup ke file pilihan pengguna (dialog native). `password` = None
/// berarti penerimanya recovery key. Re-auth master password wajib.
#[tauri::command]
pub async fn backup_export(
    app: AppHandle,
    state: S<'_>,
    master_password: String,
    backup_password: Option<String>,
    recovery_words: Option<String>,
) -> AppResult<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let st: Arc<AppState> = state.inner().clone();
    let mp = zeroize::Zeroizing::new(master_password);
    let bp = backup_password.map(zeroize::Zeroizing::new);
    let rw = recovery_words.map(zeroize::Zeroizing::new);
    let data = blocking(move || {
        let rk = match &rw {
            Some(w) => Some(
                termeow_vault::RecoveryKey::parse(w)
                    .map_err(|_| AppError::new("wrong_recovery", "Recovery key tidak valid"))?,
            ),
            None => None,
        };
        st.with_vault(|v| {
            v.verify_password(&mp)?;
            let recipients: Vec<backup::Recipient> = match (&bp, &rk) {
                (Some(p), _) => vec![backup::Recipient::Password(p)],
                (None, Some(rk)) => vec![backup::Recipient::RecoveryKey(rk)],
                (None, None) => return Err(AppError::invalid("Pilih password backup atau recovery key")),
            };
            Ok(v.export_backup(env!("CARGO_PKG_VERSION"), &recipients, scrypt_log_n())?)
        })
    })
    .await?;
    let name = format!("termeow-{}.tmeow-backup", crate::kit::ymd(now_secs()));
    let dlg = app.dialog().file().add_filter("Termeow backup", &["tmeow-backup"]).set_file_name(&name);
    let path = tauri::async_runtime::spawn_blocking(move || dlg.blocking_save_file())
        .await
        .map_err(|e| AppError::new("internal", e.to_string()))?;
    let Some(path) = path else { return Ok(None) };
    let path = path.into_path().map_err(|e| AppError::new("io", e.to_string()))?;
    std::fs::write(&path, data).map_err(|e| AppError::new("io", e.to_string()))?;
    Ok(Some(path.display().to_string()))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub struct PendingRestore(pub std::sync::Mutex<Option<backup::Payload>>);

/// Pilih file backup lalu dekripsi -> pratinjau (jumlah per tipe).
#[tauri::command]
pub async fn backup_open(
    app: AppHandle,
    state: S<'_>,
    pending: tauri::State<'_, PendingRestore>,
    backup_password: Option<String>,
    recovery_words: Option<String>,
) -> AppResult<Option<backup::Preview>> {
    use tauri_plugin_dialog::DialogExt;
    state.touch();
    let dlg = app.dialog().file().add_filter("Termeow backup", &["tmeow-backup"]);
    let path = tauri::async_runtime::spawn_blocking(move || dlg.blocking_pick_file())
        .await
        .map_err(|e| AppError::new("internal", e.to_string()))?;
    let Some(path) = path else { return Ok(None) };
    let path = path.into_path().map_err(|e| AppError::new("io", e.to_string()))?;
    let bp = backup_password.map(zeroize::Zeroizing::new);
    let rw = recovery_words.map(zeroize::Zeroizing::new);
    let payload = blocking(move || {
        let bytes = std::fs::read(&path).map_err(|e| AppError::new("io", e.to_string()))?;
        let p = match (&bp, &rw) {
            (Some(p), _) => backup::decrypt(&bytes, backup::Secret::Password(p))?,
            (None, Some(w)) => {
                let rk = termeow_vault::RecoveryKey::parse(w)
                    .map_err(|_| AppError::new("wrong_recovery", "Recovery key tidak valid"))?;
                backup::decrypt(&bytes, backup::Secret::RecoveryKey(&rk))?
            }
            (None, None) => return Err(AppError::invalid("Masukkan password backup atau recovery key")),
        };
        Ok(p)
    })
    .await?;
    let preview = payload.preview();
    *pending.0.lock().unwrap() = Some(payload);
    Ok(Some(preview))
}

#[tauri::command]
pub async fn backup_restore(
    state: S<'_>,
    pending: tauri::State<'_, PendingRestore>,
    replace: bool,
    master_password: String,
) -> AppResult<usize> {
    let st = state.inner().clone();
    let p = pending.0.lock().unwrap().take().ok_or_else(|| AppError::invalid("Buka file backup dulu"))?;
    let mp = zeroize::Zeroizing::new(master_password);
    blocking(move || {
        st.with_vault(|v| {
            v.verify_password(&mp)?;
            Ok(v.restore(&p, replace, env!("CARGO_PKG_VERSION"))?)
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_key_command_is_idempotent_and_quoted() {
        let c = install_key_command("ssh-ed25519 AAAAC3Nza meow@pc");
        assert!(c.contains("grep -qxF 'ssh-ed25519 AAAAC3Nza meow@pc'"));
        assert!(c.contains("chmod 600 ~/.ssh/authorized_keys"));
        assert!(c.starts_with("umask 077;"));
    }
}
