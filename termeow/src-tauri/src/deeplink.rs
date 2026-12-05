//! Deeplink (PLT-02): `ssh://user@host:port` dan `termeow://`.
//! Tidak pernah auto-connect: link hanya diparsing lalu UI menampilkan dialog
//! konfirmasi. Password di URL (`ssh://user:pass@host`) sengaja dibuang.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeepLink {
    /// Koneksi ad-hoc (dari ssh:// atau termeow://ssh/...).
    Ssh { user: Option<String>, host: String, port: u16, password_dropped: bool },
    /// Host tersimpan berdasarkan id (termeow://host/<id>).
    Host { id: String },
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
        && !h.starts_with('-')
}

fn valid_user(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64 && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
}

/// `[user[:pass]@]host[:port]` (IPv6 dalam kurung siku).
fn parse_authority(auth: &str) -> Result<DeepLink, String> {
    let auth = auth.trim_end_matches('/');
    let (userinfo, hostport) = match auth.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, auth),
    };
    let mut password_dropped = false;
    let user = match userinfo {
        Some(ui) => {
            let (u, p) = match ui.split_once(';') {
                // draft URI ssh: user;fingerprint=... -> parameter diabaikan
                Some((u, _)) => (u, None),
                None => match ui.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (ui, None),
                },
            };
            password_dropped = p.is_some();
            let u = pct_decode(u).ok_or("username tidak valid")?;
            if !valid_user(&u) {
                return Err("username tidak valid".into());
            }
            Some(u)
        }
        None => None,
    };
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let (h, tail) = r.split_once(']').ok_or("IPv6 tidak ditutup ]")?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "port tidak valid")?,
            None if tail.is_empty() => 22,
            None => return Err("alamat tidak valid".into()),
        };
        (h.to_owned(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_owned(), p.parse::<u16>().map_err(|_| "port tidak valid")?)
    } else {
        (hostport.to_owned(), 22)
    };
    let host = pct_decode(&host).ok_or("host tidak valid")?;
    if !valid_host(&host) || port == 0 {
        return Err("host atau port tidak valid".into());
    }
    Ok(DeepLink::Ssh { user, host, port, password_dropped })
}

pub fn parse(url: &str) -> Result<DeepLink, String> {
    let url = url.trim();
    if url.len() > 2048 {
        return Err("link terlalu panjang".into());
    }
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("ssh://") {
        return parse_authority(url[6..].split(['?', '#']).next().unwrap_or(""));
    }
    if lower.starts_with("termeow://") {
        let rest = url[10..].split(['?', '#']).next().unwrap_or("");
        let (kind, arg) = rest.split_once('/').unwrap_or((rest, ""));
        return match kind.to_ascii_lowercase().as_str() {
            "ssh" | "connect" => parse_authority(arg),
            "host" => {
                let id = arg.trim_end_matches('/');
                if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    Err("id host tidak valid".into())
                } else {
                    Ok(DeepLink::Host { id: id.to_owned() })
                }
            }
            _ => Err(format!("aksi termeow:// tidak dikenal: {kind}")),
        };
    }
    Err("bukan link ssh:// atau termeow://".into())
}

/// Link yang menunggu diambil UI (vault mungkin masih terkunci saat link datang).
#[derive(Default)]
pub struct PendingLink(pub std::sync::Mutex<Option<String>>);

/// Simpan link dan beri tahu UI. UI selalu menampilkan dialog konfirmasi.
pub fn deliver(app: &tauri::AppHandle, url: String) {
    use tauri::{Emitter, Manager};
    if let Some(p) = app.try_state::<PendingLink>() {
        *p.0.lock().unwrap() = Some(url);
    }
    let _ = app.emit("deep-link", ());
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// UI mengambil link tertunda (sekali) dalam bentuk sudah diparsing.
#[tauri::command]
pub fn deeplink_take(pending: tauri::State<'_, PendingLink>) -> Option<Result<DeepLink, String>> {
    pending.0.lock().unwrap().take().map(|u| parse(&u))
}

/// Status dan pengaturan handler `ssh://` (opt-in: tidak merebut handler bawaan pengguna).
#[tauri::command]
pub fn ssh_handler_status(app: tauri::AppHandle) -> bool {
    use tauri_plugin_deep_link::DeepLinkExt;
    app.deep_link().is_registered("ssh").unwrap_or(false)
}

#[tauri::command]
pub fn ssh_handler_set(app: tauri::AppHandle, enabled: bool) -> Result<bool, crate::AppError> {
    use tauri_plugin_deep_link::DeepLinkExt;
    let dl = app.deep_link();
    let r = if enabled { dl.register("ssh") } else { dl.unregister("ssh") };
    r.map_err(|e| crate::AppError::new("deeplink", e.to_string()))?;
    // termeow:// selalu terdaftar (juga untuk build portable tanpa installer)
    let _ = dl.register("termeow");
    Ok(dl.is_registered("ssh").unwrap_or(false))
}

/// Ambil link dari argumen proses (OS menjalankan `termeow.exe "<url>"`).
pub fn from_args<I: IntoIterator<Item = String>>(args: I) -> Option<String> {
    args.into_iter().skip(1).find(|a| {
        let l = a.to_ascii_lowercase();
        l.starts_with("ssh://") || l.starts_with("termeow://")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(user: Option<&str>, host: &str, port: u16, dropped: bool) -> DeepLink {
        DeepLink::Ssh { user: user.map(Into::into), host: host.into(), port, password_dropped: dropped }
    }

    #[test]
    fn parses_ssh_urls() {
        assert_eq!(parse("ssh://root@example.com").unwrap(), ssh(Some("root"), "example.com", 22, false));
        assert_eq!(parse("SSH://u@10.0.0.1:2222/").unwrap(), ssh(Some("u"), "10.0.0.1", 2222, false));
        assert_eq!(parse("ssh://example.com").unwrap(), ssh(None, "example.com", 22, false));
        assert_eq!(parse("ssh://u@[2001:db8::1]:22").unwrap(), ssh(Some("u"), "2001:db8::1", 22, false));
        assert_eq!(parse("ssh://u;fingerprint=SHA256-abc@h").unwrap(), ssh(Some("u"), "h", 22, false));
        assert_eq!(parse("ssh://first.last%40corp@h").unwrap(), ssh(Some("first.last@corp"), "h", 22, false));
    }

    #[test]
    fn drops_password_and_rejects_garbage() {
        assert_eq!(parse("ssh://u:rahasia@h:22").unwrap(), ssh(Some("u"), "h", 22, true));
        assert!(!format!("{:?}", parse("ssh://u:rahasia@h").unwrap()).contains("rahasia"));
        for bad in [
            "ssh://",
            "ssh://u@",
            "ssh://u@h:0",
            "ssh://u@h:99999",
            "ssh://u@-oProxyCommand=calc",
            "ssh://u@h;rm -rf",
            "ssh://u%0a@h",
            "http://h",
            "termeow://wat/x",
            "termeow://host/../etc",
        ] {
            assert!(parse(bad).is_err(), "harus ditolak: {bad}");
        }
        assert!(parse(&format!("ssh://{}", "a".repeat(3000))).is_err());
    }

    #[test]
    fn parses_termeow_urls_and_args() {
        assert_eq!(parse("termeow://ssh/u@h:2200").unwrap(), ssh(Some("u"), "h", 2200, false));
        assert_eq!(
            parse("termeow://host/01938c2e-7d1a-7000-8000-000000000000").unwrap(),
            DeepLink::Host { id: "01938c2e-7d1a-7000-8000-000000000000".into() }
        );
        let args = ["termeow.exe", "--flag", "ssh://u@h"].map(String::from);
        assert_eq!(from_args(args).as_deref(), Some("ssh://u@h"));
        assert_eq!(from_args(["termeow.exe".to_string()]), None);
    }
}
