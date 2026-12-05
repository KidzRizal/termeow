//! Deteksi layar OS terkunci (US-07 AC3). Windows: WTSQuerySessionInformation.
//! Linux: systemd-logind `LockedHint` sesi ini, fallback `org.freedesktop.ScreenSaver.GetActive`.

/// Some(true) = terkunci, Some(false) = tidak, None = tidak diketahui.
#[cfg(windows)]
pub fn is_session_locked() -> Option<bool> {
    use windows_sys::Win32::System::RemoteDesktop::*;
    unsafe {
        let mut buf: windows_sys::core::PWSTR = std::ptr::null_mut();
        let mut len = 0u32;
        let ok = WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buf,
            &mut len,
        );
        if ok == 0 || buf.is_null() || (len as usize) < std::mem::size_of::<WTSINFOEXW>() {
            if !buf.is_null() {
                WTSFreeMemory(buf as _);
            }
            return None;
        }
        let info = &*(buf as *const WTSINFOEXW);
        let res = if info.Level == 1 {
            Some(info.Data.WTSInfoExLevel1.SessionFlags as u32 == WTS_SESSIONSTATE_LOCK)
        } else {
            None
        };
        WTSFreeMemory(buf as _);
        res
    }
}

#[cfg(target_os = "linux")]
pub fn is_session_locked() -> Option<bool> {
    use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
    use dbus::blocking::Connection;
    use std::time::Duration;
    const T: Duration = Duration::from_millis(500);
    // logind: sesi milik proses ini (XDG_SESSION_ID) atau "auto"
    if let Ok(sys) = Connection::new_system() {
        let login = sys.with_proxy("org.freedesktop.login1", "/org/freedesktop/login1", T);
        let sid = std::env::var("XDG_SESSION_ID").unwrap_or_else(|_| "auto".into());
        let path: Result<(dbus::Path<'static>,), _> =
            login.method_call("org.freedesktop.login1.Manager", "GetSession", (sid,));
        if let Ok((path,)) = path {
            let s = sys.with_proxy("org.freedesktop.login1", path, T);
            if let Ok(locked) = s.get::<bool>("org.freedesktop.login1.Session", "LockedHint") {
                if locked {
                    return Some(true);
                }
                // LockedHint=false belum tentu akurat (tidak semua DE mengisinya): cek screensaver juga
                return Some(screensaver_active().unwrap_or(false));
            }
        }
    }
    screensaver_active()
}

#[cfg(target_os = "linux")]
fn screensaver_active() -> Option<bool> {
    use dbus::blocking::Connection;
    let s = Connection::new_session().ok()?;
    let p = s.with_proxy(
        "org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver",
        std::time::Duration::from_millis(500),
    );
    let r: Result<(bool,), _> = p.method_call("org.freedesktop.ScreenSaver", "GetActive", ());
    r.ok().map(|(a,)| a)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn is_session_locked() -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(windows)]
    fn current_session_is_not_locked_while_tests_run() {
        // Tes berjalan di sesi interaktif yang terbuka.
        assert_eq!(super::is_session_locked(), Some(false));
    }
}
