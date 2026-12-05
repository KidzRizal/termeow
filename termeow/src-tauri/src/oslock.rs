//! Deteksi layar OS terkunci (US-07 AC3). Windows: WTSQuerySessionInformation.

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

#[cfg(not(windows))]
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
