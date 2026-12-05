//! Clipboard sensitif (VLT-10): tidak masuk riwayat / cloud clipboard Windows,
//! dihapus otomatis setelah 60 detik bila isinya masih sama.

use std::time::Duration;

pub const CLEAR_AFTER: Duration = Duration::from_secs(60);

pub fn copy_sensitive(text: String) -> Result<(), String> {
    // Linux (X11/Wayland): isi clipboard dilayani oleh pemiliknya; `wait()` memblok sampai
    // aplikasi lain mengambil alih, jadi dijalankan di thread sendiri (lalu dihapus 60 s).
    #[cfg(target_os = "linux")]
    {
        use arboard::SetExtLinux;
        let fingerprint = digest(&text);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = arboard::Clipboard::new().and_then(|mut cb| {
                // penanda password manager (KDE Klipper & clipboard manager lain tidak menyimpan riwayat)
                cb.set().exclude_from_history().wait_until(std::time::Instant::now() + CLEAR_AFTER).text(text)
            });
            let _ = tx.send(r.as_ref().map(|_| ()).map_err(|e| e.to_string()));
            // setelah wait_until berakhir: hapus bila isi masih sama
            if r.is_ok() {
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    if cb.get_text().map(|t| digest(&t)).ok() == Some(fingerprint) {
                        let _ = cb.clear();
                    }
                }
            }
        });
        // wait_until baru kembali setelah selesai; error awal (tanpa display) dilaporkan cepat
        return match rx.recv_timeout(Duration::from_millis(300)) {
            Ok(r) => r,
            Err(_) => Ok(()),
        };
    }
    #[allow(unreachable_code)]
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    {
        let set = cb.set();
        #[cfg(windows)]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_history().exclude_from_cloud()
        };
        set.text(text.clone()).map_err(|e| e.to_string())?;
    }
    let fingerprint = digest(&text);
    drop(text);
    std::thread::spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        if let Ok(mut cb) = arboard::Clipboard::new() {
            if cb.get_text().map(|t| digest(&t)).ok() == Some(fingerprint) {
                let _ = cb.clear();
            }
        }
    });
    Ok(())
}

/// Hash non-kriptografis cukup untuk "isi masih sama?" tanpa menyimpan teks.
fn digest(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}
