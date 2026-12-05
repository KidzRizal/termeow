//! Clipboard sensitif (VLT-10): tidak masuk riwayat / cloud clipboard Windows,
//! dihapus otomatis setelah 60 detik bila isinya masih sama.

use std::time::Duration;

pub const CLEAR_AFTER: Duration = Duration::from_secs(60);

pub fn copy_sensitive(text: String) -> Result<(), String> {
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
