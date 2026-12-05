//! Recovery key: QR + Emergency Kit PDF (VLT-08, 09 §8).
//! PDF ditulis manual (PDF 1.4, Helvetica + Courier, QR sebagai kotak vektor)
//! supaya tidak ada dependensi tambahan dan tidak ada data selain recovery key.

use qrcode::{Color, EcLevel, QrCode};

/// Matriks QR (row-major, true = gelap) dari 24 kata.
pub fn qr_matrix(words: &[String]) -> (usize, Vec<bool>) {
    let text = words.join(" ");
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).expect("24 kata muat di QR");
    let w = code.width();
    (w, code.to_colors().into_iter().map(|c| c == Color::Dark).collect())
}

/// Tanggal UTC YYYY-MM-DD dari detik epoch (algoritma civil-from-days).
pub fn ymd(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn esc(s: &str) -> String {
    // PDF string literal: escape \ ( ) dan buang non-ASCII (Helvetica WinAnsi).
    s.chars()
        .filter_map(|c| match c {
            '\\' => Some("\\\\".to_string()),
            '(' => Some("\\(".to_string()),
            ')' => Some("\\)".to_string()),
            c if c.is_ascii() && !c.is_ascii_control() => Some(c.to_string()),
            _ => None,
        })
        .collect()
}

/// Bangun PDF Emergency Kit (A4). `lang` = "id" | "en".
pub fn emergency_kit_pdf(words: &[String], created: &str, lang: &str) -> Vec<u8> {
    let id = lang != "en";
    let t = |a: &'static str, b: &'static str| if id { a } else { b };
    let mut c = String::new();
    let text = |c: &mut String, font: &str, size: f32, x: f32, y: f32, s: &str| {
        c.push_str(&format!("BT /{font} {size} Tf {x} {y} Td ({}) Tj ET\n", esc(s)));
    };
    // header band
    c.push_str("0.165 0.106 0.29 rg 0 772 595 70 re f\n");
    c.push_str("1 0.72 0.42 rg\n");
    text(&mut c, "F2", 26.0, 40.0, 800.0, "Termeow");
    c.push_str("1 1 1 rg\n");
    text(&mut c, "F1", 12.0, 160.0, 803.0, "Emergency Kit");
    c.push_str("0 0 0 rg\n");
    text(&mut c, "F2", 15.0, 40.0, 740.0, t("Recovery key vault Anda", "Your vault recovery key"));
    let lines = if id {
        [
            "Simpan dokumen ini di tempat aman (dicetak, brankas, atau pengelola password offline).",
            "Recovery key adalah satu-satunya cara membuka vault jika Anda lupa master password.",
            "Tanpa master password dan recovery key, data TIDAK bisa dipulihkan oleh siapa pun,",
            "termasuk pengembang Termeow. Jangan pernah membagikan dokumen ini.",
        ]
    } else {
        [
            "Keep this document somewhere safe (printed, a safe, or an offline password manager).",
            "The recovery key is the only way to open your vault if you forget the master password.",
            "Without the master password and the recovery key, NOBODY can recover your data,",
            "not even the Termeow developers. Never share this document.",
        ]
    };
    for (i, l) in lines.iter().enumerate() {
        text(&mut c, "F1", 10.0, 40.0, 718.0 - i as f32 * 14.0, l);
    }
    // kotak kata 4 kolom x 6 baris
    c.push_str("0.96 0.94 0.98 rg 40 452 515 198 re f 0.6 0.55 0.7 RG 0.8 w 40 452 515 198 re S 0 0 0 rg\n");
    for (i, w) in words.iter().enumerate() {
        let col = (i % 4) as f32;
        let row = (i / 4) as f32;
        let x = 56.0 + col * 126.0;
        let y = 625.0 - row * 30.0;
        c.push_str("0.45 0.4 0.55 rg\n");
        text(&mut c, "F1", 9.0, x, y, &format!("{:>2}.", i + 1));
        c.push_str("0 0 0 rg\n");
        text(&mut c, "F3", 13.0, x + 18.0, y, w);
    }
    // QR
    let (n, m) = qr_matrix(words);
    let size = 170.0_f32;
    let cell = size / (n as f32 + 8.0);
    let (qx, qy) = (40.0_f32, 250.0_f32);
    c.push_str("1 1 1 rg\n");
    c.push_str(&format!("{qx} {qy} {size} {size} re f\n0 0 0 rg\n"));
    for r in 0..n {
        for col in 0..n {
            if m[r * n + col] {
                let x = qx + (col as f32 + 4.0) * cell;
                let y = qy + size - (r as f32 + 5.0) * cell;
                c.push_str(&format!("{x:.3} {y:.3} {cell:.3} {cell:.3} re\n"));
            }
        }
    }
    c.push_str("f\n");
    text(&mut c, "F2", 11.0, 230.0, 400.0, t("Cara memulihkan", "How to recover"));
    let steps = if id {
        [
            "1. Buka Termeow, di layar kunci pilih \"Lupa password? Pakai recovery key\".",
            "2. Ketik 24 kata di atas (urutan penting) atau pindai QR ini.",
            "3. Buat master password baru. Recovery key baru akan dibuat;",
            "   cetak Emergency Kit yang baru dan hancurkan yang lama.",
        ]
    } else {
        [
            "1. Open Termeow and choose \"Forgot password? Use recovery key\" on the lock screen.",
            "2. Type the 24 words above (order matters) or scan this QR code.",
            "3. Choose a new master password. A new recovery key is created;",
            "   print the new Emergency Kit and destroy this one.",
        ]
    };
    for (i, l) in steps.iter().enumerate() {
        text(&mut c, "F1", 9.5, 230.0, 380.0 - i as f32 * 15.0, l);
    }
    c.push_str("0.45 0.4 0.55 rg\n");
    text(&mut c, "F1", 9.0, 40.0, 200.0, &format!("{}: {created}", t("Dibuat", "Created")));
    text(
        &mut c,
        "F1",
        8.0,
        40.0,
        40.0,
        t(
            "Dokumen ini tidak berisi password server, alamat host, atau data lain dari vault.",
            "This document contains no server passwords, host addresses or any other vault data.",
        ),
    );

    let objs: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R >> >> /Contents 4 0 R >>".into(),
        format!("<< /Length {} >>\nstream\n{}endstream", c.len(), c),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>".into(),
        "<< /Title (Termeow Emergency Kit) /Producer (Termeow) >>".into(),
    ];
    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = vec![];
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", i + 1, o).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!("trailer\n<< /Size {} /Root 1 0 R /Info 8 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1)
            .as_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words() -> Vec<String> {
        termeow_crypto::RecoveryKey::generate().words().to_vec()
    }

    #[test]
    fn qr_roundtrip_size() {
        let (n, m) = qr_matrix(&words());
        assert!((21..=177).contains(&n));
        assert_eq!(m.len(), n * n);
        assert!(m.iter().filter(|b| **b).count() > n); // ada modul gelap
    }

    #[test]
    fn pdf_structure_is_valid() {
        let w = words();
        let pdf = emergency_kit_pdf(&w, "2026-12-05", "id");
        // Byte biner di baris ke-2 header diganti '?' (1 byte) agar offset tetap byte-akurat.
        let s: String = pdf.iter().map(|&b| if b.is_ascii() { b as char } else { '?' }).collect();
        assert!(s.starts_with("%PDF-1.4"));
        assert!(s.trim_end().ends_with("%%EOF"));
        for word in &w {
            assert!(s.contains(&format!("({word})")), "kata {word} tidak ada");
        }
        // setiap offset xref menunjuk ke "N 0 obj"
        let xref_at: usize = s.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse().unwrap();
        assert!(s[xref_at..].starts_with("xref"));
        let entries: Vec<usize> = s[xref_at..].lines().skip(3).take(8).map(|l| l[..10].parse().unwrap()).collect();
        for (i, off) in entries.iter().enumerate() {
            assert!(s[*off..].starts_with(&format!("{} 0 obj", i + 1)), "offset objek {} salah", i + 1);
        }
        // panjang stream konten benar
        let st = s.find("stream\n").unwrap() + 7;
        let en = s.find("endstream").unwrap();
        let declared: usize = s[..st].rsplit("/Length ").next().unwrap().split(' ').next().unwrap().parse().unwrap();
        assert_eq!(en - st, declared);
        let en_pdf = emergency_kit_pdf(&w, "2026-12-05", "en");
        assert!(String::from_utf8_lossy(&en_pdf).contains("How to recover"));
    }

    /// Tulis contoh PDF untuk inspeksi manual: TERMEOW_KIT_OUT=<path> cargo test write_sample
    #[test]
    fn write_sample() {
        if let Some(p) = std::env::var_os("TERMEOW_KIT_OUT") {
            std::fs::write(p, emergency_kit_pdf(&words(), "2026-12-05", "id")).unwrap();
        }
    }

    #[test]
    fn ymd_known_dates() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(951_782_400), "2000-02-29");
        assert_eq!(ymd(1_796_428_800), "2026-12-05");
    }

    #[test]
    fn pdf_escapes_parens() {
        assert_eq!(esc("a(b)c\\"), "a\\(b\\)c\\\\");
        assert_eq!(esc("é→x"), "x");
    }
}
