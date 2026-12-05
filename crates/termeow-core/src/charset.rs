//! Konversi encoding terminal (CON-06). UI/xterm selalu bekerja dalam UTF-8;
//! core mendekode output remote dan meng-encode input sesuai charset host.
//! Decoder bersifat streaming: karakter multi-byte yang terpotong antar paket
//! tidak rusak.

use encoding_rs::{Decoder, Encoder, Encoding, UTF_8};

/// Charset yang didukung UI (label WHATWG). Label lain yang dikenal encoding_rs juga diterima.
pub const SUPPORTED: &[&str] = &[
    "utf-8",
    "iso-8859-1",
    "iso-8859-2",
    "iso-8859-5",
    "iso-8859-15",
    "windows-1250",
    "windows-1251",
    "windows-1252",
    "koi8-r",
    "shift_jis",
    "euc-jp",
    "euc-kr",
    "gbk",
    "gb18030",
    "big5",
];

pub struct Codec {
    dec: Decoder,
    enc: Encoder,
    passthrough: bool,
}

impl Codec {
    /// None / label tidak dikenal / utf-8 -> passthrough (tanpa konversi).
    pub fn new(label: Option<&str>) -> Self {
        let e = label.and_then(|l| Encoding::for_label(l.trim().as_bytes())).unwrap_or(UTF_8);
        Self { dec: e.new_decoder_without_bom_handling(), enc: e.new_encoder(), passthrough: e == UTF_8 }
    }

    pub fn is_passthrough(&self) -> bool {
        self.passthrough
    }

    /// Byte remote -> UTF-8 (sisa byte multi-byte yang belum lengkap disimpan).
    pub fn decode(&mut self, input: &[u8]) -> Vec<u8> {
        if self.passthrough {
            return input.to_vec();
        }
        let mut out = String::with_capacity(input.len() * 2 + 8);
        let need = self.dec.max_utf8_buffer_length(input.len()).unwrap_or(input.len() * 4 + 16);
        out.reserve(need);
        let (_r, _read, _replaced) = self.dec.decode_to_string(input, &mut out, false);
        out.into_bytes()
    }

    /// Input UTF-8 dari UI -> byte remote. Karakter tak terwakili menjadi `?`.
    pub fn encode(&mut self, input: &[u8]) -> Vec<u8> {
        if self.passthrough {
            return input.to_vec();
        }
        let s = String::from_utf8_lossy(input);
        let mut out = Vec::with_capacity(s.len() + 8);
        let need = self.enc.max_buffer_length_from_utf8_if_no_unmappables(s.len()).unwrap_or(s.len() * 4 + 16) + 16;
        out.reserve(need);
        let mut src: &str = &s;
        loop {
            let (r, read) = self.enc.encode_from_utf8_to_vec_without_replacement(src, &mut out, false);
            src = &src[read..];
            match r {
                encoding_rs::EncoderResult::InputEmpty => break,
                encoding_rs::EncoderResult::OutputFull => out.reserve(src.len() * 4 + 16),
                encoding_rs::EncoderResult::Unmappable(_) => out.push(b'?'),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_is_passthrough() {
        let mut c = Codec::new(None);
        assert!(c.is_passthrough());
        assert_eq!(c.decode(&[0xff, 0x41]), vec![0xff, 0x41]);
        assert!(Codec::new(Some("UTF8")).is_passthrough());
        assert!(Codec::new(Some("tidak-ada")).is_passthrough());
    }

    #[test]
    fn latin1_and_cp1252_roundtrip() {
        let mut c = Codec::new(Some("windows-1252"));
        assert_eq!(String::from_utf8(c.decode(&[0x63, 0x61, 0x66, 0xe9, 0x20, 0x80])).unwrap(), "café €");
        assert_eq!(c.encode("café €".as_bytes()), vec![0x63, 0x61, 0x66, 0xe9, 0x20, 0x80]);
        assert_eq!(c.encode("日".as_bytes()), b"?".to_vec());
    }

    #[test]
    fn multibyte_split_across_packets() {
        // "日本" dalam Shift_JIS = 93 FA 96 7B, dipotong di tengah karakter
        let mut c = Codec::new(Some("shift_jis"));
        let mut out = c.decode(&[0x93]);
        out.extend(c.decode(&[0xfa, 0x96]));
        out.extend(c.decode(&[0x7b]));
        assert_eq!(String::from_utf8(out).unwrap(), "日本");
        assert_eq!(c.encode("日本".as_bytes()), vec![0x93, 0xfa, 0x96, 0x7b]);
        let mut g = Codec::new(Some("gbk"));
        assert_eq!(String::from_utf8(g.decode(&[0xc4, 0xe3, 0xba, 0xc3])).unwrap(), "你好");
    }

    #[test]
    fn all_supported_labels_resolve() {
        for l in SUPPORTED {
            assert!(Encoding::for_label(l.as_bytes()).is_some(), "{l}");
        }
    }
}
