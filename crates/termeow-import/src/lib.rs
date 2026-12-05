//! Importer host (VLT-03) sebagai fungsi murni: teks masuk, daftar host keluar.
//! Tidak menyentuh vault maupun filesystem; pemanggil yang menyimpan hasilnya.
//!
//! Rahasia tidak pernah diimpor: ssh_config dan PuTTY tidak menyimpan password,
//! dan kolom password di CSV sengaja diabaikan (lihat [`csv`]).

pub mod csv;
pub mod putty;
pub mod securecrt;
pub mod ssh_config;

/// Host hasil impor (belum punya id vault).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportedHost {
    pub alias: String,
    pub address: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    /// Path private key di disk (IdentityFile / PuTTY PublicKeyFile); pemanggil
    /// bisa menawarkan impor kunci tersebut.
    pub identity_file: Option<String>,
    /// Alias host lain yang dipakai sebagai jump host (ProxyJump), berurutan.
    pub jump: Vec<String>,
    pub keepalive_secs: Option<u32>,
    pub env: Vec<(String, String)>,
    pub group: Option<String>,
    pub tags: Vec<String>,
}

/// Peringatan non-fatal (baris dilewati, opsi tidak didukung).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportResult {
    pub hosts: Vec<ImportedHost>,
    pub warnings: Vec<Warning>,
}

impl ImportResult {
    fn warn(&mut self, line: usize, message: impl Into<String>) {
        self.warnings.push(Warning { line, message: message.into() });
    }
}

/// Deteksi format dari isi file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    SshConfig,
    PuttyReg,
    SecureCrtXml,
    SecureCrtIni,
    Csv,
}

pub fn detect(text: &str) -> Format {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with("Windows Registry Editor")
        || t.starts_with("REGEDIT4")
        || t.contains("\\SimonTatham\\PuTTY\\Sessions\\")
    {
        Format::PuttyReg
    } else if securecrt::detect_xml(t) {
        Format::SecureCrtXml
    } else if securecrt::detect_ini(t) {
        Format::SecureCrtIni
    } else if t.lines().next().is_some_and(|l| l.contains(',') && l.to_ascii_lowercase().contains("host")) {
        Format::Csv
    } else {
        Format::SshConfig
    }
}

pub fn import(text: &str) -> ImportResult {
    match detect(text) {
        Format::SshConfig => ssh_config::parse(text),
        Format::PuttyReg => putty::parse_reg(text),
        Format::SecureCrtXml => securecrt::parse_xml(text),
        // file .ini tunggal tanpa nama: pemanggil sebaiknya memakai `import_named`
        Format::SecureCrtIni => securecrt::parse_ini(text, "securecrt", &[]),
        Format::Csv => csv::parse(text),
    }
}

/// Seperti [`import`], dengan nama file (tanpa ekstensi) sebagai alias sesi .ini SecureCRT.
pub fn import_named(text: &str, file_stem: &str) -> ImportResult {
    match detect(text) {
        Format::SecureCrtIni => securecrt::parse_ini(text, file_stem, &[]),
        _ => import(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_formats() {
        assert_eq!(detect("Host a\n  HostName b\n"), Format::SshConfig);
        assert_eq!(detect("\u{feff}Windows Registry Editor Version 5.00\r\n"), Format::PuttyReg);
        assert_eq!(detect("alias,host,port,user\nweb,1.2.3.4,22,root\n"), Format::Csv);
    }
}
