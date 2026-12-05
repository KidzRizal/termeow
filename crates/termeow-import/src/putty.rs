//! Sesi PuTTY dari ekspor registry (`reg export HKCU\Software\SimonTatham\PuTTY\Sessions`).
//! Hanya sesi protokol SSH. Nama sesi di-URL-encode oleh PuTTY (`%20` = spasi).

use crate::{ImportResult, ImportedHost};

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Nilai .reg: "string" (dengan escape \\ dan \") atau dword:xxxxxxxx.
fn reg_value(v: &str) -> Option<String> {
    if let Some(s) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(s.replace("\\\\", "\u{0}").replace("\\\"", "\"").replace('\u{0}', "\\"));
    }
    v.strip_prefix("dword:").and_then(|h| u32::from_str_radix(h.trim(), 16).ok()).map(|n| n.to_string())
}

/// Ekspor .reg dari regedit berupa UTF-16LE; terima juga UTF-8.
pub fn decode_reg_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        let u: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

pub fn parse_reg(text: &str) -> ImportResult {
    let mut res = ImportResult::default();
    struct S {
        name: String,
        line: usize,
        kv: Vec<(String, String)>,
    }
    let mut sessions: Vec<S> = vec![];
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if let Some(sec) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            match sec.split_once("\\Sessions\\") {
                Some((_, name)) if !name.contains('\\') => {
                    sessions.push(S { name: url_decode(name), line: i + 1, kv: vec![] })
                }
                _ => sessions.push(S { name: String::new(), line: i + 1, kv: vec![] }),
            }
            continue;
        }
        if let (Some(s), Some((k, v))) = (sessions.last_mut(), line.split_once('=')) {
            if let Some(val) = reg_value(v.trim()) {
                s.kv.push((k.trim().trim_matches('"').to_string(), val));
            }
        }
    }
    for s in sessions.into_iter().filter(|s| !s.name.is_empty()) {
        let get = |k: &str| s.kv.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
        let proto = get("Protocol").unwrap_or_else(|| "ssh".into());
        if proto != "ssh" {
            res.warn(s.line, format!("sesi {} dilewati (protokol {proto})", s.name));
            continue;
        }
        let mut host = get("HostName").unwrap_or_default();
        let mut user = get("UserName").filter(|u| !u.is_empty());
        if let Some((u, h)) = host.clone().rsplit_once('@') {
            user = user.or(Some(u.to_string()));
            host = h.to_string();
        }
        if host.is_empty() {
            if s.name != "Default Settings" {
                res.warn(s.line, format!("sesi {} tanpa HostName dilewati", s.name));
            }
            continue;
        }
        res.hosts.push(ImportedHost {
            alias: s.name.clone(),
            address: host,
            port: get("PortNumber").and_then(|p| p.parse().ok()).filter(|p| *p != 22 && *p != 0),
            username: user,
            identity_file: get("PublicKeyFile").filter(|p| !p.is_empty()),
            keepalive_secs: get("PingIntervalSecs").and_then(|p| p.parse().ok()).filter(|p| *p > 0),
            ..Default::default()
        });
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    const REG: &str = r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions]

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings]
"HostName"=""
"Protocol"="ssh"

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Prod%20Web]
"HostName"="deploy@web.example.com"
"PortNumber"=dword:00000d05
"Protocol"="ssh"
"PublicKeyFile"="C:\\Users\\me\\keys\\prod.ppk"
"PingIntervalSecs"=dword:0000001e

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\router]
"HostName"="192.168.1.1"
"PortNumber"=dword:00000017
"Protocol"="telnet"

[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\db]
"HostName"="10.0.0.5"
"UserName"="pg"
"PortNumber"=dword:00000016
"Protocol"="ssh"
"#;

    #[test]
    fn parses_ssh_sessions_only() {
        let r = parse_reg(REG);
        assert_eq!(r.hosts.len(), 2);
        let w = &r.hosts[0];
        assert_eq!(w.alias, "Prod Web");
        assert_eq!(
            (w.address.as_str(), w.username.as_deref(), w.port),
            ("web.example.com", Some("deploy"), Some(3333))
        );
        assert_eq!(w.identity_file.as_deref(), Some(r"C:\Users\me\keys\prod.ppk"));
        assert_eq!(w.keepalive_secs, Some(30));
        let d = &r.hosts[1];
        assert_eq!((d.alias.as_str(), d.port, d.username.as_deref()), ("db", None, Some("pg")));
        assert!(r.warnings.iter().any(|w| w.message.contains("telnet")));
    }

    #[test]
    fn decodes_utf16_export() {
        let mut b = vec![0xff, 0xfe];
        for u in REG.encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(parse_reg(&decode_reg_bytes(&b)).hosts.len(), 2);
        assert_eq!(url_decode("a%20b%2"), "a b%2");
    }
}
