//! SecureCRT: ekspor XML (`File > Export Settings`, root `<VanDyke>`) dan file
//! sesi `.ini` (`S:"Hostname"=...`, `D:"[SSH2] Port"=00000016`).
//!
//! Folder sesi menjadi grup ("Prod/DB"). Password (`Password V2`) tidak diimpor.
//! Sesi non-SSH (Telnet/Serial/RDP) dilewati dengan peringatan.

use crate::{ImportResult, ImportedHost};

/// Nilai satu sesi: nama atribut -> nilai (string atau dword desimal).
type Attrs = Vec<(String, String)>;

fn attr<'a>(a: &'a Attrs, name: &str) -> Option<&'a str> {
    a.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
}

fn to_host(out: &mut ImportResult, line: usize, folder: &[String], name: &str, a: &Attrs) {
    let proto = attr(a, "Protocol Name").unwrap_or("SSH2");
    if !proto.to_ascii_uppercase().starts_with("SSH") {
        out.warn(line, format!("{name}: protokol {proto} dilewati"));
        return;
    }
    let Some(address) = attr(a, "Hostname") else {
        // folder kosong / sesi template
        return;
    };
    let port = attr(a, "[SSH2] Port")
        .or_else(|| attr(a, "[SSH1] Port"))
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0);
    let keepalive = attr(a, "Idle NO-OP Check")
        .filter(|v| *v != "0")
        .and(attr(a, "Idle NO-OP Timeout"))
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|v| *v > 0);
    out.hosts.push(ImportedHost {
        alias: name.to_owned(),
        address: address.to_owned(),
        port: port.filter(|p| *p != 22),
        username: attr(a, "Username").map(str::to_owned),
        keepalive_secs: keepalive,
        group: (!folder.is_empty()).then(|| folder.join("/")),
        ..Default::default()
    });
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
            }
            _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn attr_name(tag: &str) -> Option<String> {
    let i = tag.find("name=")?;
    let q = tag[i + 5..].chars().next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    let v = &tag[i + 6..];
    Some(unescape(&v[..v.find(q)?]))
}

/// Ekspor XML SecureCRT.
pub fn parse_xml(text: &str) -> ImportResult {
    let mut out = ImportResult::default();
    // stack nama <key>; sesi = key yang punya <string name="Hostname">
    let mut stack: Vec<(String, Attrs, usize)> = vec![];
    let mut rest = text;
    let mut consumed = 0usize;
    let line_of = |pos: usize| text[..pos].bytes().filter(|b| *b == b'\n').count() + 1;
    while let Some(lt) = rest.find('<') {
        let Some(gt) = rest[lt..].find('>') else { break };
        let tag = &rest[lt + 1..lt + gt];
        let pos = consumed + lt;
        let after = lt + gt + 1;
        if tag.starts_with('?') || tag.starts_with('!') {
        } else if let Some(name) = tag.strip_prefix('/') {
            if name.trim() == "key" {
                if let Some((n, a, l)) = stack.pop() {
                    let folder: Vec<String> =
                        stack.iter().skip(1).map(|s| s.0.clone()).filter(|s| !s.is_empty()).collect();
                    // hanya sesi di bawah <key name="Sessions">
                    if stack.first().is_some_and(|s| s.0.eq_ignore_ascii_case("Sessions"))
                        || stack.iter().any(|s| s.0.eq_ignore_ascii_case("Sessions"))
                    {
                        let folder: Vec<String> = match folder.iter().position(|f| f.eq_ignore_ascii_case("Sessions")) {
                            Some(i) => folder[i + 1..].to_vec(),
                            None => folder,
                        };
                        if !n.eq_ignore_ascii_case("Default") {
                            to_host(&mut out, l, &folder, &n, &a);
                        }
                    }
                }
            }
        } else if tag.starts_with("key") {
            let n = attr_name(tag).unwrap_or_default();
            if tag.ends_with('/') {
                // <key name="x"/> kosong
            } else {
                stack.push((n, vec![], line_of(pos)));
            }
        } else if tag.starts_with("string") || tag.starts_with("dword") {
            let n = attr_name(tag).unwrap_or_default();
            let el = if tag.starts_with("string") { "string" } else { "dword" };
            let (value, skip) = if tag.ends_with('/') {
                (String::new(), 0)
            } else {
                let close = format!("</{el}>");
                match rest[after..].find(&close) {
                    Some(c) => (unescape(&rest[after..after + c]), c + close.len()),
                    None => (String::new(), 0),
                }
            };
            if let Some(top) = stack.last_mut() {
                if !n.to_ascii_lowercase().contains("password") {
                    top.1.push((n, value.trim().to_owned()));
                }
            }
            consumed += after + skip;
            rest = &rest[after + skip..];
            continue;
        }
        consumed += after;
        rest = &rest[after..];
    }
    if out.hosts.is_empty() && !text.contains("<VanDyke") {
        out.warn(1, "bukan ekspor XML SecureCRT");
    }
    out
}

/// Satu file sesi `.ini`. `name` = nama file tanpa ekstensi, `folder` = subfolder relatif.
pub fn parse_ini(text: &str, name: &str, folder: &[String]) -> ImportResult {
    let mut out = ImportResult::default();
    let mut a: Attrs = vec![];
    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}');
        let Some((k, v)) = line.split_once('=') else { continue };
        let (ty, key) = match k.split_once(':') {
            Some((t, key)) => (t, key.trim_matches('"')),
            None => continue,
        };
        if key.to_ascii_lowercase().contains("password") {
            continue;
        }
        let v = match ty {
            "S" => v.to_owned(),
            "D" => u32::from_str_radix(v.trim(), 16).map(|n| n.to_string()).unwrap_or_default(),
            _ => continue,
        };
        a.push((key.to_owned(), v));
    }
    to_host(&mut out, 1, folder, name, &a);
    out
}

pub fn detect_xml(text: &str) -> bool {
    text.contains("<VanDyke")
}

pub fn detect_ini(text: &str) -> bool {
    text.lines().take(40).any(|l| l.starts_with("S:\"Hostname\"=") || l.starts_with("S:\"Protocol Name\"="))
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<VanDyke version="3.0">
  <key name="Sessions">
    <key name="Default">
      <string name="Hostname"></string>
    </key>
    <key name="Prod">
      <key name="DB &amp; Cache">
        <key name="db-01">
          <string name="Hostname">10.0.0.5</string>
          <string name="Username">postgres</string>
          <dword name="[SSH2] Port">2222</dword>
          <string name="Protocol Name">SSH2</string>
          <string name="Password V2">02:deadbeef</string>
          <dword name="Idle NO-OP Check">1</dword>
          <dword name="Idle NO-OP Timeout">60</dword>
        </key>
      </key>
      <key name="web">
        <string name="Hostname">web.example.com</string>
        <dword name="[SSH2] Port">22</dword>
        <string name="Protocol Name">SSH2</string>
      </key>
    </key>
    <key name="switch">
      <string name="Hostname">192.168.1.1</string>
      <string name="Protocol Name">Telnet</string>
    </key>
  </key>
  <key name="Global">
    <key name="NotASession"><string name="Hostname">x</string></key>
  </key>
</VanDyke>"#;

    #[test]
    fn xml_sessions_folders_and_no_passwords() {
        let r = parse_xml(XML);
        assert_eq!(r.hosts.len(), 2, "{:?}", r.hosts);
        let db = &r.hosts[0];
        assert_eq!(db.alias, "db-01");
        assert_eq!(db.address, "10.0.0.5");
        assert_eq!(db.port, Some(2222));
        assert_eq!(db.username.as_deref(), Some("postgres"));
        assert_eq!(db.group.as_deref(), Some("Prod/DB & Cache"));
        assert_eq!(db.keepalive_secs, Some(60));
        let web = &r.hosts[1];
        assert_eq!((web.alias.as_str(), web.port, web.group.as_deref()), ("web", None, Some("Prod")));
        assert!(r.warnings.iter().any(|w| w.message.contains("Telnet")));
        assert!(!format!("{r:?}").contains("deadbeef"));
    }

    #[test]
    fn ini_session() {
        let ini = "S:\"Protocol Name\"=SSH2\r\nS:\"Hostname\"=bastion.example.com\r\nS:\"Username\"=ops\r\nD:\"[SSH2] Port\"=00000016\r\nS:\"Password V2\"=02:abc\r\n";
        assert!(detect_ini(ini));
        let r = parse_ini(ini, "bastion", &["Infra".into()]);
        assert_eq!(r.hosts.len(), 1);
        let h = &r.hosts[0];
        assert_eq!((h.alias.as_str(), h.address.as_str(), h.port), ("bastion", "bastion.example.com", None));
        assert_eq!(h.username.as_deref(), Some("ops"));
        assert_eq!(h.group.as_deref(), Some("Infra"));
        let r = parse_ini("S:\"Hostname\"=h\nD:\"[SSH2] Port\"=000008AE\n", "x", &[]);
        assert_eq!(r.hosts[0].port, Some(2222));
    }

    #[test]
    fn unescape_entities() {
        assert_eq!(unescape("a &amp; b &lt;c&gt; &#65;&#x42; &bogus; &"), "a & b <c> AB &bogus; &");
    }
}
