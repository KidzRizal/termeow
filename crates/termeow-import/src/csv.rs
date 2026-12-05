//! CSV dengan header (RFC 4180: kutip ganda, "" di dalam kutip, CRLF).
//! Kolom dikenali dari nama header (tidak peka huruf besar):
//! alias/name/label, host/hostname/address/ip, port, user/username,
//! group/folder, tags (dipisah `;` atau `|`), identity_file/key.
//! Kolom password/secret DIABAIKAN dengan peringatan: rahasia polos di CSV
//! tidak diimpor diam-diam; pengguna mengisinya di vault.

use crate::{ImportResult, ImportedHost};

/// Parse CSV menjadi baris-baris field (dengan nomor baris awal setiap record).
pub fn records(text: &str) -> Vec<(usize, Vec<String>)> {
    let mut out = vec![];
    let mut row: Vec<String> = vec![];
    let mut f = String::new();
    let (mut q, mut line, mut start) = (false, 1, 1);
    let mut it = text.trim_start_matches('\u{feff}').chars().peekable();
    let mut touched = false;
    while let Some(c) = it.next() {
        if q {
            match c {
                '"' if it.peek() == Some(&'"') => {
                    f.push('"');
                    it.next();
                }
                '"' => q = false,
                '\n' => {
                    line += 1;
                    f.push(c)
                }
                c => f.push(c),
            }
            continue;
        }
        match c {
            '"' => {
                q = true;
                touched = true
            }
            ',' => {
                row.push(std::mem::take(&mut f));
                touched = true
            }
            '\r' => {}
            '\n' => {
                if touched || !f.is_empty() {
                    row.push(std::mem::take(&mut f));
                    out.push((start, std::mem::take(&mut row)));
                }
                touched = false;
                line += 1;
                start = line;
            }
            c => {
                f.push(c);
                touched = true
            }
        }
    }
    if touched || !f.is_empty() {
        row.push(f);
        out.push((start, row));
    }
    out
}

pub fn parse(text: &str) -> ImportResult {
    let mut res = ImportResult::default();
    let mut recs = records(text).into_iter();
    let Some((_, header)) = recs.next() else { return res };
    let h: Vec<String> = header.iter().map(|s| s.trim().to_ascii_lowercase().replace([' ', '-'], "_")).collect();
    let col = |names: &[&str]| h.iter().position(|c| names.contains(&c.as_str()));
    let c_alias = col(&["alias", "name", "label", "title"]);
    let c_host = col(&["host", "hostname", "host_name", "address", "ip", "server"]);
    let c_port = col(&["port"]);
    let c_user = col(&["user", "username", "login"]);
    let c_group = col(&["group", "folder", "path"]);
    let c_tags = col(&["tags", "tag"]);
    let c_key = col(&["identity_file", "key", "key_file", "private_key_file"]);
    if h.iter().any(|c| c.contains("password") || c.contains("secret") || c == "pass") {
        res.warn(1, "kolom password diabaikan: rahasia tidak diimpor dari CSV");
    }
    let Some(c_host) = c_host else {
        res.warn(1, "kolom host/address tidak ditemukan di header");
        return res;
    };
    for (ln, r) in recs {
        let get = |c: Option<usize>| c.and_then(|i| r.get(i)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let Some(addr) = get(Some(c_host)) else {
            res.warn(ln, "baris tanpa host dilewati");
            continue;
        };
        let port = match get(c_port) {
            None => None,
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n > 0 => Some(n),
                _ => {
                    res.warn(ln, format!("port tidak valid: {p}"));
                    None
                }
            },
        };
        res.hosts.push(ImportedHost {
            alias: get(c_alias).unwrap_or_else(|| addr.clone()),
            address: addr,
            port,
            username: get(c_user),
            identity_file: get(c_key),
            group: get(c_group),
            tags: get(c_tags)
                .map(|t| t.split([';', '|']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default(),
            ..Default::default()
        });
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4180_quotes_and_newlines() {
        let r = records("a,b\r\n\"x,1\",\"he said \"\"hi\"\"\"\n\"multi\nline\",z\n\n");
        assert_eq!(r.len(), 3);
        assert_eq!(r[1].1, vec!["x,1", "he said \"hi\""]);
        assert_eq!(r[2], (3, vec!["multi\nline".to_string(), "z".to_string()]));
    }

    #[test]
    fn maps_columns_and_ignores_passwords() {
        let t = "Name,Host Name,Port,User,Password,Group,Tags\n\
                 Web,10.0.0.1,2222,root,hunter2,Prod/Web,prod;web\n\
                 ,10.0.0.2,,,,,\n\
                 Bad,10.0.0.3,99999,,,,\n\
                 Empty,,22,u,,,\n";
        let r = parse(t);
        assert_eq!(r.hosts.len(), 3);
        let w = &r.hosts[0];
        assert_eq!((w.alias.as_str(), w.address.as_str(), w.port), ("Web", "10.0.0.1", Some(2222)));
        assert_eq!(w.group.as_deref(), Some("Prod/Web"));
        assert_eq!(w.tags, vec!["prod", "web"]);
        assert_eq!(r.hosts[1].alias, "10.0.0.2");
        assert_eq!(r.hosts[2].port, None);
        assert!(r.warnings.iter().any(|w| w.message.contains("password")));
        assert!(r.warnings.iter().any(|w| w.message.contains("port tidak valid")));
        assert!(r.warnings.iter().any(|w| w.line == 5));
        assert!(!format!("{r:?}").contains("hunter2"));
    }
}
