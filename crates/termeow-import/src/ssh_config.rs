//! OpenSSH `ssh_config` (ssh_config(5)). Mendukung Host (pola tunggal dan
//! banyak alias), HostName, Port, User, IdentityFile, ProxyJump,
//! ServerAliveInterval, SetEnv. Blok `Host *` / pola wildcard menjadi default
//! untuk host lain (seperti OpenSSH: nilai pertama yang ditemukan menang).
//! `Match` dan `Include` tidak dievaluasi (dilaporkan sebagai peringatan).

use crate::{ImportResult, ImportedHost};

#[derive(Default, Clone)]
struct Block {
    patterns: Vec<String>,
    line: usize,
    opts: Vec<(String, String, usize)>,
}

fn is_wildcard(p: &str) -> bool {
    p.contains('*') || p.contains('?') || p.starts_with('!')
}

/// Pencocokan pola ssh_config (`*`, `?`, negasi `!`).
pub fn pattern_matches(patterns: &[String], name: &str) -> bool {
    let mut ok = false;
    for p in patterns {
        if let Some(neg) = p.strip_prefix('!') {
            if glob(neg, name) {
                return false;
            }
        } else if glob(p, name) {
            ok = true;
        }
    }
    ok
}

fn glob(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.to_lowercase().chars().collect(), s.to_lowercase().chars().collect());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Pisah kata dengan dukungan tanda kutip ganda.
fn split_args(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut q = false;
    for c in s.chars() {
        match c {
            '"' => q = !q,
            c if c.is_whitespace() && !q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn parse(text: &str) -> ImportResult {
    let mut res = ImportResult::default();
    let mut blocks: Vec<Block> = vec![Block { patterns: vec!["*".into()], ..Default::default() }];
    let mut skip_match = false;
    for (i, raw) in text.lines().enumerate() {
        let ln = i + 1;
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // "Key value" atau "Key=value"
        let (key, val) = match line.find(|c: char| c.is_whitespace() || c == '=') {
            Some(idx) => (&line[..idx], line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim()),
            None => (line, ""),
        };
        let key = key.to_ascii_lowercase();
        match key.as_str() {
            "host" => {
                skip_match = false;
                blocks.push(Block { patterns: split_args(val), line: ln, opts: vec![] });
            }
            "match" => {
                skip_match = true;
                res.warn(ln, "blok Match dilewati (tidak dievaluasi)");
            }
            "include" => res.warn(ln, format!("Include {val} tidak diikuti; impor file itu terpisah")),
            _ if skip_match => {}
            _ => blocks.last_mut().unwrap().opts.push((key, val.to_string(), ln)),
        }
    }

    for b in blocks.iter().filter(|b| b.line > 0) {
        for alias in b.patterns.iter().filter(|p| !is_wildcard(p)) {
            let mut h = ImportedHost { alias: alias.clone(), ..Default::default() };
            // OpenSSH: untuk tiap opsi, nilai pertama dari blok yang cocok (urutan file) menang.
            let matching: Vec<&Block> = blocks.iter().filter(|x| pattern_matches(&x.patterns, alias)).collect();
            let mut set = std::collections::HashSet::new();
            for blk in &matching {
                for (k, v, ln) in &blk.opts {
                    if k == "setenv" {
                        for kv in split_args(v) {
                            if let Some((ek, ev)) = kv.split_once('=') {
                                if !h.env.iter().any(|(x, _)| x == ek) {
                                    h.env.push((ek.into(), ev.into()));
                                }
                            }
                        }
                        continue;
                    }
                    if !set.insert(k.clone()) {
                        continue;
                    }
                    match k.as_str() {
                        "hostname" => h.address = v.replace("%h", alias),
                        "port" => match v.parse::<u16>() {
                            Ok(p) if p > 0 => h.port = Some(p),
                            _ => res.warn(*ln, format!("Port tidak valid: {v}")),
                        },
                        "user" => h.username = Some(v.clone()),
                        "identityfile" => h.identity_file = Some(v.trim_matches('"').to_string()),
                        "proxyjump" => {
                            if !v.eq_ignore_ascii_case("none") {
                                h.jump = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                            }
                        }
                        "serveraliveinterval" => h.keepalive_secs = v.parse().ok(),
                        "proxycommand" => {
                            res.warn(*ln, format!("{alias}: ProxyCommand tidak didukung; pakai ProxyJump"))
                        }
                        _ => {}
                    }
                }
            }
            if h.address.is_empty() {
                h.address = alias.clone();
            }
            res.hosts.push(h);
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"
# komentar
Host bastion
    HostName 203.0.113.10
    User ops
    Port 2200
    IdentityFile "~/.ssh/id ed25519"

Host web db
    HostName %h.internal.lan
    ProxyJump bastion
    SetEnv LANG=id_ID.UTF-8

Host db
    Port 5432x

Host *.lan !secret.lan
    User lanuser

Match host foo
    User should-be-ignored

Host plain.lan
Host=eq
  HostName=10.0.0.9

Host *
    User default-user
    ServerAliveInterval 60
    SetEnv TZ=Asia/Jakarta
"#;

    fn find<'a>(r: &'a ImportResult, a: &str) -> &'a ImportedHost {
        r.hosts.iter().find(|h| h.alias == a).unwrap_or_else(|| panic!("{a} tidak ada"))
    }

    #[test]
    fn parses_blocks_defaults_and_jump() {
        let r = parse(CFG);
        let aliases: Vec<_> = r.hosts.iter().map(|h| h.alias.as_str()).collect();
        assert_eq!(aliases, ["bastion", "web", "db", "db", "plain.lan", "eq"]);
        let b = find(&r, "bastion");
        assert_eq!((b.address.as_str(), b.port, b.username.as_deref()), ("203.0.113.10", Some(2200), Some("ops")));
        assert_eq!(b.identity_file.as_deref(), Some("~/.ssh/id ed25519"));
        assert_eq!(b.keepalive_secs, Some(60));
        let w = find(&r, "web");
        assert_eq!(w.address, "web.internal.lan");
        assert_eq!(w.jump, vec!["bastion"]);
        assert_eq!(w.username.as_deref(), Some("default-user"), "default dari Host * di akhir");
        assert_eq!(w.env, vec![("LANG".into(), "id_ID.UTF-8".into()), ("TZ".into(), "Asia/Jakarta".into())]);
        let p = find(&r, "plain.lan");
        assert_eq!(p.address, "plain.lan");
        assert_eq!(p.username.as_deref(), Some("lanuser"), "*.lan lebih dulu dari Host *");
        assert_eq!(find(&r, "eq").address, "10.0.0.9");
        assert!(r.warnings.iter().any(|w| w.message.contains("Port tidak valid")));
        assert!(r.warnings.iter().any(|w| w.message.contains("Match")));
        assert!(r.hosts.iter().all(|h| h.username.as_deref() != Some("should-be-ignored")));
    }

    #[test]
    fn first_value_wins_like_openssh() {
        // Host * di awal menimpa nilai spesifik (perilaku OpenSSH yang sama)
        let r = parse(
            "Host *
 User a
Host x
 User b
 Port 2
",
        );
        assert_eq!(r.hosts[0].username.as_deref(), Some("a"));
        assert_eq!(r.hosts[0].port, Some(2));
    }

    #[test]
    fn glob_and_negation() {
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(pattern_matches(&p(&["*.lan"]), "a.lan"));
        assert!(!pattern_matches(&p(&["*.lan", "!secret.lan"]), "secret.lan"));
        assert!(pattern_matches(&p(&["web?"]), "web1"));
        assert!(!pattern_matches(&p(&["web?"]), "web12"));
        assert!(pattern_matches(&p(&["*"]), "anything"));
    }
}
