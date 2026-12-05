//! Resolver pewarisan: host -> group -> parent group -> ... -> default aplikasi.

use crate::{Group, Host, HostDefaults, Identity, Protocol, Result, SshKey, VaultError};
use std::collections::{HashMap, HashSet};
use termeow_crypto::SecretString;

#[derive(Debug, Clone)]
pub struct ResolvedHost {
    pub host_id: String,
    pub alias: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub keepalive_secs: Option<u32>,
    pub password: Option<SecretString>,
    /// (label, private key PEM, passphrase)
    pub key: Option<(String, SecretString, Option<SecretString>)>,
    pub local_shell: Option<String>,
    pub env: Vec<(String, String)>,
    /// Jump host (id host) berurutan; di-resolve lagi menjadi rantai oleh [`resolve_chain`].
    pub jump_host_ids: Vec<String>,
}

pub const DEFAULT_PORT: u16 = 22;

/// Gabungkan defaults dari rantai group (terdekat menang). Aman terhadap siklus.
pub fn inherited_defaults(group_id: Option<&str>, groups: &HashMap<String, Group>) -> HostDefaults {
    let mut out = HostDefaults::default();
    let mut seen = HashSet::new();
    let mut cur = group_id.map(str::to_owned);
    while let Some(gid) = cur {
        if !seen.insert(gid.clone()) {
            break;
        }
        let Some(g) = groups.get(&gid) else { break };
        let d = &g.defaults;
        out.username = out.username.or_else(|| d.username.clone().filter(|s| !s.is_empty()));
        out.port = out.port.or(d.port);
        out.identity_id = out.identity_id.or_else(|| d.identity_id.clone());
        out.keepalive_secs = out.keepalive_secs.or(d.keepalive_secs);
        if out.jump_host_ids.is_empty() {
            out.jump_host_ids = d.jump_host_ids.clone();
        }
        for (k, v) in &d.env {
            if !out.env.iter().any(|(ek, _)| ek == k) {
                out.env.push((k.clone(), v.clone()));
            }
        }
        cur = g.parent_id.clone();
    }
    out
}

pub fn resolve_host(
    host: &Host,
    groups: &HashMap<String, Group>,
    identities: &HashMap<String, Identity>,
    keys: &HashMap<String, SshKey>,
) -> Result<ResolvedHost> {
    let inh = inherited_defaults(host.group_id.as_deref(), groups);
    let identity_id = host.identity_id.clone().or(inh.identity_id);
    let identity = match identity_id {
        Some(id) => Some(identities.get(&id).ok_or_else(|| VaultError::EntityNotFound(format!("identity {id}")))?),
        None => None,
    };
    let username = host
        .username
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| identity.map(|i| i.username.clone()).filter(|s| !s.is_empty()))
        .or(inh.username)
        .unwrap_or_default();
    let password = host.password.clone().or_else(|| identity.and_then(|i| i.password.clone()));
    let key_id = host.key_id.clone().or_else(|| identity.and_then(|i| i.key_id.clone()));
    let key = match key_id {
        Some(id) => {
            let k = keys.get(&id).ok_or_else(|| VaultError::EntityNotFound(format!("key {id}")))?;
            k.private_key.clone().map(|pk| (k.label.clone(), pk, k.passphrase.clone()))
        }
        None => None,
    };
    if host.protocol == Protocol::Ssh && host.address.trim().is_empty() {
        return Err(VaultError::Invalid("address kosong".into()));
    }
    Ok(ResolvedHost {
        host_id: host.id.clone(),
        alias: host.alias.clone(),
        protocol: host.protocol,
        address: host.address.trim().to_owned(),
        port: host.port.or(inh.port).unwrap_or(DEFAULT_PORT),
        username,
        keepalive_secs: host.keepalive_secs.or(inh.keepalive_secs),
        password,
        key,
        local_shell: host.local_shell.clone(),
        env: merge_env(&host.env, &inh.env),
        jump_host_ids: if host.jump_host_ids.is_empty() { inh.jump_host_ids } else { host.jump_host_ids.clone() },
    })
}

/// Env host menimpa env grup dengan nama yang sama; nama kosong dibuang.
fn merge_env(host: &[(String, String)], inherited: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> =
        host.iter().filter(|(k, _)| !k.trim().is_empty()).map(|(k, v)| (k.trim().to_owned(), v.clone())).collect();
    for (k, v) in inherited {
        if !k.trim().is_empty() && !out.iter().any(|(ok, _)| ok == k.trim()) {
            out.push((k.trim().to_owned(), v.clone()));
        }
    }
    out
}

pub const MAX_JUMP_HOPS: usize = 5;

/// Resolve target + rantai jump host-nya. Jump host milik jump host tidak
/// diikuti (rantai datar didefinisikan di host target). Menolak siklus, host
/// lokal, dan lebih dari 5 hop.
pub fn resolve_chain(
    host: &Host,
    hosts: &HashMap<String, Host>,
    groups: &HashMap<String, Group>,
    identities: &HashMap<String, Identity>,
    keys: &HashMap<String, SshKey>,
) -> Result<(ResolvedHost, Vec<ResolvedHost>)> {
    let target = resolve_host(host, groups, identities, keys)?;
    if target.jump_host_ids.len() > MAX_JUMP_HOPS {
        return Err(VaultError::Invalid(format!("jump host maksimal {MAX_JUMP_HOPS} hop")));
    }
    let mut seen = HashSet::from([host.id.clone()]);
    let mut hops = vec![];
    for id in &target.jump_host_ids {
        if !seen.insert(id.clone()) {
            return Err(VaultError::Invalid("rantai jump host berulang (siklus)".into()));
        }
        let h = hosts.get(id).ok_or_else(|| VaultError::EntityNotFound(format!("jump host {id}")))?;
        if h.protocol != Protocol::Ssh {
            return Err(VaultError::Invalid(format!("jump host {} bukan host SSH", h.alias)));
        }
        let r = resolve_host(h, groups, identities, keys)?;
        if r.username.is_empty() {
            return Err(VaultError::Invalid(format!("username jump host {} belum diisi", h.alias)));
        }
        hops.push(r);
    }
    Ok((target, hops))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(id: &str, parent: Option<&str>, d: HostDefaults) -> (String, Group) {
        (
            id.into(),
            Group { id: id.into(), parent_id: parent.map(Into::into), name: id.into(), color: None, defaults: d },
        )
    }

    #[test]
    fn nearest_group_wins_and_host_overrides() {
        let groups: HashMap<_, _> = [
            g(
                "root",
                None,
                HostDefaults {
                    username: Some("rootuser".into()),
                    port: Some(2200),
                    keepalive_secs: Some(30),
                    ..Default::default()
                },
            ),
            g("child", Some("root"), HostDefaults { username: Some("childuser".into()), ..Default::default() }),
        ]
        .into();
        let mut h = Host {
            id: "h".into(),
            alias: "web".into(),
            address: " 10.0.0.1 ".into(),
            group_id: Some("child".into()),
            ..Default::default()
        };
        let r = resolve_host(&h, &groups, &HashMap::new(), &HashMap::new()).unwrap();
        assert_eq!((r.username.as_str(), r.port, r.keepalive_secs), ("childuser", 2200, Some(30)));
        assert_eq!(r.address, "10.0.0.1");
        h.port = Some(22);
        h.username = Some("me".into());
        let r = resolve_host(&h, &groups, &HashMap::new(), &HashMap::new()).unwrap();
        assert_eq!((r.username.as_str(), r.port), ("me", 22));
        h.group_id = None;
        h.port = None;
        let r = resolve_host(&h, &groups, &HashMap::new(), &HashMap::new()).unwrap();
        assert_eq!(r.port, DEFAULT_PORT);
    }

    #[test]
    fn identity_from_group_supplies_credentials() {
        let groups: HashMap<_, _> =
            [g("ops", None, HostDefaults { identity_id: Some("id1".into()), ..Default::default() })].into();
        let ids: HashMap<_, _> = [(
            "id1".to_string(),
            Identity {
                id: "id1".into(),
                label: "ops".into(),
                username: "deploy".into(),
                password: Some("pw".into()),
                key_id: Some("k1".into()),
            },
        )]
        .into();
        let keys: HashMap<_, _> = [(
            "k1".to_string(),
            SshKey { id: "k1".into(), label: "laptop".into(), private_key: Some("PEM".into()), ..Default::default() },
        )]
        .into();
        let h = Host { id: "h".into(), address: "x".into(), group_id: Some("ops".into()), ..Default::default() };
        let r = resolve_host(&h, &groups, &ids, &keys).unwrap();
        assert_eq!(r.username, "deploy");
        assert_eq!(r.password.unwrap().expose(), "pw");
        assert_eq!(r.key.unwrap().1.expose(), "PEM");
    }

    fn hosts(list: &[Host]) -> HashMap<String, Host> {
        list.iter().map(|h| (h.id.clone(), h.clone())).collect()
    }

    fn sh(id: &str, jump: &[&str]) -> Host {
        Host {
            id: id.into(),
            alias: id.into(),
            address: format!("{id}.lan"),
            username: Some("u".into()),
            jump_host_ids: jump.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn jump_chain_resolves_in_order_and_inherits_from_group() {
        let (b1, b2) = (sh("b1", &[]), sh("b2", &[]));
        let mut t = sh("t", &["b1", "b2"]);
        t.env = vec![("LANG".into(), "id".into())];
        let all = hosts(&[b1, b2, t.clone()]);
        let (e, ei, ek) = (HashMap::new(), HashMap::new(), HashMap::new());
        let (target, hops) = resolve_chain(&t, &all, &e, &ei, &ek).unwrap();
        assert_eq!(hops.iter().map(|h| h.address.as_str()).collect::<Vec<_>>(), ["b1.lan", "b2.lan"]);
        assert_eq!(target.env, vec![("LANG".to_string(), "id".to_string())]);

        // dari grup + env digabung (host menang)
        let groups: HashMap<String, Group> = [g(
            "g",
            None,
            HostDefaults {
                jump_host_ids: vec!["b1".into()],
                env: vec![("LANG".into(), "en".into()), ("TZ".into(), "Asia/Jakarta".into())],
                ..Default::default()
            },
        )]
        .into();
        let mut t2 = sh("t2", &[]);
        t2.group_id = Some("g".into());
        t2.env = vec![("LANG".into(), "id".into())];
        let (target, hops) = resolve_chain(&t2, &all, &groups, &ei, &ek).unwrap();
        assert_eq!(hops.len(), 1);
        assert_eq!(target.env, vec![("LANG".into(), "id".into()), ("TZ".into(), "Asia/Jakarta".into())]);
    }

    #[test]
    fn jump_chain_rejects_cycles_missing_and_too_long() {
        let (e, ei, ek) = (HashMap::new(), HashMap::new(), HashMap::new());
        let t = sh("t", &["t"]);
        assert!(resolve_chain(&t, &hosts(std::slice::from_ref(&t)), &e, &ei, &ek).is_err());
        let t = sh("t", &["b", "b"]);
        assert!(resolve_chain(&t, &hosts(&[sh("b", &[]), t.clone()]), &e, &ei, &ek).is_err());
        let t = sh("t", &["x"]);
        assert!(resolve_chain(&t, &hosts(std::slice::from_ref(&t)), &e, &ei, &ek).is_err());
        let many: Vec<Host> = (0..6).map(|i| sh(&format!("b{i}"), &[])).collect();
        let ids: Vec<String> = many.iter().map(|h| h.id.clone()).collect();
        let t = sh("t", &ids.iter().map(String::as_str).collect::<Vec<_>>());
        let mut all = many.clone();
        all.push(t.clone());
        assert!(resolve_chain(&t, &hosts(&all), &e, &ei, &ek).is_err());
        let mut local = sh("l", &[]);
        local.protocol = Protocol::Local;
        let t = sh("t", &["l"]);
        assert!(resolve_chain(&t, &hosts(&[local, t.clone()]), &e, &ei, &ek).is_err());
    }

    #[test]
    fn group_cycle_does_not_hang() {
        let groups: HashMap<_, _> = [
            g("a", Some("b"), HostDefaults { port: Some(1), ..Default::default() }),
            g("b", Some("a"), HostDefaults::default()),
        ]
        .into();
        assert_eq!(inherited_defaults(Some("a"), &groups).port, Some(1));
    }

    #[test]
    fn missing_identity_is_error() {
        let h = Host { id: "h".into(), address: "x".into(), identity_id: Some("nope".into()), ..Default::default() };
        assert!(resolve_host(&h, &HashMap::new(), &HashMap::new(), &HashMap::new()).is_err());
    }
}
