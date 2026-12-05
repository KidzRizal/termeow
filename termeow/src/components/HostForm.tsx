import { useMemo, useState } from "react";
import { api, CHARSETS, errMsg, type Group, type Host, type HostInput } from "../api";
import { useStore } from "../store";
import { t } from "../lib/i18n";
import { Field, Modal, PasswordInput } from "./ui";
import { PasswordGate } from "./Panels";

/** Nilai warisan grup (untuk placeholder). */
export function inheritedFor(groupId: string | null, groups: Group[]) {
  const map = new Map(groups.map((g) => [g.id, g]));
  const out: { username?: string; port?: number; identity_id?: string } = {};
  const seen = new Set<string>();
  let cur = groupId;
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const g = map.get(cur);
    if (!g) break;
    out.username ??= g.defaults.username ?? undefined;
    out.port ??= g.defaults.port ?? undefined;
    out.identity_id ??= g.defaults.identity_id ?? undefined;
    cur = g.parent_id;
  }
  return out;
}

export function groupPath(id: string | null, groups: Group[]): string {
  const map = new Map(groups.map((g) => [g.id, g]));
  const parts: string[] = [];
  const seen = new Set<string>();
  let cur = id;
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const g = map.get(cur);
    if (!g) break;
    parts.unshift(g.name);
    cur = g.parent_id;
  }
  return parts.join(" / ");
}

/** "NAMA=nilai" per baris -> pasangan; baris tanpa "=" atau nama kosong dibuang. */
export function parseEnv(text: string): [string, string][] {
  const out: [string, string][] = [];
  for (const line of text.split(/\r?\n/)) {
    const i = line.indexOf("=");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim();
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) out.push([k, line.slice(i + 1)]);
  }
  return out;
}

const blank = (groupId: string | null): HostInput => ({
  id: "", group_id: groupId, alias: "", address: "", protocol: "ssh", port: null, username: null,
  identity_id: null, key_id: null, keepalive_secs: null, tag_ids: [], color: null, notes: null, pinned: false, local_shell: null,
  password: null, jump_host_ids: [], env: [], charset: null,
});

export function HostForm({ host, groupId, onClose }: { host?: Host; groupId?: string | null; onClose: () => void }) {
  const { data, refresh, notify } = useStore();
  const [f, setF] = useState<HostInput>(() => (host ? { ...host, password: null } : blank(groupId ?? null)));
  const [pw, setPw] = useState("");
  const [clearPw, setClearPw] = useState(false);
  const [askCopy, setAskCopy] = useState(false);
  const [newTag, setNewTag] = useState("");
  const [envText, setEnvText] = useState(() => (host?.env ?? []).map(([k, v]) => `${k}=${v}`).join("\n"));
  const [err, setErr] = useState("");
  const inh = useMemo(() => inheritedFor(f.group_id, data.groups), [f.group_id, data.groups]);
  const set = <K extends keyof HostInput>(k: K, v: HostInput[K]) => setF({ ...f, [k]: v });
  const idLabel = (id?: string) => data.identities.find((i) => i.id === id)?.label;

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    try {
      const tagIds = [...f.tag_ids];
      if (newTag.trim()) {
        const existing = data.tags.find((x) => x.name.toLowerCase() === newTag.trim().toLowerCase());
        tagIds.push(existing ? existing.id : await api.saveTag({ id: "", name: newTag.trim() }));
      }
      const env = parseEnv(envText);
      await api.saveHost({ ...f, env, tag_ids: [...new Set(tagIds)], password: clearPw ? "" : pw ? pw : null });
      await refresh();
      notify(t("saved"));
      onClose();
    } catch (e) {
      setErr(errMsg(e));
    }
  };

  return (
    <Modal title={host ? `${t("edit")}: ${host.alias}` : t("new_host")} onClose={onClose} wide>
      <form onSubmit={save} className="grid-form">
        <Field label={t("alias")}><input autoFocus required value={f.alias} onChange={(e) => set("alias", e.target.value)} /></Field>
        <Field label={t("protocol")}>
          <select value={f.protocol} onChange={(e) => set("protocol", e.target.value as HostInput["protocol"])}>
            <option value="ssh">SSH</option>
            <option value="local">{t("local_terminal")}</option>
          </select>
        </Field>
        {f.protocol === "ssh" ? (
          <>
            <Field label={t("address")}><input required value={f.address} onChange={(e) => set("address", e.target.value)} placeholder="server.example.com" spellCheck={false} /></Field>
            <Field label={t("port")} hint={inh.port ? `${t("inherited")}: ${inh.port}` : undefined}>
              <input type="number" min={1} max={65535} value={f.port ?? ""} placeholder={String(inh.port ?? 22)} onChange={(e) => set("port", e.target.value ? Number(e.target.value) : null)} />
            </Field>
            <Field label={t("username")} hint={inh.username ? `${t("inherited")}: ${inh.username}` : undefined}>
              <input value={f.username ?? ""} placeholder={inh.username ?? (idLabel(f.identity_id ?? inh.identity_id) ? `(${idLabel(f.identity_id ?? inh.identity_id)})` : "root")} onChange={(e) => set("username", e.target.value || null)} spellCheck={false} />
            </Field>
            <Field label={t("password")} hint={host?.has_password && !clearPw ? t("password_saved") : undefined}>
              <PasswordInput value={pw} onChange={(e) => { setPw(e.target.value); setClearPw(false); }} placeholder={host?.has_password && !clearPw ? "••••••••" : ""} />
            </Field>
            {host?.has_password && (
              <div className="row span2 tight">
                <label className="check"><input type="checkbox" checked={clearPw} onChange={(e) => setClearPw(e.target.checked)} /> {t("remove_password")}</label>
                <span className="spacer" />
                <button type="button" className="btn small ghost" onClick={() => setAskCopy(true)}>⧉ {t("copy_password")}</button>
              </div>
            )}
            <Field label={t("identity")} hint={inh.identity_id ? `${t("inherited")}: ${idLabel(inh.identity_id) ?? "?"}` : undefined}>
              <select value={f.identity_id ?? ""} onChange={(e) => set("identity_id", e.target.value || null)}>
                <option value="">{t("none")}</option>
                {data.identities.map((i) => <option key={i.id} value={i.id}>{i.label} ({i.username})</option>)}
              </select>
            </Field>
            <Field label={t("key")}>
              <select value={f.key_id ?? ""} onChange={(e) => set("key_id", e.target.value || null)}>
                <option value="">{t("none")}</option>
                {data.keys.map((k) => <option key={k.id} value={k.id}>{k.label} ({k.key_type})</option>)}
              </select>
            </Field>
            <Field label={t("keepalive")}>
              <input type="number" min={0} max={3600} value={f.keepalive_secs ?? ""} placeholder="30" onChange={(e) => set("keepalive_secs", e.target.value ? Number(e.target.value) : null)} />
            </Field>
            <div className="field span2">
              <span className="field-label">{t("jump_hosts")} <span className="dim tiny">{t("jump_hint")}</span></span>
              <div className="chips" data-testid="jump-hosts">
                {f.jump_host_ids.map((id, idx) => (
                  <span key={id} className="chip on">
                    {idx + 1}. {data.hosts.find((x) => x.id === id)?.alias ?? "?"}
                    <button type="button" className="chip-x" aria-label={t("delete")} onClick={() => set("jump_host_ids", f.jump_host_ids.filter((x) => x !== id))}>✕</button>
                  </span>
                ))}
                {f.jump_host_ids.length < 5 && (
                  <select className="chip-select" value="" onChange={(e) => e.target.value && set("jump_host_ids", [...f.jump_host_ids, e.target.value])} aria-label={t("add_hop")}>
                    <option value="">{t("add_hop")}</option>
                    {data.hosts
                      .filter((x) => x.protocol === "ssh" && x.id !== f.id && !f.jump_host_ids.includes(x.id))
                      .map((x) => <option key={x.id} value={x.id}>{x.alias}</option>)}
                  </select>
                )}
              </div>
            </div>
            <Field label={t("env_vars")} hint={t("env_hint")}>
              <textarea rows={2} spellCheck={false} value={envText} onChange={(e) => setEnvText(e.target.value)} placeholder="LANG=id_ID.UTF-8" />
            </Field>
            <Field label={t("charset")} hint={t("charset_hint")}>
              <select value={f.charset ?? "utf-8"} onChange={(e) => set("charset", e.target.value === "utf-8" ? null : e.target.value)} data-testid="charset">
                {CHARSETS.map((c) => <option key={c} value={c}>{c.toUpperCase()}</option>)}
              </select>
            </Field>
          </>
        ) : (
          <Field label={t("local_shell")}>
            <input value={f.local_shell ?? ""} placeholder="pwsh.exe / cmd.exe / wsl.exe / C:\\Program Files\\Git\\bin\\bash.exe" onChange={(e) => set("local_shell", e.target.value || null)} spellCheck={false} />
          </Field>
        )}
        <Field label={t("group")}>
          <select value={f.group_id ?? ""} onChange={(e) => set("group_id", e.target.value || null)}>
            <option value="">{t("no_group")}</option>
            {data.groups
              .map((g) => ({ g, path: groupPath(g.id, data.groups) }))
              .sort((a, b) => a.path.localeCompare(b.path))
              .map(({ g, path }) => <option key={g.id} value={g.id}>{path}</option>)}
          </select>
        </Field>
        <div className="field span2">
          <span className="field-label">{t("tags")}</span>
          <div className="chips">
            {data.tags.map((tg) => (
              <button type="button" key={tg.id} className={`chip ${f.tag_ids.includes(tg.id) ? "on" : ""}`}
                onClick={() => set("tag_ids", f.tag_ids.includes(tg.id) ? f.tag_ids.filter((x) => x !== tg.id) : [...f.tag_ids, tg.id])}>
                #{tg.name}
              </button>
            ))}
            <input className="chip-input" value={newTag} onChange={(e) => setNewTag(e.target.value)} placeholder="+ tag" />
          </div>
        </div>
        <Field label={t("notes")}><textarea className="span2" rows={2} value={f.notes ?? ""} onChange={(e) => set("notes", e.target.value || null)} /></Field>
        <label className="check"><input type="checkbox" checked={f.pinned} onChange={(e) => set("pinned", e.target.checked)} /> {t("pinned")}</label>
        {err && <p className="error span2">{err}</p>}
        <div className="row span2">
          <button type="button" className="btn" onClick={onClose}>{t("cancel")}</button>
          <span className="spacer" />
          <button className="btn primary">{t("save")}</button>
        </div>
      </form>
      {askCopy && host && (
        <PasswordGate title={t("copy_password")} desc={t("copy_desc")} onClose={() => setAskCopy(false)}
          run={async (p) => { await api.secretCopy("host", host.id, p); notify(t("copied_60")); }} />
      )}
    </Modal>
  );
}

export function GroupForm({ group, parentId, onClose }: { group?: Group; parentId?: string | null; onClose: () => void }) {
  const { data, refresh, notify } = useStore();
  const [g, setG] = useState<Group>(() => group ?? { id: "", parent_id: parentId ?? null, name: "", color: null, defaults: {} });
  const [err, setErr] = useState("");
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.saveGroup(g);
      await refresh();
      notify(t("saved"));
      onClose();
    } catch (e) {
      setErr(errMsg(e));
    }
  };
  const d = g.defaults;
  return (
    <Modal title={group ? `${t("edit")}: ${group.name}` : t("new_group")} onClose={onClose}>
      <form onSubmit={save}>
        <Field label={t("name")}><input autoFocus required value={g.name} onChange={(e) => setG({ ...g, name: e.target.value })} /></Field>
        <Field label={t("parent_group")}>
          <select value={g.parent_id ?? ""} onChange={(e) => setG({ ...g, parent_id: e.target.value || null })}>
            <option value="">{t("no_group")}</option>
            {data.groups.filter((x) => x.id !== g.id).map((x) => <option key={x.id} value={x.id}>{groupPath(x.id, data.groups)}</option>)}
          </select>
        </Field>
        <h3 className="section-title">{t("group_defaults")}</h3>
        <div className="grid-form">
          <Field label={t("username")}><input value={d.username ?? ""} onChange={(e) => setG({ ...g, defaults: { ...d, username: e.target.value || null } })} /></Field>
          <Field label={t("port")}><input type="number" min={1} max={65535} value={d.port ?? ""} onChange={(e) => setG({ ...g, defaults: { ...d, port: e.target.value ? Number(e.target.value) : null } })} /></Field>
          <Field label={t("identity")}>
            <select value={d.identity_id ?? ""} onChange={(e) => setG({ ...g, defaults: { ...d, identity_id: e.target.value || null } })}>
              <option value="">{t("none")}</option>
              {data.identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
            </select>
          </Field>
          <Field label={t("keepalive")}><input type="number" min={0} value={d.keepalive_secs ?? ""} onChange={(e) => setG({ ...g, defaults: { ...d, keepalive_secs: e.target.value ? Number(e.target.value) : null } })} /></Field>
        </div>
        {err && <p className="error">{err}</p>}
        <div className="row">
          <button type="button" className="btn" onClick={onClose}>{t("cancel")}</button>
          <span className="spacer" />
          <button className="btn primary">{t("save")}</button>
        </div>
      </form>
    </Modal>
  );
}
