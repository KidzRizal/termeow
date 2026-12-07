// Dashboard host (gaya kartu ala Termius): grid/list host + grup di area utama.
import { useMemo, useState } from "react";
import { api, errMsg, type Group, type Host } from "../api";
import { useStore } from "../store";
import { bestScore } from "../lib/fuzzy";
import { t } from "../lib/i18n";
import { GroupForm, HostForm, groupPath } from "./HostForm";
import { ImportDialog } from "./M2Panels";
import { Icon } from "./ui";

const PALETTE = ["#e95420", "#c77c02", "#7c4dcc", "#1f7fb8", "#2e8b57", "#c2378f", "#d0384f", "#1a8f99"];
function colorOf(h: Host): string {
  if (h.color) return h.color;
  let x = 0;
  for (const c of h.alias) x = (x * 31 + c.charCodeAt(0)) >>> 0;
  return PALETTE[x % PALETTE.length];
}
function initials(alias: string): string {
  const w = alias.replace(/[^\p{L}\p{N}\s]/gu, " ").split(/\s+/).filter((x) => x && /\p{L}/u.test(x[0]));
  return (w.length > 1 ? w[0][0] + w[1][0] : (w[0] ?? "").slice(0, 2)).toUpperCase();
}
const QUICK_RE = /^(ssh\s+)?([^\s@]+@[^\s@]+)$/;

export function Dashboard({ onConnect, onSftp, onLocal, onQuick }: { onConnect: (h: Host) => void; onSftp: (h: Host) => void; onLocal: () => void; onQuick: (spec: string) => void }) {
  const { data, refresh, notify } = useStore();
  const [q, setQ] = useState("");
  const [groupId, setGroupId] = useState<string | null>(null);
  const [mode, setMode] = useState<"grid" | "list">(() => (localStorage.getItem("termeow.dash.mode") as "grid" | "list") || "grid");
  const [tag, setTag] = useState<string | null>(null);
  const [edit, setEdit] = useState<{ host?: Host; groupId?: string | null } | null>(null);
  const [editGroup, setEditGroup] = useState<{ group?: Group; parentId?: string | null } | null>(null);
  const [importing, setImporting] = useState(false);
  const tagName = useMemo(() => new Map(data.tags.map((x) => [x.id, x.name])), [data.tags]);
  const groupIds = useMemo(() => new Set(data.groups.map((g) => g.id)), [data.groups]);

  const quickSpec = q.trim().match(QUICK_RE)?.[2] ?? null;
  const searching = q.trim().length > 0 && !quickSpec;

  // host di grup ini + semua subgrup (untuk hitungan kartu grup)
  const descendants = (gid: string): Set<string> => {
    const out = new Set([gid]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const g of data.groups) if (g.parent_id && out.has(g.parent_id) && !out.has(g.id)) { out.add(g.id); grew = true; }
    }
    return out;
  };
  const countIn = (gid: string) => { const d = descendants(gid); return data.hosts.filter((h) => h.group_id && d.has(h.group_id)).length; };

  const subGroups = searching ? [] : data.groups
    .filter((g) => (groupId ? g.parent_id === groupId : !g.parent_id || !groupIds.has(g.parent_id)))
    .sort((a, b) => a.name.localeCompare(b.name));

  const hosts = useMemo(() => {
    let hs = data.hosts;
    if (tag) hs = hs.filter((h) => h.tag_ids.includes(tag));
    if (searching) {
      return hs
        .map((h) => ({ h, s: bestScore(q, [h.alias, h.address, h.username, groupPath(h.group_id, data.groups), ...h.tag_ids.map((id) => tagName.get(id))]) }))
        .filter((x) => x.s !== null)
        .sort((a, b) => b.s! - a.s!)
        .map((x) => x.h);
    }
    hs = groupId ? hs.filter((h) => h.group_id === groupId) : hs.filter((h) => !h.group_id || !groupIds.has(h.group_id));
    return [...hs].sort((a, b) => Number(b.pinned) - Number(a.pinned) || a.alias.localeCompare(b.alias));
  }, [data, q, searching, groupId, groupIds, tag, tagName]);

  const crumbs: Group[] = [];
  for (let g = data.groups.find((x) => x.id === groupId); g; g = data.groups.find((x) => x.id === g!.parent_id)) {
    if (crumbs.includes(g)) break;
    crumbs.unshift(g);
  }

  const submit = () => {
    if (quickSpec) { onQuick(quickSpec); setQ(""); }
    else if (hosts.length === 1) onConnect(hosts[0]);
  };
  const setViewMode = (m: "grid" | "list") => { setMode(m); localStorage.setItem("termeow.dash.mode", m); };
  const del = async (h: Host) => {
    if (!confirm(t("confirm_delete", { name: h.alias }))) return;
    try { await api.deleteHost(h.id); await refresh(); } catch (e) { notify(errMsg(e), "err"); }
  };
  const delGroup = async (g: Group) => {
    if (!confirm(t("confirm_delete", { name: g.name }))) return;
    try { await api.deleteGroup(g.id); if (groupId === g.id) setGroupId(g.parent_id); await refresh(); } catch (e) { notify(errMsg(e), "err"); }
  };
  const sub = (h: Host) =>
    h.protocol === "ssh"
      ? [h.protocol, h.username || null].filter(Boolean).join(", ")
      : h.local_shell ?? t("local_terminal");

  return (
    <div className="dash">
      <form className="dash-search" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <Icon name="search" />
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("dash_search_ph")} spellCheck={false} aria-label={t("dash_search_ph")} autoFocus />
        <button className="btn primary small" type="submit" disabled={!quickSpec && hosts.length !== 1}>{t("connect")}</button>
      </form>

      <div className="dash-toolbar">
        <button className="btn small" onClick={() => setEdit({ groupId })} data-testid="dash-new-host"><Icon name="plus" /> {t("new_host")}</button>
        <button className="btn small ghost" onClick={() => setEditGroup({ parentId: groupId })}><Icon name="folder" /> {t("new_group")}</button>
        <button className="btn small ghost" onClick={onLocal}><Icon name="terminal" /> {t("local_terminal")}</button>
        <button className="btn small ghost" onClick={() => setImporting(true)}><Icon name="import" /> {t("import_hosts")}</button>
        <span className="spacer" />
        {data.tags.length > 0 && (
          <select className="chip-select" value={tag ?? ""} onChange={(e) => setTag(e.target.value || null)} aria-label="tag">
            <option value="">{t("dash_all_tags")}</option>
            {data.tags.map((x) => <option key={x.id} value={x.id}>#{x.name}</option>)}
          </select>
        )}
        <button className={`icon-btn ${mode === "grid" ? "on" : ""}`} title={t("dash_grid")} onClick={() => setViewMode("grid")}><Icon name="grid" /></button>
        <button className={`icon-btn ${mode === "list" ? "on" : ""}`} title={t("dash_list")} onClick={() => setViewMode("list")}><Icon name="menu" /></button>
      </div>

      <div className="dash-body">
        {quickSpec && (
          <button className="dash-quick" onClick={submit}><Icon name="bolt" /> {t("quick_connect")}: <code>{quickSpec}</code> <span className="dim small">Enter</span></button>
        )}

        {!searching && groupId && (
          <div className="dash-crumbs">
            <button className={`crumb ${groupId ? "" : "on"}`} onClick={() => setGroupId(null)}>{t("hosts")}</button>
            {crumbs.map((g) => (<span key={g.id}><span className="dim"> / </span><button className={`crumb ${g.id === groupId ? "on" : ""}`} onClick={() => setGroupId(g.id)}>{g.name}</button></span>))}
          </div>
        )}

        {subGroups.length > 0 && (
          <>
            <h3 className="dash-h">{t("dash_groups")}</h3>
            <div className={mode === "grid" ? "dash-grid" : "dash-list"}>
              {subGroups.map((g) => (
                <div key={g.id} className="dash-card" tabIndex={0} onClick={() => setGroupId(g.id)} onKeyDown={(e) => e.key === "Enter" && setGroupId(g.id)}>
                  <span className="dash-ico group" style={g.color ? { background: g.color } : undefined}><Icon name="folder" /></span>
                  <div className="dash-text">
                    <div className="dash-name">{g.name}</div>
                    <div className="dash-sub dim">{t("dash_n_hosts", { n: countIn(g.id) })}</div>
                  </div>
                  <div className="dash-actions" onClick={(e) => e.stopPropagation()}>
                    <button className="icon-btn" title={t("edit")} onClick={() => setEditGroup({ group: g })}><Icon name="edit" /></button>
                    <button className="icon-btn" title={t("delete")} onClick={() => delGroup(g)}><Icon name="trash" /></button>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}

        <h3 className="dash-h">{searching ? t("dash_results", { n: hosts.length }) : t("hosts")}</h3>
        {hosts.length === 0 ? (
          <p className="empty dim">{searching ? t("dash_no_match") : data.hosts.length === 0 ? t("empty_hosts") : t("dash_empty_group")}</p>
        ) : (
          <div className={mode === "grid" ? "dash-grid" : "dash-list"}>
            {hosts.map((h) => (
              <div key={h.id} className="dash-card" tabIndex={0} title={h.protocol === "ssh" ? `${h.username ? h.username + "@" : ""}${h.address}${h.port ? ":" + h.port : ""}` : undefined}
                onDoubleClick={() => onConnect(h)} onKeyDown={(e) => e.key === "Enter" && onConnect(h)} data-testid="dash-host">
                <span className="dash-ico" style={{ background: colorOf(h) }}>{h.protocol === "local" ? ">_" : initials(h.alias) || <Icon name="hosts" />}</span>
                <div className="dash-text">
                  <div className="dash-name">{h.pinned && <Icon name="pin" />}{h.alias}</div>
                  <div className="dash-sub dim">
                    {sub(h)}
                    {mode === "list" && h.protocol === "ssh" && <span className="mono"> · {h.address}{h.port ? ":" + h.port : ""}</span>}
                    {searching && h.group_id && <span> · {groupPath(h.group_id, data.groups)}</span>}
                    {h.tag_ids.map((id) => tagName.get(id) && <span key={id} className="tag">#{tagName.get(id)}</span>)}
                  </div>
                </div>
                <div className="dash-actions" onDoubleClick={(e) => e.stopPropagation()}>
                  <button className="icon-btn" title={t("connect")} onClick={() => onConnect(h)}><Icon name="bolt" /></button>
                  {h.protocol === "ssh" && <button className="icon-btn" title={t("open_sftp")} onClick={() => onSftp(h)}><Icon name="folder" /></button>}
                  <button className="icon-btn" title={t("edit")} onClick={() => setEdit({ host: h })}><Icon name="edit" /></button>
                  <button className="icon-btn" title={t("delete")} onClick={() => del(h)}><Icon name="trash" /></button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {edit && <HostForm host={edit.host} groupId={edit.groupId} onClose={() => setEdit(null)} />}
      {editGroup && <GroupForm group={editGroup.group} parentId={editGroup.parentId} onClose={() => setEditGroup(null)} />}
      {importing && <ImportDialog onClose={() => setImporting(false)} />}
    </div>
  );
}
