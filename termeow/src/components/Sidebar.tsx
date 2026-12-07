import { useMemo, useState } from "react";
import { api, errMsg, type Group, type Host } from "../api";
import { useStore, type View } from "../store";
import { bestScore } from "../lib/fuzzy";
import { t } from "../lib/i18n";
import { GroupForm, HostForm, groupPath } from "./HostForm";
import { Icon } from "./ui";
import { ImportDialog } from "./M2Panels";

export function NavRail({ onLock }: { onLock: () => void }) {
  const { view, setView, sidebarOpen } = useStore();
  const items: { v: View; icon: string; label: string }[] = [
    { v: "hosts", icon: "hosts", label: t("hosts") },
    { v: "snippets", icon: "snippet", label: t("snippets") },
    { v: "forwards", icon: "forward", label: t("port_forwarding") },
    { v: "keys", icon: "keys", label: t("keys") },
    { v: "known", icon: "shield", label: t("known_hosts") },
    { v: "settings", icon: "gear", label: t("settings") },
  ];
  return (
    <nav className="rail" aria-label="nav">
      <img className="rail-logo" src="/icon.png" alt="Termeow" width={30} height={30} />
      {items.map((i) => (
        <button key={i.v} className={`rail-btn ${view === i.v && sidebarOpen ? "on" : ""}`} title={i.label} aria-label={i.label}
          onClick={() => {
            const s = useStore.getState();
            // Host: tampilkan dashboard bila tidak ada tab; selain itu toggle sidebar seperti biasa
            if (i.v === "hosts" && (s.dashboard || !s.tabs.length)) return setView("hosts");
            if (view === i.v) useStore.setState({ sidebarOpen: !sidebarOpen }); else setView(i.v);
          }}>
          <Icon name={i.icon} />
        </button>
      ))}
      <span className="spacer" />
      <button className="rail-btn" title={`${t("lock")} (Ctrl+L)`} aria-label={t("lock")} onClick={onLock}><Icon name="lock" /></button>
    </nav>
  );
}

export function HostsPanel({ onConnect, onLocal, onQuick, onSftp }: { onConnect: (h: Host) => void; onLocal: () => void; onQuick: (spec: string) => void; onSftp: (h: Host) => void }) {
  const [importing, setImporting] = useState(false);
  const { data, refresh, notify } = useStore();
  const [q, setQ] = useState("");
  const [quick, setQuick] = useState("");
  const [edit, setEdit] = useState<{ host?: Host; groupId?: string | null } | null>(null);
  const [editGroup, setEditGroup] = useState<{ group?: Group; parentId?: string | null } | null>(null);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const tagName = useMemo(() => new Map(data.tags.map((x) => [x.id, x.name])), [data.tags]);

  const filtered = useMemo(() => {
    if (!q.trim()) return null;
    return data.hosts
      .map((h) => ({
        h,
        s: bestScore(q, [h.alias, h.address, h.username, groupPath(h.group_id, data.groups), ...h.tag_ids.map((id) => tagName.get(id))]),
      }))
      .filter((x) => x.s !== null)
      .sort((a, b) => b.s! - a.s!)
      .map((x) => x.h);
  }, [q, data, tagName]);

  const del = async (h: Host) => {
    if (!confirm(t("confirm_delete", { name: h.alias }))) return;
    try { await api.deleteHost(h.id); await refresh(); } catch (e) { notify(errMsg(e), "err"); }
  };
  const delGroup = async (g: Group) => {
    if (!confirm(t("confirm_delete", { name: g.name }))) return;
    try { await api.deleteGroup(g.id); await refresh(); } catch (e) { notify(errMsg(e), "err"); }
  };

  const row = (h: Host, depth: number) => (
    <div key={h.id} className="host-row" style={{ paddingLeft: 10 + depth * 14 }} onDoubleClick={() => onConnect(h)} tabIndex={0}
      onKeyDown={(e) => e.key === "Enter" && onConnect(h)} data-testid="host-row">
      <span className={`host-ico ${h.protocol}`}>{h.protocol === "local" ? ">_" : h.alias.slice(0, 1).toUpperCase()}</span>
      <div className="host-text">
        <div className="host-alias">{h.pinned && <Icon name="pin" />}{h.alias}</div>
        <div className="host-sub dim">
          {h.protocol === "ssh" ? `${h.username ? h.username + "@" : ""}${h.address}${h.port ? ":" + h.port : ""}` : h.local_shell ?? t("local_terminal")}
          {h.tag_ids.map((id) => tagName.get(id) && <span key={id} className="tag">#{tagName.get(id)}</span>)}
        </div>
      </div>
      <div className="row-actions">
        <button className="icon-btn" title={t("connect")} onClick={() => onConnect(h)}><Icon name="bolt" /></button>
        {h.protocol === "ssh" && <button className="icon-btn" title={t("open_sftp")} onClick={() => onSftp(h)} data-testid="host-sftp"><Icon name="folder" /></button>}
        <button className="icon-btn" title={t("edit")} onClick={() => setEdit({ host: h })}><Icon name="edit" /></button>
        <button className="icon-btn" title={t("delete")} onClick={() => del(h)}><Icon name="trash" /></button>
      </div>
    </div>
  );

  const sortHosts = (hs: Host[]) => [...hs].sort((a, b) => Number(b.pinned) - Number(a.pinned) || a.alias.localeCompare(b.alias));
  const tree = (parent: string | null, depth: number): React.ReactNode[] => {
    const out: React.ReactNode[] = [];
    for (const g of data.groups.filter((g) => g.parent_id === parent || (parent === null && g.parent_id && !data.groups.some((x) => x.id === g.parent_id))).sort((a, b) => a.name.localeCompare(b.name))) {
      const open = !collapsed.has(g.id);
      const count = data.hosts.filter((h) => h.group_id === g.id).length;
      out.push(
        <div key={g.id} className="group-row" style={{ paddingLeft: 6 + depth * 14 }}>
          <button className="caret" onClick={() => { const c = new Set(collapsed); open ? c.add(g.id) : c.delete(g.id); setCollapsed(c); }}>{open ? "▾" : "▸"}</button>
          <Icon name="folder" />
          <span className="group-name">{g.name}</span>
          <span className="dim small">{count}</span>
          <div className="row-actions">
            <button className="icon-btn" title={t("new_host")} onClick={() => setEdit({ groupId: g.id })}><Icon name="plus" /></button>
            <button className="icon-btn" title={t("edit")} onClick={() => setEditGroup({ group: g })}><Icon name="edit" /></button>
            <button className="icon-btn" title={t("delete")} onClick={() => delGroup(g)}><Icon name="trash" /></button>
          </div>
        </div>,
      );
      if (open) {
        out.push(...tree(g.id, depth + 1));
        out.push(...sortHosts(data.hosts.filter((h) => h.group_id === g.id)).map((h) => row(h, depth + 1)));
      }
    }
    return out;
  };
  const ungrouped = sortHosts(data.hosts.filter((h) => !h.group_id || !data.groups.some((g) => g.id === h.group_id)));

  return (
    <div className="panel">
      <div className="panel-head">
        <h2>{t("hosts")}</h2>
        <span className="spacer" />
        <button className="icon-btn" title={t("import_hosts")} onClick={() => setImporting(true)} data-testid="import-hosts"><Icon name="import" /></button>
        <button className="icon-btn" title={t("new_group")} onClick={() => setEditGroup({})}><Icon name="folder" /></button>
        <button className="icon-btn" title={t("new_host")} onClick={() => setEdit({})} data-testid="new-host"><Icon name="plus" /></button>
      </div>
      <form className="quick" onSubmit={(e) => { e.preventDefault(); if (quick.trim()) { onQuick(quick.trim()); setQuick(""); } }}>
        <Icon name="bolt" />
        <input value={quick} onChange={(e) => setQuick(e.target.value)} placeholder={`${t("quick_connect")}: ${t("quick_connect_ph")}`} spellCheck={false} aria-label={t("quick_connect")} />
      </form>
      <div className="search">
        <Icon name="search" />
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("search_hosts")} aria-label={t("search_hosts")} />
      </div>
      <button className="local-btn" onClick={onLocal}><Icon name="terminal" /> {t("local_terminal")}</button>
      <div className="host-list">
        {filtered ? filtered.map((h) => row(h, 0)) : (
          <>
            {tree(null, 0)}
            {ungrouped.map((h) => row(h, 0))}
            {data.hosts.length === 0 && data.groups.length === 0 && <p className="empty dim">{t("empty_hosts")}</p>}
          </>
        )}
      </div>
      {edit && <HostForm host={edit.host} groupId={edit.groupId} onClose={() => setEdit(null)} />}
      {importing && <ImportDialog onClose={() => setImporting(false)} />}
      {editGroup && <GroupForm group={editGroup.group} parentId={editGroup.parentId} onClose={() => setEditGroup(null)} />}
    </div>
  );
}
