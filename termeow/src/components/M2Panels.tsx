// Panel M2: Port forwarding (US-05), Snippet + paket (US-06/TRM-08), Impor host (VLT-03),
// Backup & restore (VLT-09), pasang public key (KEY-03).
import { useEffect, useMemo, useState } from "react";
import { api, errMsg, errCode, m2, type BackupPreview, type ImportPreview, type PfRule, type Snippet, type SnippetPackage } from "../api";
import { useStore } from "../store";
import { t } from "../lib/i18n";
import { Field, Icon, Modal, PasswordInput } from "./ui";

// ---------------- Port forwarding ----------------

const blankRule = (hostId: string): PfRule => ({ id: "", host_id: hostId, label: "", kind: "local", bind_host: "127.0.0.1", bind_port: 0, dest_host: "127.0.0.1", dest_port: 0, auto_start: false });

export function describeRule(r: PfRule): string {
  const b = `${r.bind_host}:${r.bind_port}`;
  if (r.kind === "dynamic") return `SOCKS ${b}`;
  const d = `${r.dest_host}:${r.dest_port}`;
  return r.kind === "local" ? `${b} → ${d}` : `remote ${b} → ${d}`;
}

/** Event forward yang tiba sebelum pf_start mengembalikan sid. */
const early = new Map<number, { status?: "error" | "stopped"; message?: string; port?: number; active?: number }>();
export function noteEarlyForward(sid: number, patch: { status?: "error" | "stopped"; message?: string; port?: number; active?: number }) {
  early.set(sid, { ...early.get(sid), ...patch });
  if (early.size > 64) early.delete(early.keys().next().value!);
}

export async function startForward(rule: PfRule) {
  useStore.setState((s) => ({ forwards: { ...s.forwards, [rule.id]: { sid: -1, active: 0, status: "starting" } } }));
  try {
    const o = await m2.pfStart(rule.id);
    const e = early.get(o.sid);
    early.delete(o.sid);
    // status sesi (error/exit) yang tiba sebelum sid diketahui
    const d = useStore.getState().deferred.get(o.sid);
    if (d) {
      useStore.getState().deferred.delete(o.sid);
      if (d.type === "error") return useStore.setState((s) => ({ forwards: { ...s.forwards, [rule.id]: { sid: o.sid, active: 0, status: "error", message: d.message } } }));
      if (d.type === "exit") return useStore.setState((s) => ({ forwards: { ...s.forwards, [rule.id]: { sid: o.sid, active: 0, status: "stopped", message: d.reason } } }));
    }
    useStore.setState((s) => ({
      forwards: {
        ...s.forwards,
        [rule.id]: { sid: o.sid, active: e?.active ?? 0, port: e?.port, status: e?.status ?? (e?.port ? "running" : "starting"), message: e?.message },
      },
    }));
  } catch (err) {
    useStore.setState((s) => ({ forwards: { ...s.forwards, [rule.id]: { sid: -1, active: 0, status: "error", message: errMsg(err) } } }));
  }
}

export function ForwardsPanel() {
  const { data, notify, forwards } = useStore();
  const [rules, setRules] = useState<PfRule[]>([]);
  const [edit, setEdit] = useState<PfRule | null>(null);
  const load = () => m2.pfList().then(setRules).catch((e) => notify(errMsg(e), "err"));
  useEffect(() => { load(); }, []);
  const hostName = (id: string) => data.hosts.find((h) => h.id === id)?.alias ?? "?";
  const stop = (r: PfRule) => {
    const f = forwards[r.id];
    if (f && f.sid >= 0) api.close(f.sid).catch(() => {});
    useStore.setState((s) => ({ forwards: { ...s.forwards, [r.id]: { ...s.forwards[r.id], status: "stopped" } } }));
  };
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>{t("port_forwarding")}</h2>
        <span className="spacer" />
        <button className="icon-btn" title={t("new_rule")} disabled={!data.hosts.some((h) => h.protocol === "ssh")}
          onClick={() => setEdit(blankRule(data.hosts.find((h) => h.protocol === "ssh")!.id))} data-testid="new-rule"><Icon name="plus" /></button>
      </div>
      <div className="list">
        {rules.length === 0 && <p className="empty dim">{t("no_rules")}</p>}
        {rules.map((r) => {
          const f = forwards[r.id];
          const running = f && (f.status === "running" || f.status === "starting");
          return (
            <div key={r.id} className="item pf-item" data-testid="pf-rule">
              <div className="item-main">
                <b><span className={`dot ${f?.status === "running" ? "dot-ok" : f?.status === "starting" ? "dot-wait" : f?.status === "error" ? "dot-err" : "dot-off"}`} /> {r.label || describeRule(r)}</b>
                <span className="dim small">{hostName(r.host_id)} · {describeRule(r)}</span>
                {f?.status === "running" && <span className="small ok-text" data-testid="pf-running">{t("running_on", { port: f.port ?? r.bind_port, n: f.active })}</span>}
                {f?.status === "error" && <span className="small error">{f.message}</span>}
              </div>
              <div className="row-actions show">
                {running
                  ? <button className="btn small" onClick={() => stop(r)} data-testid="pf-stop">{t("stop")}</button>
                  : <button className="btn small primary" onClick={() => startForward(r)} data-testid="pf-start">{t("start")}</button>}
                <button className="icon-btn" title={t("edit")} onClick={() => setEdit(r)}><Icon name="edit" /></button>
                <button className="icon-btn" title={t("delete")} onClick={async () => {
                  if (!confirm(t("confirm_delete", { name: r.label || describeRule(r) }))) return;
                  stop(r);
                  await m2.pfDelete(r.id).catch((e) => notify(errMsg(e), "err"));
                  load();
                }}><Icon name="trash" /></button>
              </div>
            </div>
          );
        })}
      </div>
      {edit && <RuleForm rule={edit} onClose={() => setEdit(null)} onSaved={load} />}
    </div>
  );
}

function RuleForm({ rule, onClose, onSaved }: { rule: PfRule; onClose: () => void; onSaved: () => void }) {
  const { data, notify } = useStore();
  const [r, setR] = useState(rule);
  const [err, setErr] = useState("");
  const set = <K extends keyof PfRule>(k: K, v: PfRule[K]) => setR({ ...r, [k]: v });
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    try {
      try {
        await m2.pfSave(r, false);
      } catch (x) {
        if (errCode(x) !== "confirm_exposed") throw x;
        if (!confirm(t("confirm_exposed", { host: r.bind_host }))) return;
        await m2.pfSave(r, true);
      }
      notify(t("saved"));
      onSaved();
      onClose();
    } catch (x) { setErr(errMsg(x)); }
  };
  return (
    <Modal title={rule.id ? t("edit") : t("new_rule")} onClose={onClose}>
      <form onSubmit={save} className="grid-form">
        <Field label={t("name")}><input autoFocus value={r.label} onChange={(e) => set("label", e.target.value)} placeholder="Postgres prod" /></Field>
        <Field label="Host">
          <select value={r.host_id} onChange={(e) => set("host_id", e.target.value)}>
            {data.hosts.filter((h) => h.protocol === "ssh").map((h) => <option key={h.id} value={h.id}>{h.alias}</option>)}
          </select>
        </Field>
        <div className="field span2">
          <span className="field-label">Mode</span>
          <div className="seg">
            {(["local", "remote", "dynamic"] as const).map((k) => (
              <button type="button" key={k} className={`seg-btn ${r.kind === k ? "on" : ""}`} onClick={() => set("kind", k)}>
                {t(k === "local" ? "rule_kind_local" : k === "remote" ? "rule_kind_remote" : "rule_kind_dynamic")}
              </button>
            ))}
          </div>
        </div>
        <Field label={`${t("bind")} (${r.kind === "remote" ? t("remote") : t("local")})`}>
          <input value={r.bind_host} onChange={(e) => set("bind_host", e.target.value)} spellCheck={false} />
        </Field>
        <Field label={t("port")} hint={r.bind_port === 0 ? "0 = acak" : undefined}>
          <input type="number" min={0} max={65535} value={r.bind_port} onChange={(e) => set("bind_port", Number(e.target.value))} data-testid="pf-bind-port" />
        </Field>
        {r.kind !== "dynamic" && (
          <>
            <Field label={`${t("destination")} (${r.kind === "local" ? t("remote") : t("local")})`}>
              <input value={r.dest_host} onChange={(e) => set("dest_host", e.target.value)} spellCheck={false} />
            </Field>
            <Field label={t("port")}>
              <input type="number" min={1} max={65535} value={r.dest_port || ""} onChange={(e) => set("dest_port", Number(e.target.value))} data-testid="pf-dest-port" />
            </Field>
          </>
        )}
        <label className="check span2"><input type="checkbox" checked={r.auto_start} onChange={(e) => set("auto_start", e.target.checked)} /> {t("auto_start")}</label>
        {err && <p className="error span2">{err}</p>}
        <div className="row span2"><button type="button" className="btn" onClick={onClose}>{t("cancel")}</button><span className="spacer" /><button className="btn primary">{t("save")}</button></div>
      </form>
    </Modal>
  );
}

// ---------------- Snippet ----------------

export function SnippetsPanel() {
  const { notify } = useStore();
  const [list, setList] = useState<Snippet[]>([]);
  const [pkgs, setPkgs] = useState<SnippetPackage[]>([]);
  const [edit, setEdit] = useState<Snippet | null>(null);
  const [editPkg, setEditPkg] = useState<SnippetPackage | null>(null);
  const [delPkg, setDelPkg] = useState<SnippetPackage | null>(null);
  const [runIt, setRunIt] = useState<Snippet | null>(null);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const load = () => Promise.all([m2.snippetList(), m2.snippetPackageList()])
    .then(([s, p]) => { setList(s); setPkgs(p); })
    .catch((e) => notify(errMsg(e), "err"));
  useEffect(() => { load(); }, []);
  const byName = (a: Snippet, b: Snippet) => a.name.localeCompare(b.name);
  const loose = list.filter((s) => !s.package || !pkgs.some((p) => p.id === s.package)).sort(byName);
  const blank = (pkg: string | null): Snippet => ({ id: "", name: "", script: "", package: pkg, variables: [] });

  const row = (s: Snippet, depth: number) => (
    <div key={s.id} className="item" data-testid="snippet" data-package={s.package ?? ""} style={depth ? { paddingLeft: 52 } : undefined}>
      <div className="item-main">
        <b>{s.name}</b>
        <code className="tiny dim snippet-code" title={s.script}>{s.script.split("\n")[0]}</code>
      </div>
      <div className="row-actions show">
        <button className="btn small primary" onClick={() => setRunIt(s)} data-testid="snippet-run">{t("run")}</button>
        <button className="icon-btn" title={t("edit")} onClick={() => setEdit(s)} data-testid="snippet-edit"><Icon name="edit" /></button>
        <button className="icon-btn" title={t("delete")} onClick={async () => {
          if (!confirm(t("confirm_delete", { name: s.name }))) return;
          await m2.snippetDelete(s.id).catch((e) => notify(errMsg(e), "err"));
          load();
        }}><Icon name="trash" /></button>
      </div>
    </div>
  );

  return (
    <div className="panel">
      <div className="panel-head">
        <h2>{t("snippets")}</h2>
        <span className="spacer" />
        <button className="icon-btn" title={t("new_package")} onClick={() => setEditPkg({ id: "", name: "" })} data-testid="new-package"><Icon name="folder" /></button>
        <button className="icon-btn" title={t("new_snippet")} onClick={() => setEdit(blank(null))} data-testid="new-snippet"><Icon name="plus" /></button>
      </div>
      <div className="list">
        {list.length === 0 && pkgs.length === 0 && <p className="empty dim">{t("no_snippets")}</p>}
        {pkgs.map((p) => {
          const open = !collapsed.has(p.id);
          const inside = list.filter((s) => s.package === p.id).sort(byName);
          return (
            <div key={p.id} className="package" data-testid="package" data-name={p.name}>
              <div className="group-row">
                <button className="caret" onClick={() => { const c = new Set(collapsed); open ? c.add(p.id) : c.delete(p.id); setCollapsed(c); }} data-testid="package-caret">{open ? "▾" : "▸"}</button>
                <Icon name="folder" />
                <span className="group-name">{p.name}</span>
                <span className="dim small" data-testid="package-count">{inside.length}</span>
                <div className="row-actions">
                  <button className="icon-btn" title={t("new_snippet")} onClick={() => setEdit(blank(p.id))} data-testid="package-add"><Icon name="plus" /></button>
                  <button className="icon-btn" title={t("rename")} onClick={() => setEditPkg(p)} data-testid="package-rename"><Icon name="edit" /></button>
                  <button className="icon-btn" title={t("delete")} onClick={() => setDelPkg(p)} data-testid="package-delete"><Icon name="trash" /></button>
                </div>
              </div>
              {open && inside.length === 0 && <p className="dim tiny package-empty">{t("package_empty")}</p>}
              {open && inside.map((s) => row(s, 1))}
            </div>
          );
        })}
        {pkgs.length > 0 && loose.length > 0 && <div className="group-row" data-testid="no-package"><span className="caret" /><span className="dim-icon"><Icon name="folder" /></span><span className="group-name dim">{t("no_package")}</span><span className="dim small">{loose.length}</span></div>}
        {loose.map((s) => row(s, pkgs.length > 0 ? 1 : 0))}
      </div>
      {edit && <SnippetForm s={edit} pkgs={pkgs} onClose={() => setEdit(null)} onSaved={load} />}
      {editPkg && <PackageForm p={editPkg} onClose={() => setEditPkg(null)} onSaved={load} />}
      {delPkg && <DeletePackage p={delPkg} count={list.filter((s) => s.package === delPkg.id).length} onClose={() => setDelPkg(null)} onDone={load} />}
      {runIt && <RunSnippet s={runIt} onClose={() => setRunIt(null)} />}
    </div>
  );
}

function SnippetForm({ s, pkgs, onClose, onSaved }: { s: Snippet; pkgs: SnippetPackage[]; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState(s);
  const [err, setErr] = useState("");
  return (
    <Modal title={s.id ? t("edit") : t("new_snippet")} onClose={onClose}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        try { await m2.snippetSave(f); onSaved(); onClose(); } catch (x) { setErr(errMsg(x)); }
      }}>
        <Field label={t("name")}><input autoFocus required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        <Field label={t("package")}>
          <select value={f.package ?? ""} onChange={(e) => setF({ ...f, package: e.target.value || null })} data-testid="snippet-package">
            <option value="">{t("no_package")}</option>
            {pkgs.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
        </Field>
        <Field label={t("script")} hint={t("variables_hint")}>
          <textarea rows={5} required spellCheck={false} className="mono" value={f.script} onChange={(e) => setF({ ...f, script: e.target.value })} placeholder="journalctl -u {{service}} -n {{lines}} --no-pager" data-testid="snippet-script" />
        </Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><button type="button" className="btn" onClick={onClose}>{t("cancel")}</button><span className="spacer" /><button className="btn primary">{t("save")}</button></div>
      </form>
    </Modal>
  );
}

function PackageForm({ p, onClose, onSaved }: { p: SnippetPackage; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(p.name);
  const [err, setErr] = useState("");
  return (
    <Modal title={p.id ? t("rename") : t("new_package")} onClose={onClose}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        try { await m2.snippetPackageSave({ id: p.id, name }); onSaved(); onClose(); } catch (x) { setErr(errMsg(x)); }
      }}>
        <Field label={t("name")}><input autoFocus required value={name} onChange={(e) => setName(e.target.value)} data-testid="package-name" /></Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><button type="button" className="btn" onClick={onClose}>{t("cancel")}</button><span className="spacer" /><button className="btn primary">{t("save")}</button></div>
      </form>
    </Modal>
  );
}

function DeletePackage({ p, count, onClose, onDone }: { p: SnippetPackage; count: number; onClose: () => void; onDone: () => void }) {
  const { notify } = useStore();
  const go = async (withSnippets: boolean) => {
    try { await m2.snippetPackageDelete(p.id, withSnippets); onDone(); onClose(); } catch (x) { notify(errMsg(x), "err"); }
  };
  return (
    <Modal title={`${t("delete")}: ${p.name}`} onClose={onClose}>
      <p className="small">{count ? t("package_delete_desc", { n: count }) : t("confirm_delete", { name: p.name })}</p>
      <div className="row">
        <button type="button" className="btn" onClick={onClose}>{t("cancel")}</button>
        <span className="spacer" />
        {count > 0 && <button className="btn danger" onClick={() => go(true)} data-testid="package-delete-all">{t("package_delete_all", { n: count })}</button>}
        <button className="btn primary" onClick={() => go(false)} data-testid="package-delete-keep">{count ? t("package_delete_keep") : t("delete")}</button>
      </div>
    </Modal>
  );
}

function RunSnippet({ s, onClose }: { s: Snippet; onClose: () => void }) {
  const { panes, tabs, activeTab, notify } = useStore();
  const ready = useMemo(() => Object.values(panes).filter((p) => p.status === "ready" && p.sid != null && p.origin.kind !== "sftp"), [panes]);
  const focusedSid = panes[tabs.find((x) => x.id === activeTab)?.focused ?? ""]?.sid;
  const [vals, setVals] = useState<Record<string, string>>({});
  const [sel, setSel] = useState<Set<number>>(() => new Set(focusedSid != null && ready.some((p) => p.sid === focusedSid) ? [focusedSid] : ready.slice(0, 1).map((p) => p.sid!)));
  const [preview, setPreview] = useState("");
  const [err, setErr] = useState("");
  const pairs = (): [string, string][] => s.variables.map((v) => [v, vals[v] ?? ""]);
  const complete = s.variables.every((v) => (vals[v] ?? "") !== "");
  useEffect(() => {
    if (!complete) { setPreview(""); return; }
    m2.snippetRender(s.id, pairs()).then(setPreview).catch((e) => setPreview(errMsg(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vals, complete]);
  return (
    <Modal title={`${t("run")}: ${s.name}`} onClose={onClose}>
      {s.variables.map((v) => (
        <Field key={v} label={`{{${v}}}`}>
          <input value={vals[v] ?? ""} onChange={(e) => setVals({ ...vals, [v]: e.target.value })} spellCheck={false} data-testid={`var-${v}`} />
        </Field>
      ))}
      <span className="field-label">{t("preview")}</span>
      <pre className="snippet-preview" data-testid="snippet-preview">{complete ? preview : s.script}</pre>
      <span className="field-label">{t("run_in")}</span>
      {ready.length === 0 && <p className="dim small">{t("no_sessions")}</p>}
      <div className="chips">
        {ready.map((p) => (
          <button type="button" key={p.id} className={`chip ${sel.has(p.sid!) ? "on" : ""}`}
            onClick={() => { const n = new Set(sel); n.has(p.sid!) ? n.delete(p.sid!) : n.add(p.sid!); setSel(n); }}>{p.title}</button>
        ))}
      </div>
      {err && <p className="error">{err}</p>}
      <div className="row">
        <span className="spacer" />
        <button className="btn primary" disabled={!complete || sel.size === 0} data-testid="snippet-go" onClick={async () => {
          try { await m2.snippetRun(s.id, pairs(), [...sel]); notify(`${s.name} ✓`); onClose(); } catch (x) { setErr(errMsg(x)); }
        }}>{t("run")} ({sel.size})</button>
      </div>
    </Modal>
  );
}

// ---------------- Import ----------------

export function ImportDialog({ onClose }: { onClose: () => void }) {
  const { refresh, notify } = useStore();
  const [p, setP] = useState<ImportPreview | null>(null);
  const [sel, setSel] = useState<Set<number>>(new Set());
  const [group, setGroup] = useState("");
  const [err, setErr] = useState("");
  const pick = async () => {
    setErr("");
    try {
      const r = await m2.importPick();
      if (r) { setP(r); setSel(new Set(r.hosts.map((h, i) => (h.exists ? -1 : i)).filter((i) => i >= 0))); }
    } catch (x) { setErr(errMsg(x)); }
  };
  return (
    <Modal title={t("import_hosts")} onClose={onClose} wide>
      <p className="dim small">{t("import_desc")}</p>
      {!p && <button className="btn primary" onClick={pick} data-testid="import-pick">{t("import_hosts")}…</button>}
      {p && (
        <>
          <p className="small"><b>{p.format}</b> · {p.hosts.length} host</p>
          <div className="import-list">
            {p.hosts.map((h, i) => (
              <label key={i} className={`import-row ${h.exists ? "dim" : ""}`}>
                <input type="checkbox" checked={sel.has(i)} onChange={() => { const n = new Set(sel); n.has(i) ? n.delete(i) : n.add(i); setSel(n); }} />
                <b>{h.alias}</b>
                <span className="dim small">{h.username ? `${h.username}@` : ""}{h.address}{h.port ? `:${h.port}` : ""}</span>
                {h.jump.length > 0 && <span className="tag">via {h.jump.join(" → ")}</span>}
                {h.group && <span className="tag">{h.group}</span>}
                {h.exists && <span className="tag">{t("already_exists")}</span>}
              </label>
            ))}
          </div>
          {p.warnings.length > 0 && <details className="small"><summary>{p.warnings.length} ⚠</summary><ul>{p.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul></details>}
          <Field label={t("import_into_group")}><input value={group} onChange={(e) => setGroup(e.target.value)} placeholder="Imported" /></Field>
        </>
      )}
      {err && <p className="error">{err}</p>}
      {p && (
        <div className="row">
          <button className="btn" onClick={pick}>{t("import_hosts")}…</button>
          <span className="spacer" />
          <button className="btn primary" disabled={!sel.size} onClick={async () => {
            try {
              const n = await m2.importCommit([...sel], group.trim() || null);
              await refresh();
              notify(t("imported_n", { n }));
              onClose();
            } catch (x) { setErr(errMsg(x)); }
          }}>{t("import_n", { n: sel.size })}</button>
        </div>
      )}
    </Modal>
  );
}

// ---------------- Backup ----------------

export function BackupSection() {
  const { notify, refresh } = useStore();
  const [mode, setMode] = useState<"export" | "restore" | null>(null);
  return (
    <>
      <h3 className="section-title">{t("backup")}</h3>
      <p className="dim tiny">{t("backup_desc")}</p>
      <div className="row">
        <button className="btn small" onClick={() => setMode("export")} data-testid="backup-export">{t("backup_export")}</button>
        <button className="btn small" onClick={() => setMode("restore")}>{t("backup_restore")}</button>
      </div>
      {mode === "export" && <BackupExport onClose={() => setMode(null)} onDone={(p) => notify(t("backup_saved", { path: p }))} />}
      {mode === "restore" && <BackupRestore onClose={() => setMode(null)} onDone={async (n) => { await refresh(); notify(t("restored_n", { n })); }} />}
    </>
  );
}

function SecretChoice({ by, setBy, pw, setPw, words, setWords }: { by: "pw" | "rk"; setBy: (b: "pw" | "rk") => void; pw: string; setPw: (s: string) => void; words: string; setWords: (s: string) => void }) {
  return (
    <>
      <div className="seg">
        <button type="button" className={`seg-btn ${by === "pw" ? "on" : ""}`} onClick={() => setBy("pw")}>{t("backup_with_password")}</button>
        <button type="button" className={`seg-btn ${by === "rk" ? "on" : ""}`} onClick={() => setBy("rk")}>{t("backup_with_recovery")}</button>
      </div>
      {by === "pw"
        ? <Field label={t("backup_password")}><PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} data-testid="backup-password" /></Field>
        : <Field label={t("recovery_words")}><textarea rows={3} spellCheck={false} value={words} onChange={(e) => setWords(e.target.value)} /></Field>}
    </>
  );
}

function BackupExport({ onClose, onDone }: { onClose: () => void; onDone: (path: string) => void }) {
  const [by, setBy] = useState<"pw" | "rk">("pw");
  const [pw, setPw] = useState("");
  const [words, setWords] = useState("");
  const [master, setMaster] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Modal title={t("backup_export")} onClose={onClose}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setErr("");
        try {
          const p = await m2.backupExport(master, by === "pw" ? pw : null, by === "rk" ? words : null);
          if (p) { onDone(p); onClose(); }
        } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
      }}>
        <SecretChoice by={by} setBy={setBy} pw={pw} setPw={setPw} words={words} setWords={setWords} />
        <Field label={t("master_password")}><PasswordInput value={master} onChange={(e) => setMaster(e.target.value)} /></Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><span className="spacer" /><button className="btn primary" disabled={busy || !master || (by === "pw" ? pw.length < 12 : !words.trim())}>{busy ? "…" : t("save")}</button></div>
      </form>
    </Modal>
  );
}

function BackupRestore({ onClose, onDone }: { onClose: () => void; onDone: (n: number) => void }) {
  const [by, setBy] = useState<"pw" | "rk">("pw");
  const [pw, setPw] = useState("");
  const [words, setWords] = useState("");
  const [preview, setPreview] = useState<BackupPreview | null>(null);
  const [replace, setReplace] = useState(false);
  const [master, setMaster] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Modal title={t("backup_restore")} onClose={onClose}>
      {!preview ? (
        <form onSubmit={async (e) => {
          e.preventDefault();
          setErr("");
          try { setPreview(await m2.backupOpen(by === "pw" ? pw : null, by === "rk" ? words : null)); } catch (x) { setErr(errMsg(x)); }
        }}>
          <SecretChoice by={by} setBy={setBy} pw={pw} setPw={setPw} words={words} setWords={setWords} />
          {err && <p className="error">{err}</p>}
          <div className="row"><span className="spacer" /><button className="btn primary" disabled={by === "pw" ? !pw : !words.trim()}>{t("backup_restore")}…</button></div>
        </form>
      ) : (
        <form onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setErr("");
          try { onDone(await m2.backupRestore(replace, master)); onClose(); } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
        }}>
          <p className="small">{t("restore_preview", { date: new Date(preview.created_at * 1000).toLocaleString() })}</p>
          <ul className="small">{preview.counts.map(([k, n]) => <li key={k}>{k}: <b>{n}</b></li>)}</ul>
          <label className="check"><input type="radio" checked={!replace} onChange={() => setReplace(false)} /> {t("restore_merge")}</label>
          <label className="check"><input type="radio" checked={replace} onChange={() => setReplace(true)} /> <span className={replace ? "error" : ""}>{t("restore_replace")}</span></label>
          <Field label={t("master_password")}><PasswordInput value={master} onChange={(e) => setMaster(e.target.value)} /></Field>
          {err && <p className="error">{err}</p>}
          <div className="row"><span className="spacer" /><button className={`btn ${replace ? "danger" : "primary"}`} disabled={busy || !master}>{busy ? "…" : t("backup_restore")}</button></div>
        </form>
      )}
    </Modal>
  );
}

// ---------------- Install key ----------------

export function InstallKeyDialog({ keyId, onClose }: { keyId: string; onClose: () => void }) {
  const { data, notify } = useStore();
  const ssh = data.hosts.filter((h) => h.protocol === "ssh");
  const [host, setHost] = useState(ssh[0]?.id ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  return (
    <Modal title={t("install_key")} onClose={onClose}>
      <Field label="Host">
        <select value={host} onChange={(e) => setHost(e.target.value)}>
          {ssh.map((h) => <option key={h.id} value={h.id}>{h.alias}</option>)}
        </select>
      </Field>
      {err && <p className="error">{err}</p>}
      <div className="row"><span className="spacer" />
        <button className="btn primary" disabled={!host || busy} onClick={async () => {
          setBusy(true);
          setErr("");
          try {
            const o = await m2.keyInstall(keyId, host);
            const res = await new Promise<{ exit_code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
              const cleanup = () => { window.removeEventListener("termeow-exec", h); window.removeEventListener("termeow-session", s); };
              const h = (ev: Event) => {
                const d = (ev as CustomEvent).detail;
                if (d.sid === o.sid) { cleanup(); resolve(d); }
              };
              const s = (ev: Event) => {
                const d = (ev as CustomEvent).detail;
                if (d.sid === o.sid && d.type === "error") { cleanup(); reject(new Error(d.message)); }
              };
              window.addEventListener("termeow-exec", h);
              window.addEventListener("termeow-session", s);
              // error yang tiba sebelum sid diketahui
              const early = useStore.getState().deferred.get(o.sid);
              if (early?.type === "error") { cleanup(); reject(new Error(early.message)); }
              setTimeout(() => { cleanup(); reject(new Error("timeout")); }, 60_000);
            });
            if (res.stdout.includes("TERMEOW_KEY_OK")) { notify(t("install_key_ok", { host: o.title })); onClose(); }
            else setErr(t("install_key_fail", { msg: (res.stderr || res.stdout || `exit ${res.exit_code}`).trim() }));
          } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
        }}>{busy ? "…" : t("install_key")}</button>
      </div>
    </Modal>
  );
}
