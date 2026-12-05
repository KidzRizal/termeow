// SFTP dua panel lokal/remote (US-04): drag and drop, antrian transfer, chmod, rename,
// mkdir, delete (konfirmasi), symlink. Transfer berjalan di core; UI hanya menerima progress.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errMsg, m2, onSftpResult, type FileEntry, type LocalEntry, type SftpOp, type SftpReply } from "../api";
import { useStore, type Pane } from "../store";
import { t } from "../lib/i18n";
import { eta, fmtEta } from "../lib/rate";
import { Icon, Modal, Field } from "./ui";

/** Folder terakhir per pane SFTP: dipakai lagi setelah sambung ulang. */
const lastPaths = new Map<string, { remote?: string; local?: string }>();

/** Menunggu balasan SFTP untuk req_id tertentu. Balasan bisa tiba SEBELUM invoke
 *  mengembalikan req_id (event vs respons IPC), jadi disimpan dulu di `early`. */
const waiters = new Map<number, (r: SftpReply) => void>();
const early = new Map<number, SftpReply>();
let listening: Promise<unknown> | null = null;
function ensureListener() {
  listening ??= onSftpResult((e) => {
    const w = waiters.get(e.req_id);
    if (w) { waiters.delete(e.req_id); w(e.reply); return; }
    early.set(e.req_id, e.reply);
    if (early.size > 256) early.delete(early.keys().next().value!);
  });
  return listening;
}
export async function sftp(sid: number, op: SftpOp): Promise<SftpReply> {
  await ensureListener();
  const id = await m2.sftpOp(sid, op);
  const got = early.get(id);
  if (got) { early.delete(id); return got; }
  return new Promise((res) => {
    waiters.set(id, res);
    setTimeout(() => { if (waiters.delete(id)) res({ type: "error", message: "timeout", code: null }); }, 120_000);
  });
}
async function must(sid: number, op: SftpOp): Promise<SftpReply> {
  const r = await sftp(sid, op);
  if (r.type === "error") throw new Error(r.message);
  return r;
}

export function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  const u = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
}

export function fmtMode(mode: number | null, kind: string): string {
  if (mode == null) return "";
  const c = kind === "dir" ? "d" : kind === "symlink" ? "l" : "-";
  const r = (b: number) => ((mode >> b) & 4 ? "r" : "-") + ((mode >> b) & 2 ? "w" : "-") + ((mode >> b) & 1 ? "x" : "-");
  return c + r(6) + r(3) + r(0);
}

export function remoteJoin(dir: string, name: string) {
  return dir.endsWith("/") ? dir + name : `${dir}/${name}`;
}
export function remoteParent(p: string) {
  if (p === "/" || !p.includes("/")) return "/";
  const i = p.replace(/\/+$/, "").lastIndexOf("/");
  return i <= 0 ? "/" : p.slice(0, i);
}
function localJoin(dir: string, name: string) {
  const sep = dir.includes("\\") ? "\\" : "/";
  return dir.endsWith(sep) ? dir + name : dir + sep + name;
}

let nextTransfer = Date.now() % 1_000_000;

/** Tab SFTP: membuka sesi sftp untuk host lalu menampilkan dua panel. */
export function SftpTab({ pane, active }: { pane: Pane; active: boolean }) {
  const updatePane = useStore((s) => s.updatePane);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (pane.origin.kind !== "sftp") return;
    let sid: number | null = null;
    let live = true;
    updatePane(pane.id, { status: "connecting", message: undefined, sid: null });
    m2.sftpOpen(pane.origin.hostId)
      .then((o) => { sid = o.sid; if (live) updatePane(pane.id, { sid: o.sid, title: `SFTP · ${o.title}` }); })
      .catch((e) => live && updatePane(pane.id, { status: "error", message: errMsg(e) }));
    return () => { live = false; if (sid != null) api.close(sid).catch(() => {}); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attempt]);
  if (pane.status === "error" || pane.status === "exited") {
    return (
      <div className="sftp" style={{ display: active ? "flex" : "none" }}>
        <div className={`term-banner ${pane.status === "error" || pane.lost ? "err" : ""}`}>
          <span>{pane.status === "error" ? pane.message : t("disconnected_sftp")}</span>
          <button className="btn small" onClick={() => setAttempt((a) => a + 1)}>{t("reconnect")}</button>
          <button className="btn small ghost" onClick={() => useStore.getState().closePane(pane.id)}>{t("close")}</button>
        </div>
      </div>
    );
  }
  return <SftpPane pane={pane} active={active} />;
}

function SftpPane({ pane, active }: { pane: Pane; active: boolean }) {
  const sid = pane.sid;
  const notify = useStore((s) => s.notify);
  // Selector harus mengembalikan referensi stabil (zustand v5): filter di useMemo.
  const allTransfers = useStore((s) => s.transfers);
  const transfers = useMemo(() => allTransfers.filter((x) => x.pane === pane.id), [allTransfers, pane.id]);
  const [rpath, setRpath] = useState<string>("");
  const [rlist, setRlist] = useState<FileEntry[]>([]);
  const [lpath, setLpath] = useState<string>("");
  const [llist, setLlist] = useState<LocalEntry[]>([]);
  const [rsel, setRsel] = useState<Set<string>>(new Set());
  const [lsel, setLsel] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [dialog, setDialog] = useState<null | { kind: "mkdir" | "rename" | "chmod" | "symlink"; entry?: FileEntry }>(null);
  const dragging = useRef<{ from: "local" | "remote"; paths: string[] } | null>(null);

  const loadRemote = useCallback(async (p: string) => {
    if (sid == null) return;
    setBusy(true);
    try {
      const r = await must(sid, { op: "list", path: p });
      if (r.type === "entries") {
        setRpath(r.path); setRlist(r.entries); setRsel(new Set());
        lastPaths.set(pane.id, { ...lastPaths.get(pane.id), remote: r.path });
      }
    } catch (e) { notify(errMsg(e), "err"); } finally { setBusy(false); }
  }, [sid, notify, pane.id]);

  const loadLocal = useCallback(async (p: string | null) => {
    try {
      const [path, list] = await m2.localList(p);
      setLpath(path); setLlist(list); setLsel(new Set());
      lastPaths.set(pane.id, { ...lastPaths.get(pane.id), local: path });
    } catch (e) { notify(errMsg(e), "err"); }
  }, [notify, pane.id]);

  useEffect(() => {
    if (pane.status !== "ready" || sid == null || rpath) return;
    (async () => {
      const prev = lastPaths.get(pane.id)?.remote;
      if (prev) {
        const r = await sftp(sid, { op: "list", path: prev });
        if (r.type === "entries") { setRpath(r.path); setRlist(r.entries); return; }
      }
      const r = await sftp(sid, { op: "realpath", path: "." });
      loadRemote(r.type === "path" ? r.path : "/");
    })();
  }, [pane.status, sid, rpath, loadRemote, pane.id]);
  useEffect(() => { loadLocal(lastPaths.get(pane.id)?.local ?? null); }, [loadLocal, pane.id]);

  // refresh panel setelah transfer selesai
  const doneCount = transfers.filter((x) => x.status !== "running").length;
  useEffect(() => {
    if (doneCount && rpath) { loadRemote(rpath); loadLocal(lpath); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [doneCount]);

  const startTransfer = async (dir: "up" | "down", src: string, dstDir: string) => {
    if (sid == null) return;
    const name = src.split(/[\\/]/).filter(Boolean).pop() ?? src;
    const id = ++nextTransfer;
    const local = dir === "up" ? src : localJoin(dstDir, name);
    const remote = dir === "up" ? remoteJoin(dstDir, name) : src;
    useStore.setState((s) => ({ transfers: [...s.transfers, { id, sid, pane: pane.id, dir, name, local, remote, done: 0, total: 0, status: "running" }] }));
    await m2.sftpOp(sid, dir === "up" ? { op: "upload", transfer_id: id, local, remote } : { op: "download", transfer_id: id, remote, local });
  };

  const retry = async (id: number) => {
    const tr = useStore.getState().transfers.find((x) => x.id === id);
    if (!tr || sid == null) return;
    const nid = ++nextTransfer;
    useStore.setState((s) => ({ transfers: s.transfers.map((x) => (x.id === id ? { ...x, id: nid, sid, done: 0, total: 0, rate: undefined, status: "running", error: undefined } : x)) }));
    // retry = resume: bagian yang sudah terkirim tidak diulang
    await m2.sftpOp(sid, tr.dir === "up" ? { op: "upload", transfer_id: nid, local: tr.local, remote: tr.remote, resume: true } : { op: "download", transfer_id: nid, remote: tr.remote, local: tr.local, resume: true });
  };

  const removeSelected = async () => {
    if (sid == null || !rsel.size) return;
    if (!confirm(t("confirm_delete_n", { n: rsel.size }))) return;
    for (const p of rsel) {
      try { await must(sid, { op: "remove", path: p, recursive: true }); } catch (e) { notify(`${p}: ${errMsg(e)}`, "err"); }
    }
    loadRemote(rpath);
  };

  const onDrop = (to: "local" | "remote") => (e: React.DragEvent) => {
    e.preventDefault();
    const d = dragging.current;
    dragging.current = null;
    if (!d || d.from === to) return;
    for (const p of d.paths) startTransfer(to === "remote" ? "up" : "down", p, to === "remote" ? rpath : lpath);
  };
  const dragStart = (from: "local" | "remote", path: string, sel: Set<string>) => (e: React.DragEvent) => {
    dragging.current = { from, paths: sel.has(path) ? [...sel] : [path] };
    e.dataTransfer.effectAllowed = "copy";
    e.dataTransfer.setData("text/plain", path);
  };
  const toggle = (set: Set<string>, setter: (s: Set<string>) => void, p: string, multi: boolean) => {
    const n = new Set(multi ? set : []);
    if (n.has(p) && multi) n.delete(p); else n.add(p);
    setter(n);
  };

  if (pane.status !== "ready") return <div className="sftp-wait dim" style={{ display: active ? "flex" : "none" }}>…</div>;

  const rSelOne = rsel.size === 1 ? rlist.find((x) => rsel.has(x.path)) : undefined;
  return (
    <div className="sftp" style={{ display: active ? "flex" : "none" }} data-testid="sftp">
      <div className="sftp-panes">
        <section className="sftp-side" onDragOver={(e) => e.preventDefault()} onDrop={onDrop("local")} data-testid="sftp-local">
          <div className="sftp-bar">
            <b>{t("local")}</b>
            <button className="icon-btn" title={t("up")} onClick={async () => { const p = await m2.localParent(lpath); if (p) loadLocal(p); }}>↑</button>
            <input className="sftp-path" title={lpath} value={lpath} onChange={(e) => setLpath(e.target.value)} onKeyDown={(e) => e.key === "Enter" && loadLocal(lpath)} spellCheck={false} />
            <button className="icon-btn" title={t("refresh")} onClick={() => loadLocal(lpath)}>⟳</button>
            <button className="btn small primary" disabled={!lsel.size} onClick={() => { for (const p of lsel) startTransfer("up", p, rpath); }} data-testid="sftp-upload">{t("upload")} →</button>
          </div>
          <div className="sftp-tools dim small">{lsel.size ? `${lsel.size} ✓` : "\u00a0"}</div>
          <div className="sftp-list" role="listbox" aria-multiselectable>
            {llist.length === 0 && <p className="empty dim">{t("empty_folder")}</p>}
            {llist.map((f) => (
              <div key={f.path} role="option" aria-selected={lsel.has(f.path)} className={`sftp-row ${lsel.has(f.path) ? "on" : ""}`} draggable
                onDragStart={dragStart("local", f.path, lsel)}
                onClick={(e) => toggle(lsel, setLsel, f.path, e.ctrlKey || e.metaKey)}
                onDoubleClick={() => f.kind === "dir" && loadLocal(f.path)}>
                <span className="sftp-ico">{f.kind === "dir" ? "📁" : "📄"}</span>
                <span className="sftp-name">{f.name}</span>
                <span className="sftp-size dim">{f.kind === "dir" ? "" : fmtSize(f.size)}</span>
              </div>
            ))}
          </div>
        </section>
        <section className="sftp-side" onDragOver={(e) => e.preventDefault()} onDrop={onDrop("remote")} data-testid="sftp-remote">
          <div className="sftp-bar">
            <button className="btn small primary" disabled={!rsel.size} onClick={() => { for (const p of rsel) startTransfer("down", p, lpath); }} data-testid="sftp-download">← {t("download")}</button>
            <b>{t("remote")}</b>
            <button className="icon-btn" title={t("up")} onClick={() => loadRemote(remoteParent(rpath))}>↑</button>
            <input className="sftp-path" value={rpath} onChange={(e) => setRpath(e.target.value)} onKeyDown={(e) => e.key === "Enter" && loadRemote(rpath)} spellCheck={false} data-testid="sftp-rpath" />
            <button className="icon-btn" title={t("refresh")} onClick={() => loadRemote(rpath)}>{busy ? "…" : "⟳"}</button>
          </div>
          <div className="sftp-tools">
            <button className="btn small" onClick={() => setDialog({ kind: "mkdir" })} data-testid="sftp-mkdir">{t("new_folder")}</button>
            <button className="btn small" disabled={!rSelOne} onClick={() => setDialog({ kind: "rename", entry: rSelOne })}>{t("rename")}</button>
            <button className="btn small" disabled={!rSelOne} onClick={() => setDialog({ kind: "chmod", entry: rSelOne })} data-testid="sftp-chmod">{t("chmod")}</button>
            <button className="btn small" disabled={!rSelOne} onClick={() => setDialog({ kind: "symlink", entry: rSelOne })}>{t("symlink")}</button>
            <button className="btn small danger" disabled={!rsel.size} onClick={removeSelected} data-testid="sftp-delete" title={t("delete")} aria-label={t("delete")}><Icon name="trash" /></button>
          </div>
          <div className="sftp-list" role="listbox" aria-multiselectable>
            {rlist.length === 0 && <p className="empty dim">{t("empty_folder")}</p>}
            {rlist.map((f) => (
              <div key={f.path} role="option" aria-selected={rsel.has(f.path)} className={`sftp-row ${rsel.has(f.path) ? "on" : ""}`} draggable
                data-name={f.name}
                onDragStart={dragStart("remote", f.path, rsel)}
                onClick={(e) => toggle(rsel, setRsel, f.path, e.ctrlKey || e.metaKey)}
                onDoubleClick={() => f.kind === "dir" && loadRemote(f.path)}>
                <span className="sftp-ico">{f.kind === "dir" ? "📁" : f.kind === "symlink" ? "🔗" : "📄"}</span>
                <span className="sftp-name">{f.name}{f.link_target ? <span className="dim"> → {f.link_target}</span> : null}</span>
                <code className="sftp-mode dim">{fmtMode(f.mode, f.kind)}</code>
                <span className="sftp-size dim">{f.kind === "file" ? fmtSize(f.size) : ""}</span>
              </div>
            ))}
          </div>
        </section>
      </div>
      {transfers.length > 0 && (
        <div className="sftp-queue" data-testid="sftp-queue">
          <div className="sftp-queue-head">
            <b>{t("transfers")}</b>
            <span className="spacer" />
            <button className="btn small ghost" onClick={() => useStore.setState((s) => ({ transfers: s.transfers.filter((x) => x.pane !== pane.id || x.status === "running") }))}>{t("close")}</button>
          </div>
          {transfers.map((tr) => {
            const pct = tr.total ? Math.round((tr.done / tr.total) * 100) : tr.status === "done" ? 100 : 0;
            return (
              <div key={tr.id} className={`transfer ${tr.status}`} data-status={tr.status}>
                <span>{tr.dir === "up" ? "↑" : "↓"} {tr.name}</span>
                <div className="bar"><div style={{ width: `${pct}%` }} /></div>
                <span className="dim small">
                  {tr.status === "running" ? `${fmtSize(tr.done)} / ${fmtSize(tr.total)}${tr.rate?.bps ? ` · ${fmtSize(Math.round(tr.rate.bps))}/s · ${fmtEta(eta(tr.done, tr.total, tr.rate.bps))}` : ""}`
                    : tr.status === "done" ? t("transfer_done")
                    : tr.status === "cancelled" ? t("transfer_cancelled")
                    : tr.error}
                </span>
                {tr.status === "running"
                  ? <button className="btn small ghost" onClick={() => m2.transferCancel(tr.id)}>{t("cancel")}</button>
                  : tr.status !== "done" && <button className="btn small ghost" onClick={() => retry(tr.id)}>{t("retry")}</button>}
              </div>
            );
          })}
        </div>
      )}
      {dialog && sid != null && (
        <SftpDialog kind={dialog.kind} entry={dialog.entry} dir={rpath} onClose={() => setDialog(null)}
          run={async (op) => { await must(sid, op); await loadRemote(rpath); }} />
      )}
    </div>
  );
}

function SftpDialog({ kind, entry, dir, onClose, run }: { kind: "mkdir" | "rename" | "chmod" | "symlink"; entry?: FileEntry; dir: string; onClose: () => void; run: (op: SftpOp) => Promise<void> }) {
  const [v, setV] = useState(() =>
    kind === "rename" ? entry?.name ?? ""
    : kind === "chmod" ? ((entry?.mode ?? 0o644) & 0o7777).toString(8).padStart(3, "0")
    : kind === "symlink" ? `${entry?.name ?? ""}.link`
    : "");
  const [err, setErr] = useState("");
  const title = { mkdir: t("new_folder"), rename: t("rename"), chmod: t("chmod"), symlink: t("symlink") }[kind];
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      if (kind === "mkdir") await run({ op: "mkdir", path: remoteJoin(dir, v.trim()) });
      if (kind === "rename" && entry) await run({ op: "rename", from: entry.path, to: remoteJoin(dir, v.trim()) });
      if (kind === "symlink" && entry) await run({ op: "symlink", target: entry.name, link: remoteJoin(dir, v.trim()) });
      if (kind === "chmod" && entry) {
        if (!/^[0-7]{3,4}$/.test(v)) throw new Error("mode oktal, contoh 644 atau 0755");
        await run({ op: "chmod", path: entry.path, mode: parseInt(v, 8) });
      }
      onClose();
    } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <Modal title={title} onClose={onClose}>
      <form onSubmit={submit}>
        <Field label={kind === "chmod" ? "mode" : kind === "symlink" ? t("name_prompt") : t("name_prompt")}>
          <input autoFocus value={v} onChange={(e) => setV(e.target.value)} spellCheck={false} data-testid="sftp-dialog-input" />
        </Field>
        {kind === "chmod" && <p className="dim tiny">{fmtMode(/^[0-7]{3,4}$/.test(v) ? parseInt(v, 8) : null, entry?.kind ?? "file")}</p>}
        {err && <p className="error">{err}</p>}
        <div className="row"><span className="spacer" /><button className="btn primary" disabled={!v.trim()}>{t("save")}</button></div>
      </form>
    </Modal>
  );
}
