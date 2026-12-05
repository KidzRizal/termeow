import { useCallback, useEffect, useMemo, useState } from "react";
import { api, links, onDeepLink, onExecResult, onForward, onOutput, onSessionEvent, onTransfer, onVaultLocked, type DeepLink, type AppInfo, type Host, type RecoveryChallenge, type VaultStatus } from "./api";
import { useStore } from "./store";
import { setLang, t } from "./lib/i18n";
import { applyUiTheme, themeById } from "./lib/themes";
import { bestScore } from "./lib/fuzzy";
import { neighbor } from "./lib/layout";
import { route } from "./term/registry";
import { Workspace } from "./term/Workspace";
import { CreateVault, RecoveryFlow, UnlockVault } from "./components/VaultScreens";
import { HostsPanel, NavRail } from "./components/Sidebar";
import { KeysPanel, KnownHostsPanel, SettingsPanel } from "./components/Panels";
import { ForwardsPanel, SnippetsPanel, noteEarlyForward, startForward } from "./components/M2Panels";
import { m2 } from "./api";
import { PromptDialog } from "./components/PromptDialog";
import { DeepLinkDialog } from "./components/DeepLinkDialog";
import { UpdateBanner } from "./components/UpdateBanner";
import { transferError, updateRate } from "./lib/rate";
import { Icon, Modal } from "./components/ui";

type Phase = "loading" | "create" | "locked" | "recovery" | "ready";

export function App() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [challenge, setChallenge] = useState<RecoveryChallenge | null>(null);
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [lang, setLangState] = useState("id");
  // true sampai vault dikunci pertama kali di sesi aplikasi ini
  const [startup, setStartup] = useState(true);
  const [link, setLink] = useState<DeepLink | null>(null);
  const [linkTick, setLinkTick] = useState(0);
  const st = useStore();

  const reloadStatus = useCallback(async () => {
    const s = await api.vaultStatus();
    setStatus(s);
    if (!s.exists && !s.unlocked) setPhase("create");
    else if (!s.unlocked) setPhase("locked");
    return s;
  }, []);

  const enter = useCallback(async (c: RecoveryChallenge | null) => {
    if (c) {
      setChallenge(c);
      setPhase("recovery");
      return;
    }
    await Promise.all([useStore.getState().refresh(), useStore.getState().loadSettings()]);
    const s = useStore.getState().settings!;
    setLang(s.language);
    setLangState(s.language);
    applyUiTheme(themeById(s.theme));
    api.vaultStatus().then(setStatus).catch(() => {});
    setPhase("ready");
  }, []);

  // event global dari backend
  useEffect(() => {
    applyUiTheme(themeById("meow-dark"));
    api.appInfo().then(setInfo).catch(() => {});
    reloadStatus().catch(() => setPhase("locked"));
    const offs = [
      onOutput((sid, d) => route(sid, d)),
      onSessionEvent((e) => {
        window.dispatchEvent(new CustomEvent("termeow-session", { detail: e }));
        const s = useStore.getState();
        const fw = Object.entries(s.forwards).find(([, f]) => f.sid === e.sid);
        if (fw && (e.type === "error" || e.type === "exit")) {
          const [rid, f] = fw;
          useStore.setState({ forwards: { ...s.forwards, [rid]: { ...f, status: e.type === "error" ? "error" : "stopped", message: e.type === "error" ? e.message : e.reason } } });
          return;
        }
        if (fw && e.type === "ready") return;
        const pane = s.paneBySid(e.sid);
        // Event bisa tiba sebelum pane menyimpan sid-nya (balasan invoke vs event): tunda.
        if (!pane && e.type !== "prompt" && e.type !== "host_key_saved") {
          s.deferEvent(e);
          return;
        }
        switch (e.type) {
          case "ready":
            if (pane) s.updatePane(pane.id, { status: "ready", wasReady: true });
            break;
          case "error":
            s.dropPromptsFor(e.sid);
            if (pane) s.updatePane(pane.id, { status: "error", message: e.message });
            break;
          case "exit":
            s.dropPromptsFor(e.sid);
            if (pane) s.updatePane(pane.id, { status: "exited", message: e.reason, lost: e.lost });
            // transfer yang masih berjalan di sesi ini gagal; Ulangi = resume setelah tersambung
            useStore.setState((st) => ({ transfers: st.transfers.map((x) => (x.sid === e.sid && x.status === "running" ? { ...x, status: "error", error: t("transfer_conn_lost") } : x)) }));
            break;
          case "prompt":
            s.pushPrompt({ sid: e.sid, promptId: e.prompt_id, prompt: e.prompt, paneTitle: pane?.title ?? "" });
            break;
          case "host_key_saved":
            s.refresh().catch(() => {});
            break;
        }
      }),
      onTransfer(
        (p) => useStore.setState((s) => ({ transfers: s.transfers.map((x) => (x.id === p.id ? { ...x, done: p.done, total: p.total, rate: updateRate(x.rate, p.done, performance.now()) } : x)) })),
        (d) => useStore.setState((s) => ({
          transfers: s.transfers.map((x) => (x.id === d.id ? { ...x, status: d.cancelled ? "cancelled" : d.error ? "error" : "done", error: d.error ? transferError(d.error) : undefined, done: d.error || d.cancelled ? x.done : Math.max(x.total, x.done), total: Math.max(x.total, x.done) } : x)),
        })),
      ).then((u) => () => u.forEach((f) => f())),
      onForward((e) => useStore.setState((s) => {
        const entry = Object.entries(s.forwards).find(([, f]) => f.sid === e.sid);
        if (!entry) { noteEarlyForward(e.sid, { port: e.bound_port, active: e.active }); return {}; }
        const [rid, f] = entry;
        return { forwards: { ...s.forwards, [rid]: { ...f, status: "running", port: e.bound_port ?? f.port, active: e.active ?? f.active } } };
      })),
      onExecResult((e) => window.dispatchEvent(new CustomEvent("termeow-exec", { detail: e }))),
      onDeepLink(() => setLinkTick((n) => n + 1)),
      onVaultLocked(() => {
        setStartup(false);
        useStore.getState().resetSessions();
        reloadStatus();
      }),
    ];
    return () => { offs.forEach((p) => p.then((u) => u())); };
  }, [reloadStatus]);

  // deeplink: diambil hanya saat vault terbuka (link tetap menunggu di backend saat terkunci)
  useEffect(() => {
    if (phase !== "ready") return;
    links.take().then((r) => {
      if (!r) return;
      if ("Ok" in r) setLink(r.Ok);
      else useStore.getState().notify(t("link_invalid", { msg: r.Err }), "err");
    }).catch(() => {});
  }, [phase, linkTick]);

  // aktivitas pengguna -> reset timer auto-lock (throttle 30 s)
  useEffect(() => {
    if (phase !== "ready") return;
    let last = 0;
    const touch = () => {
      const now = Date.now();
      if (now - last > 30_000) { last = now; api.vaultTouch().catch(() => {}); }
    };
    window.addEventListener("keydown", touch, true);
    window.addEventListener("mousedown", touch, true);
    return () => { window.removeEventListener("keydown", touch, true); window.removeEventListener("mousedown", touch, true); };
  }, [phase]);

  const lock = useCallback(async () => {
    await api.vaultLock();
    setStartup(false);
    useStore.getState().resetSessions();
    await reloadStatus();
  }, [reloadStatus]);

  const connectHost = useCallback((h: Host) => {
    st.openTab({ title: h.alias, origin: { kind: "host", hostId: h.id } });
    // rule port forwarding auto-start untuk host ini (07 §3: PF auto-start)
    m2.pfList()
      .then((rules) => {
        const fw = useStore.getState().forwards;
        for (const r of rules) {
          const cur = fw[r.id];
          if (r.host_id === h.id && r.auto_start && !(cur && (cur.status === "running" || cur.status === "starting"))) startForward(r);
        }
      })
      .catch(() => {});
  }, [st]);
  const openSftp = useCallback((h: Host) => st.openTab({ title: `SFTP · ${h.alias}`, origin: { kind: "sftp", hostId: h.id } }), [st]);
  const openLocal = useCallback(() => {
    const shell = useStore.getState().settings?.default_local_shell ?? null;
    st.openTab({ title: (shell ?? info?.default_shell ?? "local").split(/[\\/]/).pop()!.replace(/\.exe$/i, ""), origin: { kind: "local", shell } });
  }, [st, info]);
  const quick = useCallback((spec: string) => st.openTab({ title: spec, origin: { kind: "quick", spec } }), [st]);

  // shortcut global (07 bagian 4.4)
  useEffect(() => {
    if (phase !== "ready") return;
    const k = (e: KeyboardEvent) => {
      const s = useStore.getState();
      const tab = s.tabs.find((x) => x.id === s.activeTab);
      const cs = e.ctrlKey && e.shiftKey;
      let hit = true;
      if (e.ctrlKey && !e.shiftKey && e.code === "KeyK") useStore.setState({ paletteOpen: true });
      else if (e.ctrlKey && !e.shiftKey && e.code === "KeyT") useStore.setState({ paletteOpen: true });
      else if (e.ctrlKey && !e.shiftKey && e.code === "KeyL") lock();
      else if (cs && e.code === "KeyD") s.splitPane("row");
      else if (cs && e.code === "KeyE") s.splitPane("col");
      else if (cs && e.code === "KeyB") s.toggleBroadcast();
      else if (cs && e.code === "KeyW" && tab) s.closePane(tab.focused);
      else if (cs && e.code === "KeyS") s.setView("snippets");
      else if (e.ctrlKey && (e.code === "Tab" || e.code === "PageDown" || e.code === "PageUp") && s.tabs.length) {
        const i = s.tabs.findIndex((x) => x.id === s.activeTab);
        const d = e.code === "PageUp" || (e.code === "Tab" && e.shiftKey) ? -1 : 1;
        s.setActiveTab(s.tabs[(i + d + s.tabs.length) % s.tabs.length].id);
      } else if (e.altKey && (e.code === "ArrowRight" || e.code === "ArrowLeft") && tab) {
        s.focusPane(tab.id, neighbor(tab.root, tab.focused, e.code === "ArrowRight" ? 1 : -1));
      } else hit = false;
      if (hit) { e.preventDefault(); e.stopPropagation(); }
    };
    window.addEventListener("keydown", k, true);
    return () => window.removeEventListener("keydown", k, true);
  }, [phase, lock]);

  if (phase === "loading") return <div className="center-screen dim">…</div>;
  if (phase === "create") return <CreateVault status={status} lang={lang} onLang={setLangState} onCreated={(c) => { setChallenge(c); setPhase("recovery"); }} />;
  if (phase === "recovery" && challenge) return <RecoveryFlow challenge={challenge} onDone={() => { setChallenge(null); enter(null); }} />;
  if (phase === "locked" && status) return <UnlockVault status={status} onUnlocked={enter} allowAuto={startup} />;

  const panel =
    st.view === "hosts" ? <HostsPanel onConnect={connectHost} onLocal={openLocal} onQuick={quick} onSftp={openSftp} />
    : st.view === "snippets" ? <SnippetsPanel />
    : st.view === "forwards" ? <ForwardsPanel />
    : st.view === "keys" ? <KeysPanel />
    : st.view === "known" ? <KnownHostsPanel />
    : <SettingsPanel info={info} dataDir={status?.data_dir ?? ""} status={status} onStatus={() => { api.vaultStatus().then(setStatus).catch(() => {}); }} />;

  return (
    <div className="app">
      <NavRail onLock={lock} />
      {st.sidebarOpen && <aside className="sidebar">{panel}</aside>}
      <main className="main">
        {st.tabs.length ? (
          <Workspace onNewTab={() => useStore.setState({ paletteOpen: true })} />
        ) : (
          <Home onLocal={openLocal} onNewHost={() => { st.setView("hosts"); setTimeout(() => (document.querySelector("[data-testid=new-host]") as HTMLButtonElement | null)?.click(), 0); }} />
        )}
        <StatusBar />
      </main>
      <UpdateBanner />
      {link && <DeepLinkDialog link={link} onClose={() => setLink(null)} onHost={connectHost} onQuick={quick} />}
      {st.prompts[0] && <PromptDialog key={st.prompts[0].promptId} p={st.prompts[0]} />}
      {st.paletteOpen && <Palette onClose={() => useStore.setState({ paletteOpen: false })} onHost={connectHost} onLocal={openLocal} onQuick={quick} onLock={lock} />}
      {st.toast && <div className={`toast ${st.toast.kind}`} role="status">{st.toast.text}</div>}
    </div>
  );
}

function Home({ onLocal, onNewHost }: { onLocal: () => void; onNewHost: () => void }) {
  return (
    <div className="home">
      <img src="/icon.png" alt="" width={96} height={96} />
      <h1>Termeow</h1>
      <p className="dim">{t("app_tagline")}</p>
      <div className="row center">
        <button className="btn primary" onClick={onNewHost}><Icon name="plus" /> {t("new_host")}</button>
        <button className="btn" onClick={onLocal}><Icon name="terminal" /> {t("local_terminal")}</button>
      </div>
      <p className="dim small kbd-hints">
        <kbd>Ctrl</kbd>+<kbd>K</kbd> palette · <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>D</kbd>/<kbd>E</kbd> split · <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>F</kbd> {t("find").replace("…", "")} · <kbd>Ctrl</kbd>+<kbd>L</kbd> {t("lock").toLowerCase()}
      </p>
    </div>
  );
}

function StatusBar() {
  const panes = useStore((s) => s.panes);
  const tabs = useStore((s) => s.tabs);
  const activeTab = useStore((s) => s.activeTab);
  const ready = Object.values(panes).filter((p) => p.status === "ready").length;
  const bc = tabs.find((x) => x.id === activeTab)?.broadcast;
  return (
    <footer className="statusbar">
      <span>🔒 {t("vault_protected")}</span>
      <span>{t("sessions_active", { n: ready })}</span>
      {bc && <span className="bc">● Broadcast</span>}
      <span className="spacer" />
      <span className="dim">Ctrl+K</span>
    </footer>
  );
}

function Palette({ onClose, onHost, onLocal, onQuick, onLock }: { onClose: () => void; onHost: (h: Host) => void; onLocal: () => void; onQuick: (s: string) => void; onLock: () => void }) {
  const st = useStore();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const items = useMemo(() => {
    const cmds: { label: string; hint?: string; run: () => void }[] = [
      { label: t("local_terminal"), hint: ">_", run: onLocal },
      { label: t("split_right"), hint: "Ctrl+Shift+D", run: () => st.splitPane("row") },
      { label: t("split_down"), hint: "Ctrl+Shift+E", run: () => st.splitPane("col") },
      { label: "Broadcast", hint: "Ctrl+Shift+B", run: () => st.toggleBroadcast() },
      { label: t("new_host"), run: () => { st.setView("hosts"); setTimeout(() => (document.querySelector("[data-testid=new-host]") as HTMLButtonElement | null)?.click(), 0); } },
      { label: t("snippets"), hint: "Ctrl+Shift+S", run: () => st.setView("snippets") },
      { label: t("port_forwarding"), run: () => st.setView("forwards") },
      { label: t("keys"), run: () => st.setView("keys") },
      { label: t("known_hosts"), run: () => st.setView("known") },
      { label: t("settings"), run: () => st.setView("settings") },
      { label: t("lock"), hint: "Ctrl+L", run: onLock },
    ];
    const hostItems = st.data.hosts.map((h) => ({ label: h.alias, hint: h.protocol === "ssh" ? h.address : t("local_terminal"), run: () => onHost(h), fields: [h.alias, h.address, h.username] }));
    const scored = [
      ...hostItems.map((h) => ({ ...h, s: bestScore(q, h.fields) })),
      ...cmds.map((c) => ({ ...c, s: bestScore(q, [c.label]) })),
    ].filter((x) => x.s !== null);
    if (q.trim()) scored.sort((a, b) => b.s! - a.s!);
    const out: { label: string; hint?: string; run: () => void }[] = scored.slice(0, 40);
    if (/^[^\s@]+@[^\s@]+$/.test(q.trim())) out.unshift({ label: `${t("quick_connect")}: ${q.trim()}`, hint: "SSH", run: () => onQuick(q.trim()) });
    return out;
  }, [q, st, onHost, onLocal, onQuick, onLock]);
  const run = (i: number) => { const it = items[i]; if (it) { onClose(); it.run(); } };
  return (
    <Modal title="" onClose={onClose}>
      <input
        className="palette-input"
        autoFocus
        value={q}
        placeholder={t("palette_ph")}
        onChange={(e) => { setQ(e.target.value); setSel(0); }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") { e.preventDefault(); setSel(Math.min(sel + 1, items.length - 1)); }
          if (e.key === "ArrowUp") { e.preventDefault(); setSel(Math.max(sel - 1, 0)); }
          if (e.key === "Enter") run(sel);
        }}
      />
      <div className="palette-list" role="listbox">
        {items.map((it, i) => (
          <div key={i} role="option" aria-selected={i === sel} className={`palette-item ${i === sel ? "on" : ""}`} onMouseEnter={() => setSel(i)} onClick={() => run(i)}>
            <span>{it.label}</span>
            {it.hint && <span className="dim small">{it.hint}</span>}
          </div>
        ))}
      </div>
    </Modal>
  );
}
