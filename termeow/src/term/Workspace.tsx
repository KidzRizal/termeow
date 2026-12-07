// Tab + split view (TRM-01, TRM-02, TRM-03).
import { useRef } from "react";
import { useStore, type Tab } from "../store";
import { leaves, rects, setRatio, type SplitterRect } from "../lib/layout";
import { TerminalPane } from "./TerminalPane";
import { SftpTab } from "../components/Sftp";
import { Icon } from "../components/ui";
import { t } from "../lib/i18n";

/**
 * Isi satu tab: pane dirender sebagai daftar DATAR berposisi absolut (key = id pane).
 * Sebelumnya pohon split dirender bersarang, sehingga split/close mengubah struktur DOM dan
 * React me-remount terminal yang sudah ada: shell lama mati, shell baru dibuka dengan
 * ukuran default 80x24 dan isi lama hilang.
 */
function TabPanes({ tab, active }: { tab: Tab; active: boolean }) {
  const panes = useStore((s) => s.panes);
  const setRoot = useStore((s) => s.setRoot);
  const box = useRef<HTMLDivElement>(null);
  const { panes: pr, splitters } = rects(tab.root);
  const pct = (v: number) => `${v * 100}%`;
  const startDrag = (sp: SplitterRect) => (e: React.MouseEvent) => {
    e.preventDefault();
    const outer = box.current!.getBoundingClientRect();
    const px = { left: outer.left + sp.parent.x * outer.width, top: outer.top + sp.parent.y * outer.height, width: sp.parent.w * outer.width, height: sp.parent.h * outer.height };
    document.body.classList.add(sp.dir === "row" ? "dragging-col" : "dragging-row");
    const move = (ev: MouseEvent) => {
      const ratio = sp.dir === "row" ? (ev.clientX - px.left) / px.width : (ev.clientY - px.top) / px.height;
      const cur = useStore.getState().tabs.find((x) => x.id === tab.id);
      if (cur) setRoot(tab.id, setRatio(cur.root, sp.id, ratio));
    };
    const up = () => {
      document.body.classList.remove("dragging-col", "dragging-row");
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };
  const multi = pr.length > 1;
  return (
    <div ref={box} className={`tab-panes ${multi ? "multi" : ""}`}>
      {pr.map((r) => {
        const p = panes[r.id];
        if (!p) return null;
        return (
          <div key={r.id} className="pane-slot" style={{ left: pct(r.x), top: pct(r.y), width: pct(r.w), height: pct(r.h) }}>
            {p.origin.kind === "sftp"
              ? <SftpTab pane={p} active={active} />
              : <TerminalPane pane={p} tabId={tab.id} active={active} focused={tab.focused === r.id} />}
          </div>
        );
      })}
      {splitters.map((sp) => (
        <div
          key={sp.id}
          className={`splitter ${sp.dir}`}
          onMouseDown={startDrag(sp)}
          role="separator"
          aria-orientation={sp.dir === "row" ? "vertical" : "horizontal"}
          style={sp.dir === "row"
            ? { left: pct(sp.at), top: pct(sp.parent.y), height: pct(sp.parent.h) }
            : { top: pct(sp.at), left: pct(sp.parent.x), width: pct(sp.parent.w) }}
        />
      ))}
    </div>
  );
}

const DOT: Record<string, string> = { connecting: "dot-wait", ready: "dot-ok", error: "dot-err", exited: "dot-off" };

export function Workspace({ onNewTab }: { onNewTab: () => void }) {
  const tabs = useStore((s) => s.tabs);
  const activeTab = useStore((s) => s.activeTab);
  const panes = useStore((s) => s.panes);
  const st = useStore();
  const dashboard = useStore((s) => s.dashboard);
  const active = dashboard ? undefined : tabs.find((x) => x.id === activeTab);
  return (
    <div className={`workspace ${dashboard ? "with-dash" : ""}`}>
      <div className="tabbar" role="tablist">
        <div role="tab" aria-selected={dashboard} className={`tab home-tab ${dashboard ? "active" : ""}`} onClick={() => useStore.setState({ dashboard: true })} title={`${t("dashboard")} (Ctrl+Shift+H)`}>
          <Icon name="grid" /><span className="tab-title">{t("hosts")}</span>
        </div>
        {tabs.map((tab) => {
          const ls = leaves(tab.root);
          const fp = panes[tab.focused] ?? panes[ls[0]];
          return (
            <div
              key={tab.id}
              role="tab"
              aria-selected={tab.id === activeTab}
              className={`tab ${tab.id === activeTab && !dashboard ? "active" : ""}`}
              onMouseDown={(e) => { if (e.button === 1) { e.preventDefault(); st.closeTab(tab.id); } }}
              onClick={() => st.setActiveTab(tab.id)}
              title={fp?.title}
            >
              <span className={`dot ${DOT[fp?.status ?? "exited"]}`} />
              <span className="tab-title">{fp?.title ?? "…"}{ls.length > 1 ? ` (${ls.length})` : ""}</span>
              {tab.broadcast && <span className="badge">B</span>}
              <button className="tab-x" aria-label={t("close_tab")} onClick={(e) => { e.stopPropagation(); st.closeTab(tab.id); }}>✕</button>
            </div>
          );
        })}
        <button className="icon-btn tab-new" title={`${t("new_tab")} (Ctrl+T)`} onClick={onNewTab}><Icon name="plus" /></button>
        <span className="spacer" />
        {active && (
          <div className="tab-tools">
            {(() => {
              const fp = panes[active.focused];
              const hid = fp && (fp.origin.kind === "host" || fp.origin.kind === "sftp") ? fp.origin.hostId : null;
              return hid && fp.origin.kind === "host" ? (
                <button className="icon-btn" title={t("open_sftp")} data-testid="open-sftp" onClick={() => st.openTab({ title: `SFTP · ${fp.title}`, origin: { kind: "sftp", hostId: hid } })}><Icon name="folder" /></button>
              ) : null;
            })()}
            <button className="icon-btn" title={`${t("split_right")} (Ctrl+Shift+D)`} onClick={() => st.splitPane("row")}><Icon name="split_r" /></button>
            <button className="icon-btn" title={`${t("split_down")} (Ctrl+Shift+E)`} onClick={() => st.splitPane("col")}><Icon name="split_d" /></button>
            <button className={`icon-btn ${active.broadcast ? "on" : ""}`} title="Broadcast (Ctrl+Shift+B)" onClick={() => st.toggleBroadcast()}><Icon name="broadcast" /></button>
          </div>
        )}
      </div>
      <div className="tab-bodies" style={dashboard ? { display: "none" } : undefined}>
        {tabs.map((tab) => (
          <div key={tab.id} className="tab-body" style={{ display: tab.id === activeTab ? "flex" : "none" }}>
            <TabPanes tab={tab} active={tab.id === activeTab && !dashboard} />
          </div>
        ))}
      </div>
    </div>
  );
}
