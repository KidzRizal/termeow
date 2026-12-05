// Tab + split view (TRM-01, TRM-02, TRM-03).
import { useRef } from "react";
import { useStore, type Tab } from "../store";
import { leaves, setRatio, type PaneNode } from "../lib/layout";
import { TerminalPane } from "./TerminalPane";
import { SftpTab } from "../components/Sftp";
import { Icon } from "../components/ui";
import { t } from "../lib/i18n";

function Node({ node, tab, active }: { node: PaneNode; tab: Tab; active: boolean }) {
  const panes = useStore((s) => s.panes);
  const setRoot = useStore((s) => s.setRoot);
  const box = useRef<HTMLDivElement>(null);
  if (node.kind === "leaf") {
    const p = panes[node.id];
    if (!p) return null;
    if (p.origin.kind === "sftp") return <SftpTab pane={p} active={active} />;
    return <TerminalPane pane={p} tabId={tab.id} active={active} focused={tab.focused === node.id} />;
  }
  const startDrag = (e: React.MouseEvent) => {
    e.preventDefault();
    const r = box.current!.getBoundingClientRect();
    const move = (ev: MouseEvent) => {
      const ratio = node.dir === "row" ? (ev.clientX - r.left) / r.width : (ev.clientY - r.top) / r.height;
      const cur = useStore.getState().tabs.find((x) => x.id === tab.id);
      if (cur) setRoot(tab.id, setRatio(cur.root, node.id, ratio));
    };
    const up = () => { window.removeEventListener("mousemove", move); window.removeEventListener("mouseup", up); };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };
  return (
    <div ref={box} className={`split ${node.dir}`}>
      <div className="split-child" style={{ flexBasis: `${node.ratio * 100}%` }}><Node node={node.a} tab={tab} active={active} /></div>
      <div className={`splitter ${node.dir}`} onMouseDown={startDrag} role="separator" aria-orientation={node.dir === "row" ? "vertical" : "horizontal"} />
      <div className="split-child" style={{ flexBasis: `${(1 - node.ratio) * 100}%` }}><Node node={node.b} tab={tab} active={active} /></div>
    </div>
  );
}

const DOT: Record<string, string> = { connecting: "dot-wait", ready: "dot-ok", error: "dot-err", exited: "dot-off" };

export function Workspace({ onNewTab }: { onNewTab: () => void }) {
  const tabs = useStore((s) => s.tabs);
  const activeTab = useStore((s) => s.activeTab);
  const panes = useStore((s) => s.panes);
  const st = useStore();
  const active = tabs.find((x) => x.id === activeTab);
  return (
    <div className="workspace">
      <div className="tabbar" role="tablist">
        {tabs.map((tab) => {
          const ls = leaves(tab.root);
          const fp = panes[tab.focused] ?? panes[ls[0]];
          return (
            <div
              key={tab.id}
              role="tab"
              aria-selected={tab.id === activeTab}
              className={`tab ${tab.id === activeTab ? "active" : ""}`}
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
      <div className="tab-bodies">
        {tabs.map((tab) => (
          <div key={tab.id} className="tab-body" style={{ display: tab.id === activeTab ? "flex" : "none" }}>
            <Node node={tab.root} tab={tab} active={tab.id === activeTab} />
          </div>
        ))}
      </div>
    </div>
  );
}
