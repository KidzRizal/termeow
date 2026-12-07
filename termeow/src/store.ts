import type { RateState } from "./lib/rate";
import { create } from "zustand";
import { api, type AllData, type Prompt, type SessionEvent, type Settings } from "./api";
import { leaves, nid, remove, split, type Dir, type PaneNode } from "./lib/layout";

export type PaneStatus = "connecting" | "ready" | "error" | "exited";
export interface Pane {
  id: string;
  sid: number | null;
  title: string;
  /** cara membuka ulang (reconnect) */
  origin:
    | { kind: "host"; hostId: string }
    | { kind: "local"; shell: string | null }
    | { kind: "quick"; spec: string }
    | { kind: "sftp"; hostId: string };
  status: PaneStatus;
  message?: string;
  /** Koneksi hilang (bukan shell selesai) -> kandidat auto-reconnect. */
  lost?: boolean;
  /** Pernah mencapai status ready sejak dibuka/dihubungkan ulang. */
  wasReady?: boolean;
}
export interface Tab { id: string; root: PaneNode; focused: string; broadcast: boolean }
export interface PendingPrompt { sid: number; promptId: number; prompt: Prompt; paneTitle: string }

export type View = "hosts" | "snippets" | "forwards" | "keys" | "known" | "settings";

/** Transfer SFTP yang sedang/sudah berjalan (SFT-03). */
export interface Transfer {
  id: number;
  sid: number;
  /** pane SFTP pemilik; tetap sama saat sesi tersambung ulang (sid berubah) */
  pane: string;
  dir: "up" | "down";
  name: string;
  local: string;
  remote: string;
  done: number;
  total: number;
  /** estimasi kecepatan (byte/detik, EWMA) */
  rate?: RateState;
  status: "running" | "done" | "error" | "cancelled";
  error?: string;
}
/** Port forward yang aktif: rule id -> status sesi. */
export interface ForwardRun { sid: number; port?: number; active: number; status: "starting" | "running" | "error" | "stopped"; message?: string }

interface State {
  data: AllData;
  settings: Settings | null;
  tabs: Tab[];
  activeTab: string | null;
  panes: Record<string, Pane>;
  prompts: PendingPrompt[];
  view: View;
  sidebarOpen: boolean;
  paletteOpen: boolean;
  /** dashboard host tampil di area utama (tab tetap hidup di belakang) */
  dashboard: boolean;
  toast: { text: string; kind: "ok" | "err" } | null;
  transfers: Transfer[];
  forwards: Record<string, ForwardRun>;

  refresh: () => Promise<void>;
  loadSettings: () => Promise<void>;
  setView: (v: View) => void;
  notify: (text: string, kind?: "ok" | "err") => void;

  openTab: (pane: Omit<Pane, "id" | "status" | "sid">) => string;
  splitPane: (dir: Dir, pane?: Omit<Pane, "id" | "status" | "sid">) => string | null;
  closePane: (paneId: string) => void;
  closeTab: (tabId: string) => void;
  focusPane: (tabId: string, paneId: string) => void;
  setActiveTab: (id: string) => void;
  updatePane: (paneId: string, p: Partial<Pane>) => void;
  setRoot: (tabId: string, root: PaneNode) => void;
  toggleBroadcast: () => void;
  paneBySid: (sid: number) => Pane | undefined;
  tabOfPane: (paneId: string) => Tab | undefined;
  pushPrompt: (p: PendingPrompt) => void;
  popPrompt: (promptId: number) => void;
  dropPromptsFor: (sid: number) => void;
  resetSessions: () => void;
  /** Event status untuk sid yang belum ditempel ke pane. */
  deferred: Map<number, SessionEvent>;
  deferEvent: (e: SessionEvent) => void;
}

const empty: AllData = { hosts: [], groups: [], tags: [], identities: [], keys: [], known_hosts: [] };

export const useStore = create<State>((set, get) => ({
  data: empty,
  settings: null,
  tabs: [],
  activeTab: null,
  panes: {},
  prompts: [],
  view: "hosts",
  sidebarOpen: true,
  paletteOpen: false,
  dashboard: true,
  toast: null,
  transfers: [],
  forwards: {},

  refresh: async () => set({ data: await api.listAll() }),
  loadSettings: async () => set({ settings: await api.getSettings() }),
  setView: (view) => set({ view, sidebarOpen: true }),
  notify: (text, kind = "ok") => {
    set({ toast: { text, kind } });
    setTimeout(() => get().toast?.text === text && set({ toast: null }), 3500);
  },

  openTab: (pane) => {
    const paneId = nid("p");
    const tab: Tab = { id: nid("t"), root: { kind: "leaf", id: paneId }, focused: paneId, broadcast: false };
    set((s) => ({
      tabs: [...s.tabs, tab],
      activeTab: tab.id,
      dashboard: false,
      panes: { ...s.panes, [paneId]: { ...pane, id: paneId, sid: null, status: "connecting" } },
    }));
    return paneId;
  },
  splitPane: (dir, pane) => {
    const s = get();
    const tab = s.tabs.find((t) => t.id === s.activeTab);
    if (!tab) return null;
    const src = s.panes[tab.focused];
    const p = pane ?? (src ? { title: src.title, origin: src.origin } : null);
    if (!p) return null;
    const paneId = nid("p");
    const root = split(tab.root, tab.focused, dir, paneId);
    if (leaves(root).length === leaves(tab.root).length) return null; // batas 4x4
    set({
      tabs: s.tabs.map((t) => (t.id === tab.id ? { ...t, root, focused: paneId } : t)),
      panes: { ...s.panes, [paneId]: { ...p, id: paneId, sid: null, status: "connecting" } },
    });
    return paneId;
  },
  closePane: (paneId) => {
    const s = get();
    const tab = s.tabs.find((t) => leaves(t.root).includes(paneId));
    const pane = s.panes[paneId];
    if (pane?.sid != null) api.close(pane.sid).catch(() => {});
    const panes = { ...s.panes };
    delete panes[paneId];
    if (!tab) return set({ panes });
    const root = remove(tab.root, paneId);
    if (!root) {
      const tabs = s.tabs.filter((t) => t.id !== tab.id);
      const idx = s.tabs.findIndex((t) => t.id === tab.id);
      const next = s.activeTab === tab.id ? (tabs[Math.min(idx, tabs.length - 1)]?.id ?? null) : s.activeTab;
      return set({ panes, tabs, activeTab: next, dashboard: s.dashboard || tabs.length === 0 });
    }
    const focused = tab.focused === paneId ? leaves(root)[0] : tab.focused;
    set({ panes, tabs: s.tabs.map((t) => (t.id === tab.id ? { ...t, root, focused } : t)) });
  },
  closeTab: (tabId) => {
    const tab = get().tabs.find((t) => t.id === tabId);
    if (tab) for (const p of leaves(tab.root)) get().closePane(p);
  },
  focusPane: (tabId, paneId) =>
    set((s) => ({ tabs: s.tabs.map((t) => (t.id === tabId ? { ...t, focused: paneId } : t)) })),
  setActiveTab: (id) => set({ activeTab: id, dashboard: false }),
  updatePane: (paneId, p) => {
    set((s) => (s.panes[paneId] ? { panes: { ...s.panes, [paneId]: { ...s.panes[paneId], ...p } } } : {}));
    // sid baru ditempel: terapkan event status yang tiba lebih dulu
    if (p.sid != null) {
      const ev = get().deferred.get(p.sid);
      if (ev) {
        get().deferred.delete(p.sid);
        const patch: Partial<Pane> =
          ev.type === "ready" ? { status: "ready", wasReady: true }
          : ev.type === "error" ? { status: "error", message: ev.message }
          : ev.type === "exit" ? { status: "exited", message: ev.reason, lost: ev.lost }
          : {};
        set((s) => (s.panes[paneId] ? { panes: { ...s.panes, [paneId]: { ...s.panes[paneId], ...patch } } } : {}));
      }
    }
  },
  setRoot: (tabId, root) => set((s) => ({ tabs: s.tabs.map((t) => (t.id === tabId ? { ...t, root } : t)) })),
  toggleBroadcast: () =>
    set((s) => ({ tabs: s.tabs.map((t) => (t.id === s.activeTab ? { ...t, broadcast: !t.broadcast } : t)) })),
  paneBySid: (sid) => Object.values(get().panes).find((p) => p.sid === sid),
  tabOfPane: (paneId) => get().tabs.find((t) => leaves(t.root).includes(paneId)),
  pushPrompt: (p) => set((s) => ({ prompts: [...s.prompts, p] })),
  popPrompt: (promptId) => set((s) => ({ prompts: s.prompts.filter((p) => p.promptId !== promptId) })),
  dropPromptsFor: (sid) => set((s) => ({ prompts: s.prompts.filter((p) => p.sid !== sid) })),
  resetSessions: () => set({ data: empty, prompts: [], dashboard: true }),
  deferred: new Map(),
  deferEvent: (e) => {
    const d = get().deferred;
    // status terakhir menang; error/exit tidak boleh ditimpa ready
    const prev = d.get(e.sid);
    if (!prev || prev.type === "ready") d.set(e.sid, e);
    if (d.size > 256) d.delete(d.keys().next().value!);
  },
}));
