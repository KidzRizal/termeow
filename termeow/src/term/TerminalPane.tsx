import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { Unicode11Addon } from "@xterm/addon-unicode11";
import { api, errMsg } from "../api";
import { useStore, type Pane } from "../store";
import { themeById } from "../lib/themes";
import { termFontStack } from "../lib/fonts";
import { t } from "../lib/i18n";
import { attach, detach } from "./registry";
import { leaves } from "../lib/layout";
import { MAX_RECONNECT, reconnectDelay, shouldAutoReconnect } from "../lib/reconnect";

const enc = new TextEncoder();

function openFor(p: Pane, cols: number, rows: number) {
  switch (p.origin.kind) {
    case "host": return api.openHost(p.origin.hostId, cols, rows);
    case "local": return api.openLocal(p.origin.shell, cols, rows);
    case "quick": return api.quickConnect(p.origin.spec, cols, rows);
    case "sftp": throw new Error("bukan pane terminal");
  }
}

/** Kirim input: ke pane ini, atau ke semua pane di tab jika broadcast aktif. */
function sendInput(paneId: string, data: string) {
  const s = useStore.getState();
  const tab = s.tabOfPane(paneId);
  const targets = tab?.broadcast ? leaves(tab.root) : [paneId];
  for (const id of targets) {
    const sid = s.panes[id]?.sid;
    // "connecting" juga dikirim: balasan query terminal (DA1/DSR dari fish, vim) bisa muncul
    // sebelum event ready tiba; bila dibuang shell menunggu hingga timeout.
    const st = s.panes[id]?.status;
    if (sid != null && (st === "ready" || st === "connecting")) api.write(sid, data).catch(() => {});
  }
}

export function TerminalPane({ pane, tabId, active, focused }: { pane: Pane; tabId: string; active: boolean; focused: boolean }) {
  const host = useRef<HTMLDivElement>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);
  const settings = useStore((s) => s.settings);
  const updatePane = useStore((s) => s.updatePane);
  const focusPane = useStore((s) => s.focusPane);
  const [search, setSearch] = useState<string | null>(null);
  const [pasteAsk, setPasteAsk] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  // auto-reconnect: jumlah percobaan beruntun & hitung mundur
  const [retries, setRetries] = useState(0);
  const [countdown, setCountdown] = useState<number | null>(null);

  // buat terminal sekali per pane
  useEffect(() => {
    const st = useStore.getState().settings;
    const term = new Terminal({
      allowProposedApi: true,
      fontFamily: termFontStack(st?.font_family),
      fontSize: st?.font_size ?? 14,
      scrollback: st?.scrollback ?? 10000,
      cursorBlink: st?.cursor_blink ?? true,
      theme: themeById(st?.theme ?? "meow-dark").term,
      macOptionIsMeta: true,
      // glyph Nerd Font/powerline yang lebih lebar dari sel tidak menimpa karakter sebelah
      rescaleOverlappingGlyphs: true,
      customGlyphs: true,
      drawBoldTextInBrightColors: false,
      rightClickSelectsWord: true,
      screenReaderMode: false,
    });
    const fit = new FitAddon();
    const search = new SearchAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    term.loadAddon(new WebLinksAddon());
    const u = new Unicode11Addon();
    term.loadAddon(u);
    term.unicode.activeVersion = "11";
    term.open(host.current!);
    termRef.current = term;
    fitRef.current = fit;
    searchRef.current = search;
    try { fit.fit(); } catch { /* belum terlihat */ }
    // Font web/sistem bisa selesai dimuat setelah xterm mengukur sel -> ukur ulang agar kolom tidak geser.
    const remeasure = () => {
      if (!termRef.current) return;
      const f = term.options.fontFamily;
      term.options.fontFamily = f + " ";
      term.options.fontFamily = f;
      try { fit.fit(); } catch { /* */ }
    };
    const fontSize = st?.font_size ?? 14;
    Promise.all(termFontStack(st?.font_family).split(",").slice(0, 3).map((f) => document.fonts.load(`${fontSize}px ${f.trim()}`).catch(() => null)))
      .then(remeasure);
    document.fonts.addEventListener?.("loadingdone", remeasure);

    term.onData((d) => sendInput(pane.id, d));
    term.onBinary((d) => sendInput(pane.id, d));
    term.onResize(({ cols, rows }) => {
      const sid = useStore.getState().panes[pane.id]?.sid;
      if (sid != null) api.resize(sid, cols, rows).catch(() => {});
    });
    term.onSelectionChange(() => {
      if (useStore.getState().settings?.copy_on_select && term.hasSelection()) navigator.clipboard.writeText(term.getSelection()).catch(() => {});
    });
    term.attachCustomKeyEventHandler((e) => {
      if (e.type !== "keydown") return true;
      const ctrlShift = e.ctrlKey && e.shiftKey;
      if (ctrlShift && e.code === "KeyC") {
        if (term.hasSelection()) navigator.clipboard.writeText(term.getSelection()).catch(() => {});
        return false;
      }
      if ((ctrlShift && e.code === "KeyV") || (e.shiftKey && e.code === "Insert")) {
        navigator.clipboard.readText().then((txt) => doPaste(txt)).catch(() => {});
        return false;
      }
      if (ctrlShift && e.code === "KeyF") {
        setSearch("");
        return false;
      }
      // Ctrl+C dengan seleksi = salin (tanpa seleksi diteruskan sebagai SIGINT)
      if (e.ctrlKey && !e.shiftKey && e.code === "KeyC" && term.hasSelection()) {
        navigator.clipboard.writeText(term.getSelection()).catch(() => {});
        term.clearSelection();
        return false;
      }
      if (e.ctrlKey && !e.shiftKey && e.code === "KeyV") {
        navigator.clipboard.readText().then((txt) => doPaste(txt)).catch(() => {});
        return false;
      }
      // biarkan shortcut aplikasi lewat
      if (e.ctrlKey && (e.code === "KeyK" || e.code === "KeyT" || e.code === "Tab" || e.code === "PageUp" || e.code === "PageDown")) return false;
      if (ctrlShift && ["KeyD", "KeyE", "KeyB", "KeyW", "KeyS"].includes(e.code)) return false;
      return true;
    });
    // klik kanan: paste (gaya terminal Windows) bila tidak ada seleksi
    const ctx = (e: MouseEvent) => {
      e.preventDefault();
      if (term.hasSelection()) {
        navigator.clipboard.writeText(term.getSelection()).catch(() => {});
        term.clearSelection();
      } else navigator.clipboard.readText().then((txt) => doPaste(txt)).catch(() => {});
    };
    host.current!.addEventListener("contextmenu", ctx);

    function doPaste(txt: string) {
      if (!txt) return;
      const norm = txt.replace(/\r?\n/g, "\r");
      const lines = norm.split("\r").filter((l, i, a) => l.length || i < a.length - 1).length;
      if (useStore.getState().settings?.confirm_multiline_paste && norm.includes("\r") && lines > 1) setPasteAsk(norm);
      else term.paste(txt);
    }

    return () => {
      host.current?.removeEventListener("contextmenu", ctx);
      document.fonts.removeEventListener?.("loadingdone", remeasure);
      term.dispose();
      termRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pane.id]);

  // buka sesi (ulang saat reconnect)
  useEffect(() => {
    const term = termRef.current!;
    let cancelled = false;
    let mySid: number | null = null;
    const label = pane.title;
    if (attempt > 0) term.write(`\r\n\x1b[2m— ${t("reconnect")} —\x1b[0m\r\n`);
    // terminal lokal: langsung tampilkan shell tanpa baris status (seperti emulator terminal biasa)
    if (pane.origin.kind !== "local") term.write(`\x1b[38;5;215m${t("connecting", { name: label })}\x1b[0m\r\n`);
    updatePane(pane.id, { status: "connecting", message: undefined, sid: null, lost: false, wasReady: false });
    openFor(pane, term.cols, term.rows)
      .then((o) => {
        if (cancelled) {
          api.close(o.sid).catch(() => {});
          return;
        }
        mySid = o.sid;
        // sid dipasang dulu: output awal yang di-flush attach() bisa memicu balasan query (DA1) via onData
        updatePane(pane.id, { title: pane.title || o.title });
        updatePane(pane.id, { sid: o.sid });
        attach(o.sid, term);
      })
      .catch((e) => {
        term.write(`\x1b[31m${errMsg(e)}\x1b[0m\r\n`);
        updatePane(pane.id, { status: "error", message: errMsg(e) });
      });
    return () => {
      cancelled = true;
      if (mySid != null) {
        detach(mySid);
        api.close(mySid).catch(() => {});
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pane.id, attempt]);

  // setting berubah -> terapkan
  useEffect(() => {
    const term = termRef.current;
    if (!term || !settings) return;
    term.options.fontFamily = termFontStack(settings.font_family);
    term.options.fontSize = settings.font_size;
    term.options.cursorBlink = settings.cursor_blink;
    term.options.scrollback = settings.scrollback;
    term.options.theme = themeById(settings.theme).term;
    try { fitRef.current?.fit(); } catch { /* */ }
  }, [settings]);

  // fit saat ukuran kontainer berubah / tab aktif
  useEffect(() => {
    const el = host.current!;
    let raf = 0;
    const ro = new ResizeObserver(() => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => {
        if (el.offsetWidth > 0 && el.offsetHeight > 0) try { fitRef.current?.fit(); } catch { /* */ }
      });
    });
    ro.observe(el);
    return () => { ro.disconnect(); cancelAnimationFrame(raf); };
  }, []);

  useEffect(() => {
    if (active && focused) setTimeout(() => termRef.current?.focus(), 0);
  }, [active, focused]);

  // Sesi siap -> reset hitungan percobaan.
  useEffect(() => {
    if (pane.status === "ready") { setRetries(0); setCountdown(null); }
  }, [pane.status]);

  // Koneksi hilang -> jadwalkan reconnect dengan backoff (scrollback tetap di xterm yang sama).
  const autoEligible =
    (pane.status === "exited" && shouldAutoReconnect({ kind: pane.origin.kind, lost: !!pane.lost, wasReady: !!pane.wasReady })) ||
    (pane.status === "error" && retries > 0 && pane.origin.kind !== "local");
  useEffect(() => {
    if (!autoEligible) return;
    const d = reconnectDelay(retries);
    if (d === null) { setCountdown(null); return; }
    setCountdown(d);
    const iv = setInterval(() => setCountdown((c) => (c === null ? null : Math.max(0, c - 1))), 1000);
    const to = setTimeout(() => { setRetries((r) => r + 1); setAttempt((a) => a + 1); }, d * 1000);
    return () => { clearInterval(iv); clearTimeout(to); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoEligible, pane.status, attempt]);
  const cancelAuto = () => { setCountdown(null); setRetries(MAX_RECONNECT); };

  const ended = pane.status === "error" || pane.status === "exited";
  return (
    <div className={`term-pane ${focused ? "focused" : ""}`} onMouseDown={() => focusPane(tabId, pane.id)} data-testid="term-pane">
      <div ref={host} className="xterm-host" />
      {search !== null && (
        <div className="term-search">
          <input
            autoFocus
            placeholder={t("find")}
            value={search}
            onChange={(e) => { setSearch(e.target.value); searchRef.current?.findNext(e.target.value, { incremental: true }); }}
            onKeyDown={(e) => {
              if (e.key === "Enter") e.shiftKey ? searchRef.current?.findPrevious(search) : searchRef.current?.findNext(search);
              if (e.key === "Escape") { setSearch(null); searchRef.current?.clearDecorations(); termRef.current?.focus(); }
            }}
          />
          <button className="icon-btn" onClick={() => searchRef.current?.findPrevious(search)}>↑</button>
          <button className="icon-btn" onClick={() => searchRef.current?.findNext(search)}>↓</button>
          <button className="icon-btn" onClick={() => { setSearch(null); termRef.current?.focus(); }}>✕</button>
        </div>
      )}
      {ended && autoEligible && countdown !== null && (
        <div className="term-banner warn" data-testid="reconnect-banner">
          <span>{t("reconnect_in", { n: countdown, a: retries + 1, max: MAX_RECONNECT })}</span>
          <button className="btn small primary" onClick={() => { setRetries((r) => r + 1); setAttempt((a) => a + 1); }}>{t("reconnect_now")}</button>
          <button className="btn small ghost" onClick={cancelAuto}>{t("cancel")}</button>
        </div>
      )}
      {ended && !(autoEligible && countdown !== null) && (
        <div className={`term-banner ${pane.status === "error" || pane.lost ? "err" : ""}`}>
          <span>
            {retries >= MAX_RECONNECT && (pane.lost || pane.status === "error") ? `${t("reconnect_gave_up", { max: MAX_RECONNECT })} ` : ""}
            {pane.status === "error" ? pane.message : pane.lost ? t("disconnected", { reason: pane.message ?? "" }) : t("session_ended")}
          </span>
          <button className="btn small" onClick={() => { setRetries(0); setAttempt((a) => a + 1); }}>{t("reconnect")}</button>
          <button className="btn small ghost" onClick={() => useStore.getState().closePane(pane.id)}>{t("close")}</button>
        </div>
      )}
      {pasteAsk !== null && (
        <div className="term-banner warn">
          <span>
            <b>{t("paste_confirm_title", { n: pasteAsk.split("\r").filter(Boolean).length })}</b> {t("paste_confirm_desc")}
            <code className="paste-preview">{pasteAsk.slice(0, 200)}</code>
          </span>
          <button className="btn small primary" onClick={() => { termRef.current?.paste(pasteAsk.replace(/\r/g, "\n")); setPasteAsk(null); termRef.current?.focus(); }}>{t("paste")}</button>
          <button className="btn small ghost" onClick={() => { setPasteAsk(null); termRef.current?.focus(); }}>{t("cancel")}</button>
        </div>
      )}
    </div>
  );
}

export const _enc = enc;
