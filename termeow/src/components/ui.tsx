import { useEffect, useRef, useState, type ReactNode } from "react";
import { t } from "../lib/i18n";

export function Modal({ title, children, onClose, wide, danger }: { title: ReactNode; children: ReactNode; onClose?: () => void; wide?: boolean; danger?: boolean }) {
  useEffect(() => {
    if (!onClose) return;
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose?.()}>
      <div className={`modal ${wide ? "wide" : ""} ${danger ? "danger" : ""}`} role="dialog" aria-modal="true" aria-label={typeof title === "string" ? title : undefined}>
        <div className="modal-head">
          <h2>{title}</h2>
          {onClose && <button className="icon-btn" aria-label={t("close")} onClick={onClose}>✕</button>}
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span className="field-label">{label}{hint && <em> — {hint}</em>}</span>
      {children}
    </label>
  );
}

export function PasswordInput(props: React.ComponentProps<"input">) {
  const [show, setShow] = useState(false);
  return (
    <div className="pw-input">
      <input {...props} type={show ? "text" : "password"} autoComplete="off" spellCheck={false} />
      <button type="button" className="icon-btn" tabIndex={-1} aria-label={show ? "hide" : "show"} onClick={() => setShow(!show)}>
        <Icon name={show ? "eye-off" : "eye"} />
      </button>
    </div>
  );
}

export function useAutoFocus<T extends HTMLElement>() {
  const r = useRef<T>(null);
  useEffect(() => {
    const id = setTimeout(() => r.current?.focus(), 30);
    return () => clearTimeout(id);
  }, []);
  return r;
}

export function Icon({ name }: { name: string }) {
  // Ikon garis sederhana (SVG inline, tanpa aset eksternal).
  const p: Record<string, ReactNode> = {
    hosts: <><rect x="3" y="4" width="18" height="6" rx="1.5" /><rect x="3" y="14" width="18" height="6" rx="1.5" /><circle cx="7" cy="7" r=".8" /><circle cx="7" cy="17" r=".8" /></>,
    keys: <><circle cx="8" cy="12" r="4" /><path d="M12 12h9M18 12v3M21 12v2" /></>,
    shield: <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />,
    // mata (tampilkan/sembunyikan password): SVG, bukan emoji, agar tidak jadi kotak di Linux tanpa font emoji
    eye: <><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></>,
    "eye-off": <><path d="M3 3l18 18" /><path d="M10.6 5.1A10.8 10.8 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1M6.6 6.6C3.8 8.4 2 12 2 12s3.5 7 10 7c1.9 0 3.6-.6 5-1.5" /><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" /></>,
    gear: <><circle cx="12" cy="12" r="3" /><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1" /></>,
    terminal: <><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M7 9l3 3-3 3M12 15h5" /></>,
    plus: <path d="M12 5v14M5 12h14" />,
    lock: <><rect x="5" y="11" width="14" height="9" rx="2" /><path d="M8 11V8a4 4 0 0 1 8 0v3" /></>,
    folder: <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />,
    split_r: <><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M12 4v16" /></>,
    split_d: <><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M3 12h18" /></>,
    broadcast: <><circle cx="12" cy="12" r="2" /><path d="M8 8a6 6 0 0 0 0 8M16 8a6 6 0 0 1 0 8M5 5a10 10 0 0 0 0 14M19 5a10 10 0 0 1 0 14" /></>,
    bolt: <path d="M13 3L5 14h6l-1 7 8-11h-6z" />,
    edit: <path d="M4 20h4L19 9l-4-4L4 16zM14 6l4 4" />,
    trash: <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13" />,
    menu: <path d="M4 6h16M4 12h16M4 18h16" />,
    grid: <><rect x="4" y="4" width="7" height="7" rx="1.5" /><rect x="13" y="4" width="7" height="7" rx="1.5" /><rect x="4" y="13" width="7" height="7" rx="1.5" /><rect x="13" y="13" width="7" height="7" rx="1.5" /></>,
    search: <><circle cx="11" cy="11" r="6" /><path d="M20 20l-4.5-4.5" /></>,
    pin: <path d="M9 4h6l-1 6 3 3H7l3-3zM12 13v7" />,
    snippet: <><path d="M8 6l-5 6 5 6M16 6l5 6-5 6" /><path d="M14 4l-4 16" /></>,
    forward: <><path d="M4 8h12l-3-3M20 16H8l3 3" /></>,
    import: <><path d="M12 4v11M7 10l5 5 5-5" /><path d="M4 18v2h16v-2" /></>,
  };
  return (
    <svg className="icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {p[name]}
    </svg>
  );
}

export function copyText(s: string) {
  return navigator.clipboard.writeText(s);
}
