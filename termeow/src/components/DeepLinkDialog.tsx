// Konfirmasi deeplink (PLT-02): link tidak pernah tersambung tanpa klik pengguna.
import { useState } from "react";
import type { DeepLink, Host } from "../api";
import { useStore } from "../store";
import { t } from "../lib/i18n";
import { Field, Modal } from "./ui";

export function DeepLinkDialog({ link, onClose, onHost, onQuick }: { link: DeepLink; onClose: () => void; onHost: (h: Host) => void; onQuick: (spec: string) => void }) {
  const hosts = useStore((s) => s.data.hosts);
  const [user, setUser] = useState(link.kind === "ssh" ? link.user ?? "" : "");
  if (link.kind === "host") {
    const h = hosts.find((x) => x.id === link.id);
    return (
      <Modal title={t("link_title")} onClose={onClose}>
        <p className="dim small">{t("link_desc")}</p>
        {h ? <p><b>{t("link_saved_host")}:</b> {h.alias} <span className="dim">({h.address})</span></p> : <p className="error">{t("link_unknown_host")}</p>}
        <div className="row">
          <button className="btn" onClick={onClose}>{t("cancel")}</button>
          <span className="spacer" />
          <button className="btn primary" disabled={!h} data-testid="link-connect" onClick={() => { onClose(); onHost(h!); }}>{t("connect")}</button>
        </div>
      </Modal>
    );
  }
  const target = `${link.host}${link.port !== 22 ? `:${link.port}` : ""}`;
  // host tersimpan dengan alamat & port sama -> pakai kredensial vault
  const saved = hosts.find((x) => x.protocol === "ssh" && x.address.toLowerCase() === link.host.toLowerCase() && (x.port ?? 22) === link.port && (!link.user || !x.username || x.username === link.user));
  return (
    <Modal title={t("link_title")} onClose={onClose}>
      <p className="dim small">{t("link_desc")}</p>
      <p className="link-target" data-testid="link-target"><code>{user ? `${user}@` : ""}{target}</code></p>
      {link.password_dropped && <p className="warn-box small">{t("link_password_dropped")}</p>}
      {saved && <p className="small">{t("link_saved_host")}: <b>{saved.alias}</b></p>}
      {!saved && (
        <Field label={t("link_username")}>
          <input autoFocus value={user} onChange={(e) => setUser(e.target.value)} spellCheck={false} />
        </Field>
      )}
      <div className="row">
        <button className="btn" onClick={onClose} data-testid="link-cancel">{t("cancel")}</button>
        <span className="spacer" />
        <button className="btn primary" disabled={!saved && !user.trim()} data-testid="link-connect"
          onClick={() => { onClose(); saved ? onHost(saved) : onQuick(`${user.trim()}@${link.host.includes(":") ? `[${link.host}]` : link.host}:${link.port}`); }}>
          {t("connect")}
        </button>
      </div>
    </Modal>
  );
}
