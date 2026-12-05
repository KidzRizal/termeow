// PLT-01: banner "Restart untuk update" (unduh sudah selesai & terverifikasi di latar).
// Tidak pernah memaksa restart saat ada sesi aktif; ada opsi "update saat keluar".
import { useEffect, useState } from "react";
import { errCode, errMsg, onUpdateState, updates, type UpdateState } from "../api";
import { useStore } from "../store";
import { t } from "../lib/i18n";

export function UpdateBanner() {
  const [st, setSt] = useState<UpdateState | null>(null);
  const [onExit, setOnExit] = useState(false);
  const [dismissed, setDismissed] = useState<string | null>(null);
  const [confirm, setConfirm] = useState(false);
  const notify = useStore((s) => s.notify);
  useEffect(() => {
    updates.status().then(setSt).catch(() => {});
    const un = onUpdateState(setSt);
    return () => { un.then((f) => f()); };
  }, []);
  if (!st || st.state !== "ready" || dismissed === st.version) return null;
  const install = async (force: boolean) => {
    try { await updates.install(force); }
    catch (e) {
      if (errCode(e) === "sessions_active") setConfirm(true);
      else notify(errMsg(e), "err");
    }
  };
  return (
    <div className="update-banner" data-testid="update-banner">
      <span>{t("update_ready", { v: st.version })}</span>
      {st.notes && <details className="small"><summary>{t("update_notes")}</summary><pre>{st.notes}</pre></details>}
      <span className="spacer" />
      {confirm ? (
        <>
          <span className="small warn">{t("update_sessions_active")}</span>
          <button className="btn small danger" onClick={() => install(true)}>{t("update_restart_anyway")}</button>
          <button className="btn small" onClick={() => setConfirm(false)}>{t("cancel")}</button>
        </>
      ) : (
        <>
          <label className="check small">
            <input type="checkbox" checked={onExit} onChange={async (e) => { setOnExit(e.target.checked); await updates.onExit(e.target.checked); }} />
            {t("update_on_exit")}
          </label>
          <button className="btn small primary" onClick={() => install(false)} data-testid="update-restart">{t("update_restart")}</button>
          <button className="btn small ghost" onClick={() => setDismissed(st.version)}>{t("later")}</button>
        </>
      )}
    </div>
  );
}

/** Bagian Pengaturan: aktif/nonaktif, kanal beta, cek sekarang, status. */
export function UpdateSettings({ enabled, beta, update }: { enabled: boolean; beta: boolean; update: (p: { auto_update?: boolean; update_beta?: boolean }) => Promise<void> }) {
  const [st, setSt] = useState<UpdateState | null>(null);
  useEffect(() => {
    updates.status().then(setSt).catch(() => {});
    const un = onUpdateState(setSt);
    return () => { un.then((f) => f()); };
  }, []);
  const text = !st ? "" :
    st.state === "disabled" ? st.reason :
    st.state === "checking" ? t("update_checking") :
    st.state === "up_to_date" ? t("update_up_to_date") :
    st.state === "downloading" ? t("update_downloading", { v: st.version, p: st.total ? String(Math.round((st.done / st.total) * 100)) : "…" }) :
    st.state === "ready" ? t("update_ready", { v: st.version }) :
    st.state === "error" ? t("update_error", { msg: st.message }) : "";
  return (
    <>
      <h3 className="section-title">{t("update_title")}</h3>
      <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => update({ auto_update: e.target.checked })} /> {t("update_auto")}</label>
      <label className="check"><input type="checkbox" checked={beta} disabled={!enabled} onChange={(e) => update({ update_beta: e.target.checked })} /> {t("update_beta")}</label>
      <div className="row small">
        <span className="dim" data-testid="update-status">{text}</span>
        <span className="spacer" />
        <button className="btn small" disabled={!enabled || st?.state === "checking" || st?.state === "downloading"}
          onClick={() => updates.check().then(setSt).catch(() => {})}>{t("update_check")}</button>
      </div>
    </>
  );
}
