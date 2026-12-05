import { t } from "./i18n";

/** Kecepatan transfer (EWMA) dan ETA untuk antrian SFTP (SFT-03). */
export interface RateState { at: number; done: number; bps: number }

/** Perbarui estimasi kecepatan; `alpha` = bobot sampel terbaru. Sampel < 200 ms diabaikan. */
export function updateRate(prev: RateState | undefined, done: number, now: number, alpha = 0.3): RateState {
  if (!prev || done < prev.done) return { at: now, done, bps: 0 };
  const dt = (now - prev.at) / 1000;
  if (dt < 0.2) return prev;
  const inst = (done - prev.done) / dt;
  return { at: now, done, bps: prev.bps ? prev.bps * (1 - alpha) + inst * alpha : inst };
}

/** Sisa waktu dalam detik, null bila belum bisa diperkirakan. */
export function eta(done: number, total: number, bps: number): number | null {
  if (!bps || bps < 1 || total <= done) return null;
  return Math.ceil((total - done) / bps);
}

export function fmtEta(sec: number | null): string {
  if (sec == null) return "";
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${String(sec % 60).padStart(2, "0")}s`;
  return `${Math.floor(sec / 3600)}j ${String(Math.floor((sec % 3600) / 60)).padStart(2, "0")}m`;
}

/** Pesan error transfer dari core/russh -> teks untuk pengguna. */
export function transferError(raw: string): string {
  if (/sender dropped|channel closed|connection (reset|aborted|closed)|broken pipe|eof|os error 10053|os error 10054/i.test(raw)) return t("transfer_conn_lost");
  if (/no such file|not found/i.test(raw)) return t("transfer_not_found");
  if (/permission denied/i.test(raw)) return t("transfer_denied");
  return raw;
}
