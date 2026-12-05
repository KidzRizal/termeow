// Registry terminal xterm per pane. Output dari backend di-route by sid.
import type { Terminal } from "@xterm/xterm";

const bySid = new Map<number, Terminal>();
const early = new Map<number, Uint8Array[]>();

export function attach(sid: number, term: Terminal) {
  bySid.set(sid, term);
  const q = early.get(sid);
  if (q) {
    for (const d of q) term.write(d);
    early.delete(sid);
  }
}
export function detach(sid: number) {
  bySid.delete(sid);
  early.delete(sid);
}
export function route(sid: number, data: Uint8Array) {
  const t = bySid.get(sid);
  if (t) t.write(data);
  else {
    // output bisa tiba sebelum pane menempel (race kecil): simpan maks 1 MB
    const q = early.get(sid) ?? [];
    if (q.reduce((n, d) => n + d.length, 0) < 1 << 20) q.push(data);
    early.set(sid, q);
  }
}
export function termOf(sid: number) {
  return bySid.get(sid);
}
