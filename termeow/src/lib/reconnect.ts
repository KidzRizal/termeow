// Jadwal auto-reconnect (CON-11): 1, 2, 4, 8, 15, 30 s; berhenti setelah MAX percobaan.
export const RECONNECT_DELAYS = [1, 2, 4, 8, 15, 30];
export const MAX_RECONNECT = 8;

/** Detik tunggu untuk percobaan ke-n (0-based), atau null bila menyerah. */
export function reconnectDelay(attempt: number): number | null {
  if (attempt < 0 || attempt >= MAX_RECONNECT) return null;
  return RECONNECT_DELAYS[Math.min(attempt, RECONNECT_DELAYS.length - 1)];
}

/** Hanya sesi SSH yang pernah siap dan putus karena jaringan yang di-reconnect otomatis. */
export function shouldAutoReconnect(o: { kind: string; lost: boolean; wasReady: boolean }): boolean {
  return o.kind !== "local" && o.lost && o.wasReady;
}
