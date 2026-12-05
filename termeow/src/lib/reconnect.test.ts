import { describe, expect, it } from "vitest";
import { MAX_RECONNECT, reconnectDelay, shouldAutoReconnect } from "./reconnect";

describe("reconnect", () => {
  it("backoff naik lalu tetap, menyerah setelah MAX", () => {
    expect([0, 1, 2, 3, 4, 5, 6, 7].map(reconnectDelay)).toEqual([1, 2, 4, 8, 15, 30, 30, 30]);
    expect(reconnectDelay(MAX_RECONNECT)).toBeNull();
    expect(reconnectDelay(-1)).toBeNull();
  });
  it("hanya SSH yang putus setelah siap", () => {
    expect(shouldAutoReconnect({ kind: "host", lost: true, wasReady: true })).toBe(true);
    expect(shouldAutoReconnect({ kind: "quick", lost: true, wasReady: true })).toBe(true);
    expect(shouldAutoReconnect({ kind: "local", lost: true, wasReady: true })).toBe(false);
    expect(shouldAutoReconnect({ kind: "host", lost: false, wasReady: true })).toBe(false);
    expect(shouldAutoReconnect({ kind: "host", lost: true, wasReady: false })).toBe(false);
  });
});
