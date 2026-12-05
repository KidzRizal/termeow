import { describe, expect, it } from "vitest";
import { eta, fmtEta, transferError, updateRate } from "./rate";

describe("rate", () => {
  it("menghitung kecepatan dan menghaluskan", () => {
    let r = updateRate(undefined, 0, 0);
    r = updateRate(r, 1_000_000, 1000);
    expect(r.bps).toBe(1_000_000);
    r = updateRate(r, 1_000_000 + 2_000_000, 2000);
    expect(r.bps).toBeCloseTo(1_300_000);
    expect(updateRate(r, r.done + 10, r.at + 50)).toBe(r); // sampel terlalu rapat
    expect(updateRate(r, 0, r.at + 1000).bps).toBe(0); // reset saat retry
  });
  it("ETA dan format", () => {
    expect(eta(0, 10_000_000, 1_000_000)).toBe(10);
    expect(eta(5, 5, 100)).toBeNull();
    expect(eta(0, 5, 0)).toBeNull();
    expect(fmtEta(42)).toBe("42s");
    expect(fmtEta(125)).toBe("2m 05s");
    expect(fmtEta(3725)).toBe("1j 02m");
    expect(fmtEta(null)).toBe("");
  });
  it("pesan error ramah", () => {
    expect(transferError("sender dropped")).toMatch(/Koneksi terputus/);
    expect(transferError("An existing connection was forcibly closed (os error 10054)")).toMatch(/Koneksi terputus/);
    expect(transferError("Permission denied")).toMatch(/ditolak/);
    expect(transferError("aneh")).toBe("aneh");
  });
});
