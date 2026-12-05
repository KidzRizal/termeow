import { describe, expect, it } from "vitest";
import { bestScore, fuzzyScore } from "./fuzzy";

describe("fuzzy", () => {
  it("prefix dan kontigu lebih tinggi", () => {
    expect(fuzzyScore("web", "web-prod-1")!).toBeGreaterThan(fuzzyScore("web", "w-e-b")!);
    expect(fuzzyScore("wp1", "web-prod-1")).not.toBeNull();
    expect(fuzzyScore("xyz", "web-prod-1")).toBeNull();
  });
  it("5.000 host < 50 ms", () => {
    const hosts = Array.from({ length: 5000 }, (_, i) => [`server-${i}`, `10.0.${i >> 8}.${i & 255}`, "prod"]);
    const t0 = performance.now();
    const n = hosts.filter((h) => bestScore("srv42", h) !== null).length;
    expect(n).toBeGreaterThan(0);
    expect(performance.now() - t0).toBeLessThan(50);
  });
});
