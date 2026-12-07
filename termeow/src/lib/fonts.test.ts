import { describe, expect, it } from "vitest";
import { termFontStack } from "./fonts";

describe("termFontStack", () => {
  it("default lama diganti fallback Nerd Font", () => {
    const s = termFontStack("Cascadia Mono, Consolas, monospace");
    expect(s.startsWith('"JetBrainsMono Nerd Font Mono"')).toBe(true);
    expect(s.endsWith("monospace")).toBe(true);
  });
  it("font pengguna di depan, generic dipindah ke akhir, tanpa duplikat", () => {
    const s = termFontStack("monospace, Fira Code, JetBrainsMono Nerd Font Mono");
    const parts = s.split(", ");
    expect(parts[0]).toBe('"Fira Code"');
    expect(parts[1]).toBe('"JetBrainsMono Nerd Font Mono"');
    expect(parts.filter((p) => p === "monospace").length).toBe(1);
    expect(parts[parts.length - 1]).toBe("monospace");
  });
  it("kosong tetap valid", () => {
    expect(termFontStack("")).toContain("Nerd Font");
  });
});
