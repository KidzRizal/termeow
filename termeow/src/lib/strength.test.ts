import { describe, expect, it } from "vitest";
import { strength } from "./strength";

describe("strength", () => {
  it("lemah vs kuat", () => {
    expect(strength("")).toBe(0);
    expect(strength("password1234")).toBe(0);
    expect(strength("aaaaaaaaaaaaaaaa")).toBe(0);
    expect(strength("Kucing-Oren 7 Lompat!")).toBeGreaterThanOrEqual(3);
  });
});
