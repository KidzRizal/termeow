import { describe, expect, it } from "vitest";
import { _dicts } from "./i18n";

describe("i18n", () => {
  it("id dan en punya kunci yang sama dan tidak kosong", () => {
    const a = Object.keys(_dicts.id).sort();
    const b = Object.keys(_dicts.en).sort();
    expect(b).toEqual(a);
    for (const d of Object.values(_dicts)) for (const v of Object.values(d)) expect(v.length).toBeGreaterThan(0);
  });
  it("placeholder sama di kedua bahasa", () => {
    for (const k of Object.keys(_dicts.id) as (keyof typeof _dicts.id)[]) {
      const ph = (s: string) => (s.match(/\{\w+\}/g) ?? []).sort().join();
      expect(ph(_dicts.en[k]), k).toBe(ph(_dicts.id[k]));
    }
  });
});
