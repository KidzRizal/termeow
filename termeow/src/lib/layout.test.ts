import { describe, expect, it } from "vitest";
import { leaves, MAX_PANES, neighbor, remove, setRatio, split, type PaneNode } from "./layout";

describe("layout", () => {
  it("split dan remove menjaga urutan", () => {
    let t: PaneNode = { kind: "leaf", id: "a" };
    t = split(t, "a", "row", "b");
    t = split(t, "b", "col", "c");
    expect(leaves(t)).toEqual(["a", "b", "c"]);
    t = remove(t, "b")!;
    expect(leaves(t)).toEqual(["a", "c"]);
    t = remove(t, "a")!;
    expect(t).toEqual({ kind: "leaf", id: "c" });
    expect(remove(t, "c")).toBeNull();
  });

  it("batas 4x4 = 16 pane", () => {
    let t: PaneNode = { kind: "leaf", id: "p0" };
    for (let i = 1; i < 30; i++) t = split(t, leaves(t)[0], i % 2 ? "row" : "col", `p${i}`);
    expect(leaves(t).length).toBe(MAX_PANES);
  });

  it("ratio dibatasi 0.1..0.9 dan neighbor berputar", () => {
    let t: PaneNode = split({ kind: "leaf", id: "a" }, "a", "row", "b");
    const sid = (t as any).id;
    t = setRatio(t, sid, 2);
    expect((t as any).ratio).toBe(0.9);
    t = setRatio(t, sid, -1);
    expect((t as any).ratio).toBe(0.1);
    expect(neighbor(t, "a", 1)).toBe("b");
    expect(neighbor(t, "a", -1)).toBe("b");
    expect(neighbor(t, "zzz", 1)).toBe("a");
  });
});
