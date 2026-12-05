// Pohon pane untuk split view (TRM-02, US-03): split horizontal/vertikal, resize, close.
export type Dir = "row" | "col";
export type PaneNode =
  | { kind: "leaf"; id: string }
  | { kind: "split"; id: string; dir: Dir; ratio: number; a: PaneNode; b: PaneNode };

export const MAX_PANES = 16; // 4x4
let counter = 0;
export const nid = (p = "n") => `${p}${++counter}${Math.random().toString(36).slice(2, 6)}`;

export function leaves(n: PaneNode): string[] {
  return n.kind === "leaf" ? [n.id] : [...leaves(n.a), ...leaves(n.b)];
}

/** Split leaf `target`, pane baru `newId` di sisi kanan (row) / bawah (col). */
export function split(root: PaneNode, target: string, dir: Dir, newId: string): PaneNode {
  if (leaves(root).length >= MAX_PANES) return root;
  const go = (n: PaneNode): PaneNode => {
    if (n.kind === "leaf") {
      if (n.id !== target) return n;
      return { kind: "split", id: nid("s"), dir, ratio: 0.5, a: n, b: { kind: "leaf", id: newId } };
    }
    return { ...n, a: go(n.a), b: go(n.b) };
  };
  return go(root);
}

/** Hapus leaf; saudaranya mengambil tempat induk. null jika pohon kosong. */
export function remove(root: PaneNode, target: string): PaneNode | null {
  if (root.kind === "leaf") return root.id === target ? null : root;
  const a = remove(root.a, target);
  const b = remove(root.b, target);
  if (a === null) return b;
  if (b === null) return a;
  return { ...root, a, b };
}

export function setRatio(root: PaneNode, splitId: string, ratio: number): PaneNode {
  const r = Math.min(0.9, Math.max(0.1, ratio));
  const go = (n: PaneNode): PaneNode =>
    n.kind === "leaf" ? n : n.id === splitId ? { ...n, ratio: r } : { ...n, a: go(n.a), b: go(n.b) };
  return go(root);
}

/** Pane tetangga (urutan baca) untuk navigasi fokus. */
export function neighbor(root: PaneNode, id: string, delta: 1 | -1): string {
  const l = leaves(root);
  const i = l.indexOf(id);
  if (i < 0) return l[0];
  return l[(i + delta + l.length) % l.length];
}
