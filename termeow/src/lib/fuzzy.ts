// Fuzzy match (subsequence + bonus prefix/kontigu/batas kata). Sama dengan termeow-vault.
export function fuzzyScore(query: string, text: string): number | null {
  const q = query.toLowerCase().replace(/\s+/g, "");
  if (!q) return 1;
  const t = text.toLowerCase();
  let score = 0, qi = 0, prev = -2;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] !== q[qi]) continue;
    score += 10;
    if (ti === 0) score += 15;
    else if (!/[a-z0-9]/.test(t[ti - 1])) score += 8;
    if (prev === ti - 1) score += 12;
    prev = ti;
    qi++;
  }
  if (qi < q.length) return null;
  if (t.length === q.length) score += 50;
  return score - Math.floor(Math.max(0, t.length - q.length) / 4);
}

/** Cocokkan terhadap beberapa field; skor terbaik dipakai. */
export function bestScore(query: string, fields: (string | null | undefined)[]): number | null {
  let best: number | null = null;
  for (const f of fields) {
    if (!f) continue;
    const s = fuzzyScore(query, f);
    if (s !== null && (best === null || s > best)) best = s;
  }
  return best;
}
