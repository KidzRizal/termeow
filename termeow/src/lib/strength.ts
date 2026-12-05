// Estimasi kekuatan password sederhana (0-4) tanpa dependensi.
const COMMON = ["password", "123456", "qwerty", "letmein", "admin", "welcome", "iloveyou", "monkey", "dragon", "sayang", "rahasia", "termeow"];

export function strength(pw: string): number {
  if (!pw) return 0;
  const lower = pw.toLowerCase();
  if (COMMON.some((c) => lower.includes(c)) && pw.length < 16) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  const bits = Math.log2(Math.max(pool, 1)) * Math.min(pw.length, unique * 2);
  if (bits < 40) return 0;
  if (bits < 55) return 1;
  if (bits < 70) return 2;
  if (bits < 90) return 3;
  return 4;
}
