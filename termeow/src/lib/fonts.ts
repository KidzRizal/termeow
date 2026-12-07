// Font terminal: font pilihan pengguna + fallback Nerd Font/emoji agar prompt
// (starship, oh-my-posh, powerline, eza --icons) tidak tampil sebagai kotak.

/** Default lama (font Windows); di Linux tidak ada sehingga jatuh ke monospace polos. */
const LEGACY_DEFAULT = "Cascadia Mono, Consolas, monospace";
const GENERIC = new Set(["monospace", "serif", "sans-serif", "ui-monospace", "system-ui"]);

export const NERD_FALLBACK = [
  "JetBrainsMono Nerd Font Mono",
  "JetBrainsMono NFM",
  "FiraCode Nerd Font Mono",
  "MesloLGS Nerd Font Mono",
  "Hack Nerd Font Mono",
  "CaskaydiaCove Nerd Font Mono",
  "Symbols Nerd Font Mono",
  "Symbols Nerd Font",
  "Cascadia Mono",
  "Consolas",
  "DejaVu Sans Mono",
  "Noto Sans Mono",
  "Noto Color Emoji",
];

/** Saran untuk input font di Pengaturan. */
export const FONT_SUGGESTIONS = [
  "JetBrainsMono Nerd Font Mono",
  "FiraCode Nerd Font Mono",
  "MesloLGS Nerd Font Mono",
  "Hack Nerd Font Mono",
  "CaskaydiaCove Nerd Font Mono",
  "JetBrains Mono",
  "Fira Code",
  "Cascadia Mono",
  "DejaVu Sans Mono",
];

const quote = (f: string) => (GENERIC.has(f.toLowerCase()) || /^["'].*["']$/.test(f) ? f : `"${f.replace(/"/g, "")}"`);

/** Stack font CSS efektif untuk xterm. Generic family selalu di akhir. */
export function termFontStack(user: string | null | undefined): string {
  const raw = !user || user.trim() === LEGACY_DEFAULT ? "" : user;
  const fams = raw.split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const f of [...fams.filter((f) => !GENERIC.has(f.toLowerCase())), ...NERD_FALLBACK, "monospace"]) {
    const k = f.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(quote(f));
  }
  return out.join(", ");
}
