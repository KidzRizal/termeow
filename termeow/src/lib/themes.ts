import type { ITheme } from "@xterm/xterm";

export interface AppTheme {
  id: string;
  name: string;
  dark: boolean;
  ui: Record<string, string>;
  term: ITheme;
}

const meowDark: AppTheme = {
  id: "meow-dark",
  name: "Meow Dark",
  dark: true,
  ui: {
    "--bg": "#17131f",
    "--bg-2": "#1f1a2b",
    "--bg-3": "#2a2339",
    "--fg": "#ece6f7",
    "--fg-dim": "#a79fbc",
    "--accent": "#ffb86c",
    "--accent-2": "#ff79c6",
    "--border": "#342b47",
    "--danger": "#ff5c7a",
    "--ok": "#50fa7b",
    "--focus": "#bd93f9",
  },
  term: {
    background: "#120f19",
    foreground: "#ece6f7",
    cursor: "#ffb86c",
    cursorAccent: "#120f19",
    selectionBackground: "#bd93f966",
    black: "#21222c", red: "#ff5555", green: "#50fa7b", yellow: "#f1fa8c",
    blue: "#bd93f9", magenta: "#ff79c6", cyan: "#8be9fd", white: "#f8f8f2",
    brightBlack: "#6272a4", brightRed: "#ff6e6e", brightGreen: "#69ff94", brightYellow: "#ffffa5",
    brightBlue: "#d6acff", brightMagenta: "#ff92df", brightCyan: "#a4ffff", brightWhite: "#ffffff",
  },
};

const meowLight: AppTheme = {
  id: "meow-light",
  name: "Meow Light",
  dark: false,
  ui: {
    "--bg": "#f7f4fb",
    "--bg-2": "#ffffff",
    "--bg-3": "#ece6f5",
    "--fg": "#221b2e",
    "--fg-dim": "#655a78",
    "--accent": "#c4561a",
    "--accent-2": "#b3246f",
    "--border": "#ddd3ea",
    "--danger": "#c8233f",
    "--ok": "#16803c",
    "--focus": "#6c3fc4",
  },
  term: {
    background: "#fdfbff",
    foreground: "#221b2e",
    cursor: "#c4561a",
    cursorAccent: "#fdfbff",
    selectionBackground: "#6c3fc433",
    black: "#221b2e", red: "#c8233f", green: "#16803c", yellow: "#8a6a00",
    blue: "#3557c4", magenta: "#a0237a", cyan: "#00788a", white: "#d8d2e3",
    brightBlack: "#655a78", brightRed: "#e0435c", brightGreen: "#239b4f", brightYellow: "#a88400",
    brightBlue: "#4e6fe0", brightMagenta: "#c03b97", brightCyan: "#0b93a8", brightWhite: "#ffffff",
  },
};

const solarizedDark: AppTheme = {
  id: "solarized-dark",
  name: "Solarized Dark",
  dark: true,
  ui: { ...meowDark.ui, "--bg": "#002b36", "--bg-2": "#073642", "--bg-3": "#0e4452", "--border": "#174b58", "--fg": "#eee8d5", "--fg-dim": "#93a1a1", "--accent": "#b58900", "--focus": "#268bd2" },
  term: {
    background: "#002b36", foreground: "#839496", cursor: "#93a1a1", selectionBackground: "#073642",
    black: "#073642", red: "#dc322f", green: "#859900", yellow: "#b58900", blue: "#268bd2", magenta: "#d33682",
    cyan: "#2aa198", white: "#eee8d5", brightBlack: "#586e75", brightRed: "#cb4b16", brightGreen: "#586e75",
    brightYellow: "#657b83", brightBlue: "#839496", brightMagenta: "#6c71c4", brightCyan: "#93a1a1", brightWhite: "#fdf6e3",
  },
};

export const THEMES: AppTheme[] = [meowDark, meowLight, solarizedDark];
export const themeById = (id: string) => THEMES.find((t) => t.id === id) ?? meowDark;

export function applyUiTheme(t: AppTheme) {
  const r = document.documentElement;
  for (const [k, v] of Object.entries(t.ui)) r.style.setProperty(k, v);
  r.dataset.theme = t.dark ? "dark" : "light";
}
