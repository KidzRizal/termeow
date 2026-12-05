// Buat manifest updater (stable.json / beta.json) dari hasil `tauri build`.
// Pemakaian:
//   node tools/release/manifest.mjs --base <URL folder rilis> [--notes "teks"] [--out stable.json]
//                                   [--bundle target/release/bundle] [--version X.Y.Z]
// Signature dibaca dari file .sig yang dibuat tauri build (createUpdaterArtifacts).
// URL file = <base>/<nama file asli> (disarankan URL berversi & immutable).
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, all) => (v.startsWith("--") ? [...a, [v.slice(2), all[i + 1]]] : a), []));
const bundle = args.bundle ?? "target/release/bundle";
const base = (args.base ?? "").replace(/\/+$/, "");
if (!base) { console.error("--base wajib (URL folder rilis)"); process.exit(2); }
const conf = JSON.parse(fs.readFileSync("termeow/src-tauri/tauri.conf.json", "utf8"));
const version = args.version ?? conf.version;

const platforms = {};
const add = (key, file) => {
  const sig = fs.readFileSync(file + ".sig", "utf8").trim();
  const signed = Buffer.from(sig, "base64").toString("utf8");
  if (!signed.includes(`version:${version}`)) throw new Error(`${path.basename(file)} ditandatangani untuk versi lain (butuh ${version})`);
  platforms[key] = {
    signature: sig,
    url: `${base}/${encodeURIComponent(path.basename(file))}`,
    sha256: createHash("sha256").update(fs.readFileSync(file)).digest("hex"),
  };
};
const find = (dir, re) => fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => re.test(f) && fs.existsSync(path.join(dir, f + ".sig"))).map((f) => path.join(dir, f)) : [];
const pick = (list) => list.find((f) => path.basename(f).includes(`_${version}_`));

const nsis = pick(find(path.join(bundle, "nsis"), /-setup\.exe$/));
const msi = pick(find(path.join(bundle, "msi"), /\.msi$/));
const appimage = pick(find(path.join(bundle, "appimage"), /\.AppImage$/));
const deb = pick(find(path.join(bundle, "deb"), /\.deb$/));
if (nsis) { add("windows-x86_64", nsis); add("windows-x86_64-nsis", nsis); }
if (msi) add("windows-x86_64-msi", msi);
if (appimage) { add("linux-x86_64", appimage); add("linux-x86_64-appimage", appimage); }
if (deb) add("linux-x86_64-deb", deb);
if (!Object.keys(platforms).length) { console.error(`tidak ada artefak bertanda tangan untuk versi ${version} di ${bundle}`); process.exit(1); }

const out = { version, notes: args.notes ?? "", pub_date: new Date().toISOString().replace(/\.\d+Z$/, "Z"), platforms };
const file = args.out ?? "stable.json";
fs.writeFileSync(file, JSON.stringify(out, null, 2) + "\n");
console.log(`${file}: versi ${version}, platform ${Object.keys(platforms).join(", ")}`);
