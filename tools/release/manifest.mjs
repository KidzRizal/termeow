// Buat manifest updater (stable.json / beta.json) dari hasil `tauri build`.
// Pemakaian:
//   node tools/release/manifest.mjs --base <URL folder rilis> [--notes "teks"] [--out stable.json]
//                                   [--bundle target/release/bundle[,target-linux/release/bundle]]
//                                   [--version X.Y.Z] [--stage <folder>]
// --stage: salin semua artefak + .sig + manifest ke satu folder, siap diunggah ke release.
// Signature dibaca dari file .sig yang dibuat tauri build (createUpdaterArtifacts).
// URL file = <base>/<nama file asli> (disarankan URL berversi & immutable).
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, all) => (v.startsWith("--") ? [...a, [v.slice(2), all[i + 1]]] : a), []));
const bundles = (args.bundle ?? "target/release/bundle").split(",").map((b) => b.trim()).filter(Boolean);
const base = (args.base ?? "").replace(/\/+$/, "");
if (!base) { console.error("--base wajib (URL folder rilis)"); process.exit(2); }
const conf = JSON.parse(fs.readFileSync("termeow/src-tauri/tauri.conf.json", "utf8"));
const version = args.version ?? conf.version;

const platforms = {};
const files = new Set();
const add = (key, file) => {
  files.add(file);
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

const inBundles = (sub, re) => bundles.flatMap((b) => find(path.join(b, sub), re));
const nsis = pick(inBundles("nsis", /-setup\.exe$/));
const msi = pick(inBundles("msi", /\.msi$/));
const appimage = pick(inBundles("appimage", /\.AppImage$/));
const deb = pick(inBundles("deb", /\.deb$/));
const rpm = bundles.flatMap((b) => find(path.join(b, "rpm"), /\.rpm$/)).find((f) => path.basename(f).includes(`-${version}-`));
if (nsis) { add("windows-x86_64", nsis); add("windows-x86_64-nsis", nsis); }
if (msi) add("windows-x86_64-msi", msi);
if (appimage) { add("linux-x86_64", appimage); add("linux-x86_64-appimage", appimage); }
if (deb) add("linux-x86_64-deb", deb);
if (rpm) add("linux-x86_64-rpm", rpm);
// Paket tanpa updater (Flatpak dikelola flatpak) tetap ikut di-stage
const extras = bundles.flatMap((b) => fs.existsSync(path.join(b, "flatpak")) ? fs.readdirSync(path.join(b, "flatpak")).filter((f) => f.includes(`_${version}_`) && f.endsWith(".flatpak")).map((f) => path.join(b, "flatpak", f)) : []);
if (!Object.keys(platforms).length) { console.error(`tidak ada artefak bertanda tangan untuk versi ${version} di ${bundles.join(", ")}`); process.exit(1); }

const out = { version, notes: args.notes ?? "", pub_date: new Date().toISOString().replace(/\.\d+Z$/, "Z"), platforms };
const file = args.out ?? "stable.json";
fs.writeFileSync(file, JSON.stringify(out, null, 2) + "\n");
console.log(`${file}: versi ${version}, platform ${Object.keys(platforms).join(", ")}`);
if (args.stage) {
  fs.mkdirSync(args.stage, { recursive: true });
  const sums = [];
  for (const f of [...files, ...extras]) {
    const name = path.basename(f);
    fs.copyFileSync(f, path.join(args.stage, name));
    if (fs.existsSync(f + ".sig")) fs.copyFileSync(f + ".sig", path.join(args.stage, name + ".sig"));
    sums.push(`${createHash("sha256").update(fs.readFileSync(f)).digest("hex")}  ${name}`);
  }
  fs.copyFileSync(file, path.join(args.stage, path.basename(file)));
  fs.writeFileSync(path.join(args.stage, "SHA256SUMS"), sums.sort((a, b) => a.slice(66).localeCompare(b.slice(66))).join("\n") + "\n");
  console.log(`stage: ${args.stage} (${files.size + extras.length} paket + .sig + ${path.basename(file)} + SHA256SUMS)`);
}
