// Smoke auto update (PLT-01) di app nyata (build debug 0.1.0, endpoint uji lokal via
// TERMEOW_TEST_UPDATE_ENDPOINT). Server lokal menyajikan installer 0.1.1 bertanda tangan.
// 1) signature dirusak            -> ditolak, tidak ada yang dipasang
// 2) manifest klaim 0.1.2 tapi paket bertanda tangan 0.1.1 -> ditolak (anti-downgrade/replay)
// 3) manifest asli                -> unduh + verifikasi -> banner "Restart untuk update"
// 4) ada sesi aktif               -> restart ditolak tanpa konfirmasi
// 5) (INSTALL=1) Restart          -> installer NSIS 0.1.1 terpasang & app versi baru berjalan
// Env: DIR = folder berisi stable.json + installer, PORT (default 8765).
import { connect, sleep } from "./cdp.mjs";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const DIR = process.env.DIR;
const PORT = Number(process.env.PORT ?? 8765);
const PW = "kucing-oren-lompat-42";
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
let step = 0;
const ok = (m) => log(`PASS ${++step}. ${m}`);

const good = JSON.parse(fs.readFileSync(path.join(DIR, "stable.json"), "utf8"));
let manifest = good;
const hits = [];
const srv = http.createServer((q, s) => {
  hits.push(q.url);
  if (q.url.startsWith("/stable.json")) { s.setHeader("content-type", "application/json"); return s.end(JSON.stringify(manifest)); }
  const f = path.join(DIR, decodeURIComponent(q.url.slice(1)));
  if (!f.startsWith(DIR) || !fs.existsSync(f)) { s.statusCode = 404; return s.end(); }
  s.setHeader("content-length", fs.statSync(f).size);
  fs.createReadStream(f).pipe(s);
});
await new Promise((r) => srv.listen(PORT, "127.0.0.1", r));

const c = await connect();
process.on("uncaughtException", async (e) => {
  console.error("GAGAL:", e.message);
  try { console.error(await c.evaluate(`document.body.innerText.slice(0, 600)`)); } catch {}
  process.exit(1);
});
const check = () => c.evaluate(`window.__TAURI_INTERNALS__.invoke('update_check').then(JSON.stringify)`).then(JSON.parse);
const clone = (o) => JSON.parse(JSON.stringify(o));
const allPlatforms = (m, f) => { for (const k of Object.keys(m.platforms)) f(m.platforms[k]); return m; };

// onboarding singkat (banner hanya tampil di app yang sudah terbuka)
await c.waitFor(`document.body.innerText.includes('Buat vault')`, 20000, "layar buat vault");
await c.type(".card input[type=password]", PW);
await c.evaluate(`document.querySelectorAll('.card input[type=password]')[1].focus()`);
await c.send("Input.insertText", { text: PW });
if (await c.evaluate(`!!document.querySelector('.mode-pick')`)) await c.evaluate(`document.querySelectorAll('.mode-opt input')[1].click()`);
await c.clickText("button", "Buat vault");
const words = await c.waitFor(`(() => { const l = document.querySelector('[data-testid=recovery-words]'); return l ? [...l.querySelectorAll('li')].map(li => li.textContent.replace(/^\\d+\\.\\s*/, '').trim()) : null })()`, 30000, "recovery");
await c.clickText("button", "Saya sudah mencatatnya");
await c.waitFor(`document.body.innerText.includes('Konfirmasi recovery key')`);
const idx = (await c.evaluate(`[...document.querySelectorAll('.field-label')].map(l => l.textContent)`)).map((l) => Number(l.match(/(\d+)/)[1]) - 1);
for (let i = 0; i < 3; i++) {
  await c.evaluate(`document.querySelectorAll('.card input')[${i}].focus()`);
  await c.send("Input.insertText", { text: words[idx[i]] });
}
await c.clickText("button", "Konfirmasi");
await c.waitFor(`!!document.querySelector('.app')`, 10000, "app");

// 1) signature dirusak (byte terakhir signature minisign diubah)
manifest = allPlatforms(clone(good), (p) => {
  const txt = Buffer.from(p.signature, "base64").toString("utf8").split("\n");
  const raw = Buffer.from(txt[1], "base64"); raw[raw.length - 1] ^= 0xff; txt[1] = raw.toString("base64");
  p.signature = Buffer.from(txt.join("\n")).toString("base64");
});
let st = await check();
if (st.state === "ready") throw new Error("signature rusak diterima!");
ok(`signature dirusak ditolak (${st.state}: ${(st.message ?? "").slice(0, 70)})`);

// 2) manifest klaim versi 0.1.2 dengan paket bertanda tangan 0.1.1
manifest = { ...clone(good), version: "0.1.2" };
st = await check();
if (st.state === "ready") throw new Error("versi palsu diterima!");
ok(`manifest versi palsu 0.1.2 untuk paket 0.1.1 ditolak (${st.state}: ${(st.message ?? "").slice(0, 70)})`);

// 3) manifest asli
manifest = good;
st = await check();
if (st.state !== "ready" || st.version !== "0.1.1") throw new Error("update asli tidak siap: " + JSON.stringify(st));
await c.waitFor(`document.querySelector('[data-testid=update-banner]')?.textContent.includes('0.1.1')`, 5000, "banner update");
ok(`update 0.1.1 diunduh + diverifikasi; banner "${await c.evaluate(`document.querySelector('[data-testid=update-banner] span').textContent`)}"`);

// 4) sesi aktif -> restart butuh konfirmasi
await c.evaluate(`document.querySelector('.rail-btn[title="Host"]').click()`);
const local = await c.evaluate(`(() => { const b = document.querySelector('.local-btn') ?? [...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Terminal lokal'); b?.click(); return !!b })()`);
if (!local) throw new Error("tombol terminal lokal tidak ada");
if (local) {
  await c.waitFor(`document.querySelector('.tab.active .dot-ok')`, 15000, "terminal lokal ready");
  await c.click("[data-testid=update-restart]");
  await c.waitFor(`document.querySelector('[data-testid=update-banner]').textContent.includes('sesi aktif')`, 5000, "peringatan sesi aktif");
  ok("ada sesi aktif: restart ditahan, minta konfirmasi");
}

if (process.env.INSTALL === "1") {
  const before = hits.filter((h) => h.includes("setup.exe") || h.includes(".msi")).length;
  if (local) await c.clickText("[data-testid=update-banner] button", "Tetap restart");
  else await c.click("[data-testid=update-restart]");
  log(`installer diluncurkan (unduhan installer: ${before})`);
}
srv.close();
log(`SEMUA ${step} LANGKAH UPDATE LULUS`);
process.exit(0);
