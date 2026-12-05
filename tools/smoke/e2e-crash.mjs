// Smoke crash reporting (PLT-03) di app nyata.
// App dijalankan dengan TERMEOW_TEST_PANIC_CORE=1 (build debug): sidecar panic satu kali.
// Server Sentry palsu lokal mencatat semua request.
// 1) default OFF: laporan tersimpan lokal, 0 request keluar
// 2) opt-in + DSN lokal -> "Kirim sekarang" -> 1 envelope, tanpa rahasia/identitas
import { connect, sleep } from "./cdp.mjs";
import http from "node:http";

const PW = "kucing-oren-lompat-42";
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
let step = 0;
const ok = (m) => log(`PASS ${++step}. ${m}`);
const reqs = [];
const srv = http.createServer((q, s) => {
  let body = "";
  q.on("data", (d) => (body += d));
  q.on("end", () => { reqs.push({ url: q.url, auth: q.headers["x-sentry-auth"], body }); s.end("{}"); });
});
await new Promise((r) => srv.listen(Number(process.env.FAKE_SENTRY_PORT ?? 0), "127.0.0.1", r));
const port = srv.address().port;

const c = await connect();
process.on("uncaughtException", async (e) => {
  console.error("GAGAL:", e.message);
  try { console.error(await c.evaluate(`document.body.innerText.slice(0, 800)`)); } catch {}
  process.exit(1);
});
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

await c.evaluate(`document.querySelector('.rail-btn[title="Pengaturan"]').click()`);
const pend = await c.waitFor(`(() => { const t = document.querySelector('[data-testid=crash-pending]')?.textContent ?? ''; return /^[1-9]/.test(t) ? t : null })()`, 15000, "laporan crash sidecar tersimpan");
const enabled = await c.evaluate(`document.querySelector('[data-testid=crash-enable]').checked`);
await sleep(1500);
if (enabled || reqs.length) throw new Error(`default harus OFF tanpa request (enabled=${enabled}, req=${reqs.length})`);
ok(`panic sidecar tercatat lokal ("${pend}"); default OFF, 0 request keluar`);

// opt-in
await c.evaluate(`(() => { const i = document.querySelector('[data-testid=crash-dsn]'); i.focus(); i.select(); })()`);
await c.send("Input.insertText", { text: `http://pubkey123@127.0.0.1:${port}/5` });
await c.evaluate(`document.querySelector('[data-testid=crash-dsn]').blur()`);
await sleep(300);
await c.evaluate(`document.querySelector('[data-testid=crash-enable]').click()`);
await c.waitFor(`document.querySelector('[data-testid=crash-enable]').checked`, 5000, "opt-in aktif");
await c.clickText("button", "Kirim sekarang");
await c.waitFor(`document.querySelector('.toast')?.textContent.includes('terkirim')`, 15000, "toast terkirim");
if (reqs.length < 1) throw new Error("tidak ada request");
const r = reqs[0];
if (r.url !== "/api/5/envelope/" || !r.auth.includes("sentry_key=pubkey123")) throw new Error("request salah: " + r.url + " " + r.auth);
for (const leak of ["rahasia-uji", "root@", "db.internal.example", "Mocha", PW]) {
  if (r.body.includes(leak)) throw new Error("bocor di envelope: " + leak);
}
if (!r.body.includes("password=[REDACTED]") || !r.body.includes("[USER]@[HOST]")) throw new Error("scrubber tidak terlihat: " + r.body.slice(0, 400));
await c.waitFor(`document.querySelector('[data-testid=crash-pending]')?.textContent.startsWith('0')`, 5000, "antrian kosong");
ok(`opt-in → ${reqs.length} envelope ke /api/5/envelope/ (sentry_key ok), pesan tersamarkan, tanpa username/host/path home; antrian kosong`);
log(`SEMUA ${step} LANGKAH CRASH LULUS`);
srv.close();
process.exit(0);
