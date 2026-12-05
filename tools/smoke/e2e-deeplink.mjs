// Smoke deeplink (PLT-02) di app nyata.
// 1) app dijalankan dengan argumen ssh://... saat vault belum ada -> link menunggu
//    sampai vault siap, lalu dialog konfirmasi (tidak auto-connect).
// 2) instance kedua dengan termeow://ssh/... -> diteruskan ke instance pertama
//    (single-instance), dialog muncul, password di link diabaikan.
// Env: EXE = path termeow.exe, DATA = TERMEOW_DATA_DIR yang dipakai instance pertama.
import { connect, sleep } from "./cdp.mjs";
import { spawn } from "node:child_process";

const PW = "kucing-oren-lompat-42";
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
let step = 0;
const ok = (m) => log(`PASS ${++step}. ${m}`);
const c = await connect();
await c.send("Runtime.enable");
process.on("uncaughtException", async (e) => {
  console.error("GAGAL:", e.message);
  try { console.error(await c.evaluate(`document.body.innerText.slice(0, 600)`)); } catch {}
  process.exit(1);
});

// onboarding (link dari argumen startup belum boleh muncul)
await c.waitFor(`document.body.innerText.includes('Buat vault')`, 20000, "layar buat vault");
if (await c.evaluate(`document.body.innerText.includes('Buka link SSH')`)) throw new Error("dialog link muncul sebelum vault siap");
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

const target = await c.waitFor(`document.querySelector('[data-testid=link-target]')?.textContent`, 8000, "dialog link startup");
if (target !== "meow@127.0.0.1:2222") throw new Error("target: " + target);
const tabs0 = await c.evaluate(`document.querySelectorAll('.tab').length`);
if (tabs0 !== 0) throw new Error("tersambung otomatis tanpa konfirmasi");
ok(`link startup ditahan sampai vault siap, lalu dialog konfirmasi (${target}), belum ada sesi`);

await c.click("[data-testid=link-connect]");
const fp = await c.waitFor(`document.querySelector('[data-testid=fp]')?.textContent`, 15000, "host key prompt");
await c.clickText(".modal button", "Terima & simpan");
await c.waitFor(`document.querySelector('[data-testid=prompt-password], .modal input[type=password]')`, 15000, "prompt password");
await c.send("Input.insertText", { text: "purr-purr-123" });
await c.key("Enter", "Enter", 0, "\r");
await c.waitFor(`document.querySelector('.tab.active .dot-ok')`, 15000, "sesi ready");
ok(`konfirmasi -> koneksi (host key ${fp.slice(0, 20)}…, password diminta, bukan dari link)`);

// instance kedua -> diteruskan ke instance pertama
const second = spawn(process.env.EXE, ["termeow://ssh/admin:BOCOR-123@10.9.8.7:2200"], {
  env: { ...process.env, TERMEOW_DATA_DIR: process.env.DATA },
  detached: true,
  stdio: "ignore",
});
const exited = new Promise((r) => second.on("exit", (code) => r(code)));
const t2 = await c.waitFor(`document.querySelector('[data-testid=link-target]')?.textContent`, 10000, "dialog link instance kedua");
if (t2 !== "admin@10.9.8.7:2200") throw new Error("target2: " + t2);
const warn = await c.evaluate(`document.querySelector('.modal .warn-box')?.textContent ?? ''`);
if (!warn.includes("Password")) throw new Error("tidak ada peringatan password dibuang");
if (await c.evaluate(`document.body.innerHTML.includes('BOCOR-123')`)) throw new Error("password dari link bocor ke UI");
const code = await Promise.race([exited, sleep(5000).then(() => "masih jalan")]);
ok(`instance kedua diteruskan ke yang pertama (exit ${code}); password di link dibuang & tidak sampai UI`);
await c.click("[data-testid=link-cancel]");
await sleep(300);
if (await c.evaluate(`document.querySelectorAll('.tab').length`) !== 1) throw new Error("batal tetap membuka sesi");
ok("Batal tidak membuka sesi");

log(`SEMUA ${step} LANGKAH DEEPLINK LULUS`);
process.exit(0);
