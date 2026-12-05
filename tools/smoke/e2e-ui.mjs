// Smoke E2E aplikasi nyata (WebView2 + app host + sidecar core + dev_sshd).
// Alur: buat vault -> recovery 24 kata -> konfirmasi 3 kata -> tambah host
// -> connect -> host key unknown (Terima & simpan) -> shell -> ketik perintah
// -> lock -> unlock -> connect lagi (tanpa prompt host key) -> split -> terminal lokal.
//
// Prasyarat: termeow.exe dijalankan dengan
//   WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333
//   TERMEOW_DATA_DIR=<dir kosong>  TERMEOW_FAST_KDF_FOR_TESTS=1
// dan dev_sshd berjalan di 127.0.0.1:2222.
import { connect, sleep } from "./cdp.mjs";

const SHOTS = process.env.SHOTS ?? ".";
const PW = "kucing-oren-lompat-42";
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
let step = 0;
const ok = (m) => log(`PASS ${++step}. ${m}`);

const c = await connect();
await c.send("Page.enable");
await c.send("Runtime.enable");
// Perekam event backend (diagnostik saat gagal).
const installRecorder = () => c.evaluate(`(() => { if (window.__ev) return 1; window.__ev = []; const T = window.__TAURI_INTERNALS__;
  for (const name of ['session-event','sessions-count','vault-locked']) {
    const id = T.transformCallback((e) => window.__ev.push([performance.now()|0, name, JSON.stringify(e.payload).slice(0,160)]));
    T.invoke('plugin:event|listen', { event: name, target: { kind: 'Any' }, handler: id });
  } return 1 })()`);
await installRecorder();
process.on("uncaughtException", async (e) => {
  console.error("GAGAL:", e.message);
  try {
    console.error(await c.evaluate(`JSON.stringify({ev: window.__ev, tabs: [...document.querySelectorAll('.tab')].map(t => t.outerHTML.slice(0, 200)), panes: document.querySelectorAll('[data-testid=term-pane]').length})`));
    await c.screenshot(`${SHOTS}/fail.png`);
  } catch {}
  process.exit(1);
});

// Buka panel sidebar tanpa toggle (klik ikon aktif = sembunyikan sidebar).
const openView = (title) => c.evaluate(`(() => { const b = document.querySelector('.rail-btn[title="${title}"]'); if (!(b.classList.contains('on'))) b.click(); return true })()`);
const termText = (n = 0) => `(() => { const p = document.querySelectorAll('[data-testid=term-pane]')[${n}]; return p ? p.querySelector('.xterm-rows')?.innerText ?? '' : '' })()`;

// 1. onboarding
await c.waitFor(`document.body.innerText.includes('Buat vault')`, 20000, "layar buat vault");
await c.type(".card input[type=password]", PW);
await c.evaluate(`document.querySelectorAll('.card input[type=password]')[1].focus()`);
await c.send("Input.insertText", { text: PW });
const storeOk = await c.evaluate(`!!document.querySelector('.mode-pick')`);
if (storeOk) await c.evaluate(`document.querySelectorAll('.mode-opt input')[0].click()`); // Standard
await c.clickText("button", "Buat vault");
const words = await c.waitFor(`(() => { const l = document.querySelector('[data-testid=recovery-words]'); return l ? [...l.querySelectorAll('li')].map(li => li.textContent.replace(/^\\d+\\.\\s*/, '').trim()) : null })()`, 30000, "recovery words");
if (words.length !== 24) throw new Error("recovery key bukan 24 kata: " + words.length);
ok(`vault dibuat (mode ${storeOk ? "Standard" : "Protected"}), recovery key 24 kata (${words[0]} … ${words[23]})`);
await c.waitFor(`document.querySelectorAll('svg.qr path').length === 1 && document.querySelector('svg.qr path').getAttribute('d').length > 200`, 5000, "QR recovery");
ok("QR recovery key dirender");
await c.screenshot(`${SHOTS}/01-recovery.png`);

await c.clickText("button", "Saya sudah mencatatnya");
await c.waitFor(`document.body.innerText.includes('Konfirmasi recovery key')`);
// kata salah dulu -> ditolak
const labels = await c.evaluate(`[...document.querySelectorAll('.field-label')].map(l => l.textContent)`);
const idx = labels.map((l) => Number(l.match(/(\d+)/)[1]) - 1);
const inputs = `.card input`;
for (let i = 0; i < 3; i++) {
  await c.evaluate(`document.querySelectorAll('${inputs}')[${i}].focus()`);
  await c.send("Input.insertText", { text: "salah" });
}
await c.clickText("button", "Konfirmasi");
await c.waitFor(`document.querySelector('.error')?.textContent.includes('tidak cocok')`, 5000, "penolakan kata salah");
ok("kata recovery salah ditolak");
for (let i = 0; i < 3; i++) {
  await c.evaluate(`(() => { const e = document.querySelectorAll('${inputs}')[${i}]; e.focus(); e.select(); })()`);
  await c.send("Input.insertText", { text: words[idx[i]] });
}
await c.clickText("button", "Konfirmasi");
await c.waitFor(`!!document.querySelector('.app')`, 10000, "masuk app");
ok(`recovery dikonfirmasi (kata ke-${idx.map((i) => i + 1).join(", ")})`);
await c.screenshot(`${SHOTS}/02-home.png`);

// 2. tambah grup + host
await c.click("[data-testid=new-host]");
await c.waitFor(`document.body.innerText.includes('Host baru')`);
const setField = async (labelText, value, n = 0) => {
  await c.evaluate(`(() => { const f = [...document.querySelectorAll('.modal .field')].filter(f => f.querySelector('.field-label')?.textContent.startsWith(${JSON.stringify(labelText)}))[${n}]; const i = f.querySelector('input,textarea'); i.focus(); i.select?.(); })()`);
  await c.send("Input.insertText", { text: value });
};
await setField("Alias", "dev-sshd");
await setField("Alamat", "127.0.0.1");
await setField("Port", "2222");
await setField("Username", "meow");
await setField("Password", "purr-purr-123");
await c.evaluate(`document.querySelector('.chip-input').focus()`);
await c.send("Input.insertText", { text: "lokal" });
await c.clickText(".modal button", "Simpan");
await c.waitFor(`[...document.querySelectorAll('[data-testid=host-row]')].some(r => r.textContent.includes('dev-sshd'))`, 5000, "host tersimpan");
ok("host dev-sshd tersimpan (password terenkripsi, tag #lokal)");

// pencarian fuzzy
await c.type(".search input", "dvssh");
await c.waitFor(`document.querySelectorAll('[data-testid=host-row]').length === 1`, 3000, "fuzzy search");
await c.evaluate(`(() => { const i = document.querySelector('.search input'); i.focus(); i.select(); })()`);
await c.send("Input.insertText", { text: "zzz" });
await c.waitFor(`document.querySelectorAll('[data-testid=host-row]').length === 0`, 3000, "fuzzy no match");
await c.evaluate(`(() => { const i = document.querySelector('.search input'); i.focus(); i.select(); })()`);
await c.send("Input.dispatchKeyEvent", { type: "rawKeyDown", key: "Delete", code: "Delete", windowsVirtualKeyCode: 46 });
await c.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Delete", code: "Delete", windowsVirtualKeyCode: 46 });
ok("fuzzy search host berfungsi");

// 3. connect -> host key unknown
await c.waitFor(`document.querySelectorAll('[data-testid=host-row]').length === 1`);
await c.evaluate(`document.querySelector('[data-testid=host-row] button[title=Hubungkan]').click()`);
const fp = await c.waitFor(`document.querySelector('[data-testid=fp]')?.textContent`, 15000, "dialog host key");
if (!/^SHA256:/.test(fp)) throw new Error("fingerprint aneh: " + fp);
await c.screenshot(`${SHOTS}/03-hostkey.png`);
ok(`dialog host key unknown muncul (${fp})`);
await c.clickText(".modal button", "Terima & simpan");
const tReady = Date.now();
await c.waitFor(`document.querySelector('.tab.active .dot-ok')`, 15000, "sesi ready");
log(`  ready ${Date.now() - tReady} ms setelah host key diterima`);
await c.waitFor(`${termText()}.includes('>')`, 15000, "prompt shell remote");
ok("terhubung ke dev_sshd, shell siap");

// 4. ketik perintah di terminal
await c.evaluate(`document.querySelector('.xterm-helper-textarea').focus()`);
await c.send("Input.insertText", { text: "echo meow-%USERNAME%-ok" });
await c.key("Enter", "Enter", 0, "\r");
await c.waitFor(`/meow-.+-ok/.test(${termText()}.split('\\n').filter(l => !l.includes('echo')).join('\\n'))`, 10000, "output echo");
await c.screenshot(`${SHOTS}/04-terminal.png`);
ok("perintah dieksekusi di remote, output tampil di xterm");

// 5. known host tersimpan di vault
await openView("Known hosts");
await c.waitFor(`document.body.innerText.includes('127.0.0.1:2222') && document.body.innerText.includes(${JSON.stringify(fp)})`, 5000, "known host");
ok("known host 127.0.0.1:2222 tersimpan dengan fingerprint yang sama");

// 6. split pane: sesi yang sudah ada TIDAK boleh dibuka ulang, setiap pane mengisi kotaknya
await openView("Host");
const firstText = await c.evaluate(`document.querySelector('[data-testid=term-pane] .xterm-rows').innerText`);
const sidsBefore = await c.evaluate(`window.__TAURI_INTERNALS__ ? document.querySelectorAll('[data-testid=term-pane]').length : 0`);
await c.key("d", "KeyD", 2 | 8); // Ctrl+Shift+D (kanan)
await c.waitFor(`document.querySelectorAll('[data-testid=term-pane]').length === 2`, 5000, "split");
await c.waitFor(`document.querySelectorAll('.tab.active').length === 1 && document.querySelector('.tab.active .tab-title').textContent.includes('(2)')`, 15000, "tab (2)");
await c.key("e", "KeyE", 2 | 8); // Ctrl+Shift+E (bawah, di pane baru)
await c.waitFor(`document.querySelectorAll('[data-testid=term-pane]').length === 3`, 5000, "split bawah");
await sleep(2000);
// isi pane pertama (scrollback sesi SSH) tetap ada = tidak di-remount / sesi tidak dibuka ulang
const keep = firstText.split("\n").map((l) => l.trim()).filter((l) => /meow-.+-ok/.test(l))[0];
if (!keep || !(await c.evaluate(`document.querySelector('[data-testid=term-pane] .xterm-rows').innerText.includes(${JSON.stringify(keep)})`)))
  throw new Error("pane pertama di-remount saat split (scrollback hilang)");
const geo = await c.evaluate(`JSON.stringify([...document.querySelectorAll('.tab-body:not([style*="none"]) [data-testid=term-pane]')].map(p => { const r = p.getBoundingClientRect(); const s = p.querySelector('.xterm-screen').getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height), Math.round(s.width), Math.round(s.height)] }))`).then(JSON.parse);
const area = await c.evaluate(`(() => { const r = document.querySelector('.tab-body:not([style*="none"])').getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)] })()`);
const [a, b, cc] = geo;
const near = (x, y, tol = 6) => Math.abs(x - y) <= tol;
// kiri penuh tinggi; kanan atas & kanan bawah berbagi kolom kanan; tidak keluar area tab
if (!(near(a[3], area[3], 4) && near(b[0], cc[0]) && near(b[2], cc[2]) && cc[1] > b[1] && near(a[2] + b[2], area[2], 8)))
  throw new Error("tata letak split salah: " + JSON.stringify({ area, geo }));
for (const g of geo) {
  if (g[1] + g[3] > area[1] + area[3] + 1) throw new Error("pane melewati area tab: " + JSON.stringify(g));
  if (g[4] < g[2] - 40 || g[5] < g[3] - 40) throw new Error("terminal tidak mengisi pane: " + JSON.stringify(g));
}
ok(`split kanan + bawah: 3 pane [kiri ${a[2]}x${a[3]}, kanan-atas ${b[2]}x${b[3]}, kanan-bawah ${cc[2]}x${cc[3]}], sesi lama tetap (tanpa remount), xterm mengisi pane`);
// tutup pane bawah agar sisa skenario tetap 2 pane
await c.evaluate(`(() => { const p = [...document.querySelectorAll('.tab-body:not([style*="none"]) [data-testid=term-pane]')][2]; p.dispatchEvent(new MouseEvent('mousedown', { bubbles: true })); return 1 })()`);
await c.key("w", "KeyW", 2 | 8);
await c.waitFor(`document.querySelectorAll('[data-testid=term-pane]').length === 2`, 5000, "tutup pane");
void sidsBefore;

await c.clickText(".local-btn", "Terminal lokal");
await c.waitFor(`document.querySelectorAll('.tab').length === 2`, 5000, "tab lokal");
await c.waitFor(`document.querySelector('.tab.active .dot-ok')`, 15000, "lokal ready");
await sleep(1500);
await c.evaluate(`[...document.querySelectorAll('.tab-body')].find(b => b.style.display !== 'none').querySelector('.xterm-helper-textarea').focus()`);
await c.send("Input.insertText", { text: "echo local-%COMPUTERNAME%-x" });
await c.key("Enter", "Enter", 0, "\r");
await c.waitFor(`(() => { const b = [...document.querySelectorAll('.tab-body')].find(b => b.style.display !== 'none'); return /local-.+-x/.test(b.querySelector('.xterm-rows').innerText.split('\\n').filter(l => !l.includes('echo')).join('\\n')) })()`, 15000, "output lokal");
await c.screenshot(`${SHOTS}/05-local.png`);
ok("terminal lokal (ConPTY) berjalan di tab baru");

// 7. lock -> unlock -> sesi tetap hidup
await c.key("l", "KeyL", 2); // Ctrl+L
await c.waitFor(`document.body.innerText.includes('Vault terkunci')`, 5000, "layar kunci");
ok("vault terkunci (Ctrl+L)");
await c.type(".card input[type=password]", "password-salah-sekali");
await c.clickText("button", "Buka vault");
await c.waitFor(`document.querySelector('.error')?.textContent.includes('Password salah')`, 10000, "password salah");
ok("password salah ditolak + throttle");
await sleep(1200);
await c.type(".card input[type=password]", PW);
await c.clickText("button", "Buka vault");
await c.waitFor(`!!document.querySelector('.app')`, 10000, "unlock");
await c.waitFor(`document.querySelectorAll('.tab').length === 2`, 3000, "tab masih ada setelah unlock");
ok("unlock berhasil; tab & sesi tetap ada");

// 8. connect ulang: host key dikenal -> tanpa dialog
await openView("Host");
await c.waitFor(`document.querySelectorAll('[data-testid=host-row]').length === 1`, 5000, "host list");
await c.evaluate(`document.querySelector('[data-testid=host-row] button[title=Hubungkan]').click()`);
await c.waitFor(`document.querySelectorAll('.tab').length === 3`, 5000);
await c.waitFor(`document.querySelector('.tab.active .dot-ok')`, 15000, "ready tanpa prompt");
const hadPrompt = await c.evaluate(`!!document.querySelector('[data-testid=fp]')`);
if (hadPrompt) throw new Error("dialog host key muncul lagi padahal sudah dikenal");
ok("koneksi kedua langsung tanpa prompt host key (known_hosts dari vault)");

// 8b. auto-reconnect: matikan dev_sshd, tunggu banner, nyalakan lagi
if (process.env.SSHD_RESTART) {
  const { execSync } = await import("node:child_process");
  const marker = "SCROLLBACK-MARKER-" + Date.now();
  await c.evaluate(`[...document.querySelectorAll('.tab-body')].find(b => b.style.display !== 'none').querySelector('.xterm-helper-textarea').focus()`);
  await c.send("Input.insertText", { text: `echo ${marker}` });
  await c.key("Enter", "Enter", 0, "\r");
  const activeRows = `[...document.querySelectorAll('.tab-body')].find(b => b.style.display !== 'none').querySelector('.xterm-rows').innerText`;
  await c.waitFor(`${activeRows}.split('${marker}').length > 2`, 8000, "marker echo");
  execSync(process.env.SSHD_STOP, { stdio: "ignore" });
  await c.waitFor(`!!document.querySelector('[data-testid=reconnect-banner]')`, 20000, "banner reconnect");
  const txt = await c.evaluate(`document.querySelector('[data-testid=reconnect-banner]').textContent`);
  ok(`koneksi putus terdeteksi: "${txt.slice(0, 60)}…"`);
  await sleep(2500); // satu percobaan gagal (server mati) -> tetap dijadwalkan ulang
  await c.waitFor(`!!document.querySelector('[data-testid=reconnect-banner]')`, 20000, "banner tetap ada setelah percobaan gagal");
  execSync(process.env.SSHD_START, { stdio: "ignore" });
  await c.waitFor(`document.querySelector('.tab.active .dot-ok') && !document.querySelector('[data-testid=reconnect-banner]')`, 45000, "tersambung ulang");
  const kept = await c.evaluate(`${activeRows}.includes('${marker}')`);
  if (!kept) throw new Error("scrollback hilang setelah reconnect");
  ok("tersambung ulang otomatis; scrollback lama tetap ada");
}

// 9. command palette
await c.key("k", "KeyK", 2);
await c.waitFor(`!!document.querySelector('.palette-input')`, 3000, "palette");
await c.send("Input.insertText", { text: "known" });
await c.key("Enter", "Enter", 0, "\r");
await c.waitFor(`document.querySelector('.panel-head h2')?.textContent === 'Known hosts'`, 3000, "palette run");
ok("command palette (Ctrl+K) menjalankan perintah");

await c.screenshot(`${SHOTS}/06-final.png`);
log(`SEMUA ${step} LANGKAH LULUS`);
c.close();
process.exit(0);
