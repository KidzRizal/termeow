// Smoke E2E fitur M2 di aplikasi nyata (WebView2 + app host + sidecar core + dev_sshd):
// jump host, SFTP (upload/rename/chmod/symlink/download/delete + antrian transfer),
// port forwarding lokal (koneksi TCP sungguhan lewat tunnel), snippet bervariabel,
// dan pasang public key ke server.
//
// Prasyarat sama dengan e2e-ui.mjs (vault kosong, dev_sshd di 127.0.0.1:2222).
// Env: SSHD_DIR = folder kerja dev_sshd (berisi dev_sshd_sftp/), WORK = folder lokal uji.
import { connect, sleep } from "./cdp.mjs";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const SHOTS = process.env.SHOTS ?? ".";
const SSHD_DIR = process.env.SSHD_DIR;
const WORK = process.env.WORK;
const PW = "kucing-oren-lompat-42";
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
let step = 0;
const ok = (m) => log(`PASS ${++step}. ${m}`);

const c = await connect();
await c.send("Page.enable");
await c.send("Runtime.enable");
// rekam error JS (React crash -> body kosong)
await c.evaluate(`(() => { window.__errs = []; window.addEventListener('error', (e) => window.__errs.push(String(e.error?.stack || e.message).slice(0, 600))); window.addEventListener('unhandledrejection', (e) => window.__errs.push('rej: ' + String(e.reason?.stack || e.reason).slice(0, 600))); const ce = console.error; console.error = (...a) => { window.__errs.push('console: ' + a.map(String).join(' ').slice(0, 600)); ce(...a); }; return 1 })()`);
process.on("uncaughtException", async (e) => {
  console.error("GAGAL:", e.message);
  try {
    console.error(await c.evaluate(`JSON.stringify(window.__errs ?? [])`));
    console.error(await c.evaluate(`JSON.stringify({toast: document.querySelector('.toast')?.textContent, err: [...document.querySelectorAll('.error')].map(e => e.textContent), banner: [...document.querySelectorAll('.term-banner')].map(b => b.textContent)})`));
    await c.screenshot(`${SHOTS}/m2-fail.png`);
  } catch {}
  process.exit(1);
});
const openView = (title) => c.evaluate(`(() => { const b = document.querySelector('.rail-btn[title="${title}"]'); if (!(b.classList.contains('on'))) b.click(); return true })()`);
const setField = async (labelText, value, n = 0) => {
  await c.evaluate(`(() => { const f = [...document.querySelectorAll('.modal .field')].filter(f => f.querySelector('.field-label')?.textContent.startsWith(${JSON.stringify(labelText)}))[${n}]; const i = f.querySelector('input,textarea'); i.focus(); i.select?.(); })()`);
  await c.send("Input.insertText", { text: value });
};
const setInput = async (selector, value) => {
  await c.evaluate(`(() => { const i = document.querySelector(${JSON.stringify(selector)}); i.focus(); i.select(); })()`);
  await c.send("Input.insertText", { text: value });
};
/** Pilih <option> berdasar teks pada <select> pertama yang cocok selector. */
const choose = (selector, text) => c.evaluate(`(() => {
  const s = document.querySelector(${JSON.stringify(selector)});
  const o = [...s.options].find(o => o.textContent.includes(${JSON.stringify(text)}));
  if (!o) throw new Error('opsi tidak ada: ' + ${JSON.stringify(text)});
  const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
  set.call(s, o.value); s.dispatchEvent(new Event('change', { bubbles: true })); return true })()`);
const termText = `(() => { const b = [...document.querySelectorAll('.tab-body')].find(b => b.style.display !== 'none'); return b?.querySelector('.xterm-rows')?.innerText ?? '' })()`;
const remoteNames = `[...document.querySelectorAll('[data-testid=sftp-remote] .sftp-row')].map(r => r.dataset.name)`;
const clickRemote = (name, ctrl = false) => c.evaluate(`(() => { const r = [...document.querySelectorAll('[data-testid=sftp-remote] .sftp-row')].find(r => r.dataset.name === ${JSON.stringify(name)}); r.dispatchEvent(new MouseEvent('click', { bubbles: true, ctrlKey: ${ctrl} })); return true })()`);

// 0. onboarding cepat
await c.waitFor(`document.body.innerText.includes('Buat vault')`, 20000, "layar buat vault");
await c.type(".card input[type=password]", PW);
await c.evaluate(`document.querySelectorAll('.card input[type=password]')[1].focus()`);
await c.send("Input.insertText", { text: PW });
if (await c.evaluate(`!!document.querySelector('.mode-pick')`)) await c.evaluate(`document.querySelectorAll('.mode-opt input')[1].click()`); // Protected
await c.clickText("button", "Buat vault");
const words = await c.waitFor(`(() => { const l = document.querySelector('[data-testid=recovery-words]'); return l ? [...l.querySelectorAll('li')].map(li => li.textContent.replace(/^\\d+\\.\\s*/, '').trim()) : null })()`, 30000, "recovery words");
await c.clickText("button", "Saya sudah mencatatnya");
await c.waitFor(`document.body.innerText.includes('Konfirmasi recovery key')`);
const idx = (await c.evaluate(`[...document.querySelectorAll('.field-label')].map(l => l.textContent)`)).map((l) => Number(l.match(/(\d+)/)[1]) - 1);
for (let i = 0; i < 3; i++) {
  await c.evaluate(`document.querySelectorAll('.card input')[${i}].focus()`);
  await c.send("Input.insertText", { text: words[idx[i]] });
}
await c.clickText("button", "Konfirmasi");
await c.waitFor(`!!document.querySelector('.app')`, 10000, "masuk app");
ok("vault baru siap");

// 1. host bastion + host target lewat jump host
const addHost = async (alias, extra) => {
  await openView("Host");
  await c.click("[data-testid=new-host]");
  await c.waitFor(`document.body.innerText.includes('Host baru')`);
  await setField("Alias", alias);
  await setField("Alamat", "127.0.0.1");
  await setField("Port", "2222");
  await setField("Username", "meow");
  await setField("Password", "purr-purr-123");
  if (extra) await extra();
  await c.clickText(".modal button", "Simpan");
  await c.waitFor(`[...document.querySelectorAll('[data-testid=host-row]')].some(r => r.textContent.includes(${JSON.stringify(alias)}))`, 5000, `host ${alias}`);
};
await addHost("bastion");
await addHost("lewat-jump", async () => {
  await choose("[data-testid=jump-hosts] select", "bastion");
  await setField("Variabel lingkungan", "LANG=id_ID.UTF-8");
});
ok("host 'lewat-jump' disimpan dengan jump host 'bastion' + env");

// connect lewat jump: dua host key prompt? Keduanya 127.0.0.1:2222 -> satu kunci yang sama
const connectHost = (alias) => c.evaluate(`[...document.querySelectorAll('[data-testid=host-row]')].find(r => r.textContent.includes(${JSON.stringify(alias)})).querySelector('button[title=Hubungkan]').click()`);
await connectHost("lewat-jump");
let prompts = 0;
for (let i = 0; i < 2; i++) {
  const got = await c.waitFor(`document.querySelector('[data-testid=fp]') ? 'p' : (document.querySelector('.tab.active .dot-ok') ? 'r' : null)`, 15000, "prompt/ready");
  if (got !== "p") break;
  prompts++;
  await c.clickText(".modal button", "Terima & simpan");
  await sleep(300);
}
await c.waitFor(`document.querySelector('.tab.active .dot-ok')`, 15000, "sesi lewat jump ready");
await c.evaluate(`document.querySelector('.tab-body:not([style*="none"]) .xterm-helper-textarea').focus()`);
await c.send("Input.insertText", { text: "echo hop-%LANG%-ok" });
await c.key("Enter", "Enter", 0, "\r");
await c.waitFor(`${termText}.includes('hop-')`, 10000, "echo lewat jump");
ok(`terhubung lewat jump host (prompt host key: ${prompts}, hop & target 127.0.0.1:2222)`);
await c.screenshot(`${SHOTS}/m2-01-jump.png`);

// 2. snippet bervariabel dijalankan di sesi aktif
await openView("Snippet");
await c.click("[data-testid=new-snippet]");
await setField("Nama", "sapa");
await setInput("[data-testid=snippet-script]", "echo {{kata}}-snip-{{angka}}");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`document.querySelectorAll('[data-testid=snippet]').length === 1`, 5000, "snippet tersimpan");
await c.click("[data-testid=snippet-run]");
await setInput("[data-testid=var-kata]", "meong");
await setInput("[data-testid=var-angka]", "7");
await c.waitFor(`document.querySelector('[data-testid=snippet-preview]')?.textContent === 'echo meong-snip-7'`, 5000, "pratinjau snippet");
await c.click("[data-testid=snippet-go]");
await c.waitFor(`${termText}.split('\\n').some(l => l.trim() === 'meong-snip-7')`, 10000, "output snippet");
ok("snippet {{kata}}/{{angka}}: pratinjau benar, dijalankan di sesi, output 'meong-snip-7'");

// 2b. paket snippet: buat, pindahkan snippet, tambah dari paket, ganti nama, hapus (snippet dipertahankan)
const jsClick = (sel) => c.evaluate(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('tidak ada: ' + ${JSON.stringify(sel)}); e.click(); return true })()`);
const pkgState = `JSON.stringify([...document.querySelectorAll('[data-testid=package]')].map(p => [p.dataset.name, p.querySelector('[data-testid=package-count]').textContent, [...p.querySelectorAll('[data-testid=snippet] b')].map(b => b.textContent)]))`;
await jsClick("[data-testid=new-package]");
await setInput("[data-testid=package-name]", "ops");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`document.querySelectorAll('[data-testid=package]').length === 1 && !document.querySelector('.modal')`, 5000, "paket dibuat");
await jsClick("[data-testid=snippet-edit]");
await choose("[data-testid=snippet-package]", "ops");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`${pkgState} === JSON.stringify([["ops","1",["sapa"]]])`, 5000, "snippet pindah ke paket");
await jsClick("[data-testid=package-add]");
await c.waitFor(`document.querySelector('[data-testid=snippet-package]')?.selectedOptions[0]?.textContent === 'ops'`, 5000, "paket terpilih otomatis");
await setField("Nama", "disk");
await setInput("[data-testid=snippet-script]", "df -h");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`${pkgState} === JSON.stringify([["ops","2",["disk","sapa"]]])`, 5000, "snippet baru di paket");
await jsClick("[data-testid=package-rename]");
await setInput("[data-testid=package-name]", "ops-prod");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`${pkgState} === JSON.stringify([["ops-prod","2",["disk","sapa"]]])`, 5000, "paket diganti nama");
await jsClick("[data-testid=package-caret]");
await c.waitFor(`document.querySelectorAll('[data-testid=package] [data-testid=snippet]').length === 0`, 3000, "paket dilipat");
await jsClick("[data-testid=package-caret]");
await jsClick("[data-testid=package-delete]");
await jsClick("[data-testid=package-delete-keep]");
await c.waitFor(`document.querySelectorAll('[data-testid=package]').length === 0 && document.querySelectorAll('[data-testid=snippet]').length === 2 && [...document.querySelectorAll('[data-testid=snippet]')].every(s => s.dataset.package === '')`, 5000, "paket dihapus, snippet tetap");
await c.screenshot(`${SHOTS}/m2-02-packages.png`);
ok("paket snippet: buat, pindah, tambah dari paket, ganti nama, lipat, hapus paket (2 snippet dipertahankan)");

// 3. SFTP: buka dari tab tools, upload folder, rename, chmod, symlink, download, delete
fs.rmSync(WORK, { recursive: true, force: true });
fs.mkdirSync(path.join(WORK, "kirim", "sub"), { recursive: true });
fs.writeFileSync(path.join(WORK, "kirim", "halo.txt"), "halo dari windows");
const big = Buffer.alloc(8 * 1024 * 1024, 7);
fs.writeFileSync(path.join(WORK, "kirim", "sub", "besar.bin"), big);
fs.mkdirSync(path.join(WORK, "terima"));
const sroot = path.join(SSHD_DIR, "dev_sshd_sftp");
fs.rmSync(sroot, { recursive: true, force: true });
fs.mkdirSync(sroot, { recursive: true });

await openView("Host");
await c.evaluate(`[...document.querySelectorAll('[data-testid=host-row]')].find(r => r.textContent.includes('bastion')).querySelector('[data-testid=host-sftp]').click()`);
await c.waitFor(`!!document.querySelector('[data-testid=sftp-remote]') && document.querySelector('[data-testid=sftp-rpath]').value === '/'`, 15000, "SFTP terbuka di /");
await setInput("[data-testid=sftp-local] .sftp-path", WORK);
await c.key("Enter", "Enter", 0, "\r");
await c.waitFor(`[...document.querySelectorAll('[data-testid=sftp-local] .sftp-row')].some(r => r.textContent.includes('kirim'))`, 5000, "panel lokal ke WORK");
await c.evaluate(`[...document.querySelectorAll('[data-testid=sftp-local] .sftp-row')].find(r => r.textContent.includes('kirim')).click()`);
const t0 = Date.now();
await c.click("[data-testid=sftp-upload]");
await c.waitFor(`document.querySelector('[data-testid=sftp-queue] .transfer')?.dataset.status === 'done'`, 30000, "upload selesai");
await c.waitFor(`${remoteNames}.includes('kirim')`, 5000, "folder kirim di remote");
if (fs.readFileSync(path.join(sroot, "kirim", "sub", "besar.bin")).compare(big) !== 0) throw new Error("isi besar.bin berbeda");
ok(`upload folder rekursif (8 MiB + subfolder) dalam ${Date.now() - t0} ms, isi identik di server`);
await c.screenshot(`${SHOTS}/m2-02-sftp.png`);

await c.evaluate(`[...document.querySelectorAll('[data-testid=sftp-remote] .sftp-row')].find(r => r.dataset.name === 'kirim').dispatchEvent(new MouseEvent('dblclick', { bubbles: true }))`);
await c.waitFor(`document.querySelector('[data-testid=sftp-rpath]').value === '/kirim' && ${remoteNames}.includes('halo.txt')`, 5000, "masuk /kirim");
await clickRemote("halo.txt");
await c.clickText("[data-testid=sftp-remote] button", "Ganti nama");
await setInput("[data-testid=sftp-dialog-input]", "salam.txt");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`${remoteNames}.includes('salam.txt') && !${remoteNames}.includes('halo.txt')`, 5000, "rename");
await clickRemote("salam.txt");
await c.click("[data-testid=sftp-chmod]");
await setInput("[data-testid=sftp-dialog-input]", "600");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`[...document.querySelectorAll('[data-testid=sftp-remote] .sftp-row')].find(r => r.dataset.name === 'salam.txt')?.textContent.includes('-rw-------')`, 5000, "chmod 600");
await clickRemote("salam.txt");
await c.clickText("[data-testid=sftp-remote] button", "Symlink");
await setInput("[data-testid=sftp-dialog-input]", "tautan");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`[...document.querySelectorAll('[data-testid=sftp-remote] .sftp-row')].find(r => r.dataset.name === 'tautan')?.textContent.includes('→ salam.txt')`, 5000, "symlink");
ok("rename → salam.txt, chmod 600 (-rw-------), symlink tautan → salam.txt");

// download ke panel lokal 'terima'
await setInput("[data-testid=sftp-local] .sftp-path", path.join(WORK, "terima"));
await c.key("Enter", "Enter", 0, "\r");
await sleep(400);
await clickRemote("salam.txt");
await clickRemote("sub", true);
await c.click("[data-testid=sftp-download]");
await c.waitFor(`[...document.querySelectorAll('[data-testid=sftp-queue] .transfer')].filter(t => t.dataset.status === 'done').length >= 3`, 30000, "download selesai");
if (fs.readFileSync(path.join(WORK, "terima", "salam.txt"), "utf8") !== "halo dari windows") throw new Error("salam.txt salah");
if (fs.readFileSync(path.join(WORK, "terima", "sub", "besar.bin")).compare(big) !== 0) throw new Error("download besar.bin salah");
ok("download file + folder (multi-select Ctrl) ke lokal, isi identik");

// resume: server mati di tengah download besar -> sambung ulang -> Ulangi melanjutkan .part
if (process.env.SSHD_STOP && process.env.SSHD_START) {
  const { execSync } = await import("node:child_process");
  const huge = Buffer.alloc(24 * 1024 * 1024);
  for (let i = 0; i < huge.length; i += 4) huge.writeUInt32LE((i * 2654435761) >>> 0, i);
  fs.writeFileSync(path.join(sroot, "kirim", "huge.bin"), huge);
  await c.evaluate(`document.querySelector('[data-testid=sftp-remote] button[title="Muat ulang"]').click()`);
  await c.waitFor(`${remoteNames}.includes('huge.bin')`, 5000, "huge.bin terlihat");
  await clickRemote("huge.bin");
  await c.click("[data-testid=sftp-download]");
  const sel = `[...document.querySelectorAll('[data-testid=sftp-queue] .transfer')].filter(t => t.textContent.includes('huge.bin')).pop()`;
  const rateTxt = await c.waitFor(`(() => { const t = ${sel}; const s = t?.textContent ?? ''; return s.includes('/s · ') ? s : null })()`, 20000, "kecepatan + ETA tampil");
  execSync(process.env.SSHD_STOP, { stdio: "ignore" });
  await c.waitFor(`${sel}?.dataset.status === 'error'`, 20000, "transfer gagal saat server mati");
  const part = path.join(WORK, "terima", "huge.bin.part");
  const partLen = fs.existsSync(part) ? fs.statSync(part).size : 0;
  if (partLen <= 0 || partLen >= huge.length) throw new Error("tidak ada .part parsial: " + partLen);
  execSync(process.env.SSHD_START, { stdio: "ignore" });
  await sleep(800);
  await c.waitFor(`[...document.querySelectorAll('.sftp .term-banner button')].some(b => b.textContent === 'Sambung ulang')`, 20000, "banner SFTP terputus");
  const errTxt = await c.evaluate(`(${sel})?.textContent ?? ''`);
  await c.clickText(".sftp .term-banner button", "Sambung ulang");
  await c.waitFor(`document.querySelector('[data-testid=sftp-rpath]')?.value && !document.querySelector('.term-banner')`, 20000, "SFTP tersambung ulang");
  await c.evaluate(`(() => { const t = ${sel}; [...t.querySelectorAll('button')].find(b => b.textContent === 'Ulangi').click(); return 1 })()`);
  const firstPct = await c.waitFor(`(() => { const t = ${sel}; if (!t || t.dataset.status !== 'running') return null; const w = parseFloat(t.querySelector('.bar > div').style.width); return w > 0 ? w : null })()`, 20000, "progress resume");
  await c.waitFor(`${sel}?.dataset.status === 'done'`, 60000, "resume selesai");
  if (fs.readFileSync(path.join(WORK, "terima", "huge.bin")).compare(huge) !== 0) throw new Error("hasil resume berbeda");
  if (!errTxt.includes("Koneksi terputus") && errTxt) throw new Error("pesan error transfer tidak ramah: " + errTxt);
  ok(`resume: server mati pada ${(partLen / 1048576).toFixed(1)} MiB, .part disimpan; Ulangi lanjut dari ${firstPct}% (bukan 0); 24 MiB identik [${rateTxt.replace(/\s+/g, " ").slice(0, 70)}]`);
  fs.rmSync(path.join(sroot, "kirim", "huge.bin"));
  fs.rmSync(path.join(WORK, "terima", "huge.bin"));
  // setelah sambung ulang panel kembali ke folder terakhir
  const back = await c.waitFor(`(() => { const p = document.querySelector('[data-testid=sftp-rpath]').value; const l = document.querySelector('[data-testid=sftp-local] .sftp-path').value; return p === '/kirim' ? [p, l] : null })()`, 5000, "folder terakhir dipulihkan");
  if (!back[1].endsWith("terima")) throw new Error("panel lokal tidak dipulihkan: " + back[1]);
  await c.evaluate(`document.querySelector('[data-testid=sftp-remote] button[title="Muat ulang"]').click()`);
  await c.waitFor(`${remoteNames}.includes('salam.txt')`, 5000, "daftar /kirim segar");
  // symlink di dev_sshd hanya disimpan di memori server -> buat ulang setelah restart
  await clickRemote("salam.txt");
  await c.clickText("[data-testid=sftp-remote] button", "Symlink");
  await setInput("[data-testid=sftp-dialog-input]", "tautan");
  await c.clickText(".modal button", "Simpan");
  await c.waitFor(`${remoteNames}.includes('tautan')`, 5000, "symlink dibuat ulang");
  ok("setelah sambung ulang panel remote (/kirim) & lokal kembali ke folder terakhir");
}

// delete dengan konfirmasi
await c.evaluate(`window.confirm = () => true`);
await clickRemote("tautan");
await clickRemote("sub", true);
await c.click("[data-testid=sftp-delete]");
await c.waitFor(`!${remoteNames}.includes('sub') && !${remoteNames}.includes('tautan')`, 5000, "hapus");
if (fs.existsSync(path.join(sroot, "kirim", "sub"))) throw new Error("folder sub masih ada di server");
ok("hapus folder rekursif + symlink (konfirmasi) — terhapus di server");

// 4. port forwarding lokal -> dev_sshd sendiri (baca banner SSH lewat tunnel)
await openView("Port forwarding");
await c.click("[data-testid=new-rule]");
await setField("Nama", "tunnel-ssh");
await setInput("[data-testid=pf-bind-port]", "0");
await setInput("[data-testid=pf-dest-port]", "2222");
await c.clickText(".modal button", "Simpan");
await c.waitFor(`document.querySelectorAll('[data-testid=pf-rule]').length === 1`, 5000, "rule tersimpan");
await c.click("[data-testid=pf-start]");
const runTxt = await c.waitFor(`document.querySelector('[data-testid=pf-running]')?.textContent`, 15000, "forward aktif");
const port = Number(runTxt.match(/port (\d+)/)[1]);
const banner = await new Promise((res, rej) => {
  const s = net.connect(port, "127.0.0.1");
  s.setTimeout(5000, () => rej(new Error("timeout banner")));
  s.once("data", (d) => { res(d.toString()); s.destroy(); });
  s.on("error", rej);
});
if (!banner.startsWith("SSH-2.0-")) throw new Error("banner aneh: " + banner);
await c.waitFor(`/1 koneksi|0 koneksi/.test(document.querySelector('[data-testid=pf-running]').textContent)`, 5000, "hitungan koneksi");
ok(`port forward -L 127.0.0.1:${port} → 127.0.0.1:2222: banner '${banner.trim()}' diterima lewat tunnel`);
await c.screenshot(`${SHOTS}/m2-03-forward.png`);
await c.click("[data-testid=pf-stop]");
await c.waitFor(`!!document.querySelector('[data-testid=pf-start]')`, 5000, "forward berhenti");
await sleep(500);
const closed = await new Promise((res) => {
  const s = net.connect(port, "127.0.0.1");
  s.on("connect", () => { s.destroy(); res(false); });
  s.on("error", () => res(true));
});
if (!closed) throw new Error("port masih terbuka setelah stop");
ok("stop: port lokal dilepas");

// bind 0.0.0.0 wajib konfirmasi
let asked = "";
await c.evaluate(`window.confirm = (m) => { window.__asked = m; return false }`);
await c.evaluate(`document.querySelector('[data-testid=pf-rule] button[title=Ubah]').click()`);
await setField("Bind", "0.0.0.0");
await c.clickText(".modal button", "Simpan");
asked = await c.waitFor(`window.__asked`, 5000, "konfirmasi 0.0.0.0");
await c.evaluate(`document.querySelector('.modal button[aria-label=Tutup]').click()`);
ok(`bind 0.0.0.0 memunculkan konfirmasi ("${asked.slice(0, 50)}…")`);

// 5. generate key lalu pasang ke server
await openView("Kunci & Identitas");
await c.clickText(".panel button", "Buat kunci");
await c.waitFor(`!!document.querySelector('.modal')`);
await setField("Label", "kunci-uji");
await c.clickText(".modal button.primary", "Buat kunci");
await c.waitFor(`!!document.querySelector('.modal textarea[readonly]')`, 15000, "kunci dibuat");
await c.clickText(".modal button.primary", "Tutup");
await c.waitFor(`document.body.innerText.includes('kunci-uji') && !document.querySelector('.modal')`, 5000, "daftar kunci");
await c.click("[data-testid=install-key]");
await choose(".modal select", "bastion");
await c.clickText(".modal button", "Pasang ke server");
await c.waitFor(`document.querySelector('.toast')?.textContent.includes('terpasang')`, 15000, "toast terpasang");
const ak = fs.readFileSync(path.join(SSHD_DIR, "dev_sshd_authorized_keys"), "utf8");
if (!/ssh-ed25519 \S+/.test(ak)) throw new Error("authorized_keys tidak berisi key: " + ak);
ok("public key dipasang ke server (authorized_keys berisi ssh-ed25519)");

log(`SEMUA ${step} LANGKAH M2 LULUS`);
process.exit(0);
