// Helper CDP minimal (Node >= 22: global WebSocket + fetch). Hanya untuk smoke test.
export async function connect(port = 9333, timeoutMs = 30000) {
  const t0 = Date.now();
  let target;
  while (!target) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      target = list.find((t) => t.type === "page" && /tauri\.localhost|localhost:1420/.test(t.url));
    } catch {}
    if (!target) {
      if (Date.now() - t0 > timeoutMs) throw new Error("WebView2 CDP tidak ditemukan");
      await sleep(300);
    }
  }
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let id = 0;
  const pending = new Map();
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); }
  };
  const send = (method, params = {}) =>
    new Promise((res, rej) => {
      const i = ++id;
      pending.set(i, (d) => (d.error ? rej(new Error(method + ": " + JSON.stringify(d.error))) : res(d.result)));
      ws.send(JSON.stringify({ id: i, method, params }));
    });
  const evaluate = async (expr) => {
    const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error("eval: " + JSON.stringify(r.exceptionDetails).slice(0, 400));
    return r.result.value;
  };
  return {
    send, evaluate, close: () => ws.close(),
    async waitFor(expr, ms = 15000, label = expr) {
      const t = Date.now();
      for (;;) {
        // Bungkus agar elemen DOM (tidak bisa returnByValue) jadi boolean.
        const v = await evaluate(`(() => { const v = (${expr}); return (v instanceof Node) ? true : v })()`).catch(() => null);
        if (v) return v;
        if (Date.now() - t > ms) throw new Error("timeout: " + label);
        await sleep(150);
      }
    },
    /** fokus elemen (selector) lalu ketik teks lewat Input.insertText */
    async type(selector, text) {
      await evaluate(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); if (!e) throw new Error("no ${selector}"); e.focus(); e.select?.(); return true })()`);
      await send("Input.insertText", { text });
    },
    async click(selector) {
      await evaluate(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); if (!e) throw new Error("no ${selector}"); e.click(); return true })()`);
    },
    async clickText(tag, text) {
      await evaluate(`(() => { const e = [...document.querySelectorAll(${JSON.stringify(tag)})].find(x => x.textContent.trim().includes(${JSON.stringify(text)}) && !x.disabled); if (!e) throw new Error("no ${tag} '${text}'"); e.click(); return true })()`);
    },
    async key(key, code, mods = 0, text) {
      const base = { key, code, modifiers: mods, windowsVirtualKeyCode: vk(key) };
      await send("Input.dispatchKeyEvent", { type: text ? "keyDown" : "rawKeyDown", ...base, text });
      await send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
    },
    async screenshot(path) {
      const r = await send("Page.captureScreenshot", { format: "png" });
      (await import("node:fs")).writeFileSync(path, Buffer.from(r.data, "base64"));
    },
  };
}
function vk(key) {
  if (key === "Enter") return 13;
  if (key === "Escape") return 27;
  if (key === "Tab") return 9;
  if (key.length === 1) return key.toUpperCase().charCodeAt(0);
  return 0;
}
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
