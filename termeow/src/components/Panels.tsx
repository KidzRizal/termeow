import { useEffect, useState } from "react";
import { BackupSection, InstallKeyDialog } from "./M2Panels";
import { crashApi, links } from "../api";
import { UpdateSettings } from "./UpdateBanner";
import { api, errCode, errMsg, type AppInfo, type Identity, type IdentityInput, type RecoveryChallenge, type SecurityMode, type Settings, type VaultStatus } from "../api";
import { useStore } from "../store";
import { LANGS, setLang, t } from "../lib/i18n";
import { applyUiTheme, THEMES, themeById } from "../lib/themes";
import { copyText, Field, Icon, Modal, PasswordInput } from "./ui";
import { RecoveryFlow } from "./VaultScreens";
import { FONT_SUGGESTIONS } from "../lib/fonts";

export function KeysPanel() {
  const { data, refresh, notify } = useStore();
  const [gen, setGen] = useState(false);
  const [imp, setImp] = useState(false);
  const [ident, setIdent] = useState<Identity | "new" | null>(null);
  const [install, setInstall] = useState<string | null>(null);
  const del = async (kind: "key" | "identity", id: string, name: string) => {
    if (!confirm(t("confirm_delete", { name }))) return;
    try {
      await (kind === "key" ? api.deleteKey(id) : api.deleteIdentity(id));
      await refresh();
    } catch (e) { notify(errMsg(e), "err"); }
  };
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>{t("keys")}</h2>
      </div>
      <div className="row pad">
        <button className="btn small primary" onClick={() => setGen(true)}>{t("generate_key")}</button>
        <button className="btn small" onClick={() => setImp(true)}>{t("import_key")}</button>
      </div>
      <div className="list">
        {data.keys.length === 0 && <p className="empty dim">{t("no_keys")}</p>}
        {data.keys.map((k) => (
          <div key={k.id} className="item">
            <div className="item-main">
              <b>{k.label}</b> <span className="dim small">{k.key_type}</span>
              <code className="tiny dim">{k.fingerprint_sha256}</code>
            </div>
            <div className="row-actions show">
              <button className="icon-btn" title={t("copy_public")} onClick={async () => { await copyText(k.public_key); notify(t("copied")); }}>⧉</button>
              <button className="icon-btn" title={t("install_key")} onClick={() => setInstall(k.id)} data-testid="install-key"><Icon name="import" /></button>
              <button className="icon-btn" title={t("delete")} onClick={() => del("key", k.id, k.label)}><Icon name="trash" /></button>
            </div>
          </div>
        ))}
      </div>
      <div className="panel-head sub">
        <h3>{t("identities")}</h3>
        <span className="spacer" />
        <button className="icon-btn" title={t("new_identity")} onClick={() => setIdent("new")}><Icon name="plus" /></button>
      </div>
      <div className="list">
        {data.identities.length === 0 && <p className="empty dim">{t("no_identities")}</p>}
        {data.identities.map((i) => (
          <div key={i.id} className="item">
            <div className="item-main">
              <b>{i.label}</b> <span className="dim small">{i.username}{i.has_password ? " · 🔒" : ""}{i.key_id ? " · 🔑" : ""}</span>
            </div>
            <div className="row-actions show">
              <button className="icon-btn" title={t("edit")} onClick={() => setIdent(i)}><Icon name="edit" /></button>
              <button className="icon-btn" title={t("delete")} onClick={() => del("identity", i.id, i.label)}><Icon name="trash" /></button>
            </div>
          </div>
        ))}
      </div>
      {install && <InstallKeyDialog keyId={install} onClose={() => setInstall(null)} />}
      {gen && <GenerateKey onClose={() => setGen(false)} />}
      {imp && <ImportKey onClose={() => setImp(false)} />}
      {ident && <IdentityForm identity={ident === "new" ? undefined : ident} onClose={() => setIdent(null)} />}
    </div>
  );
}

function GenerateKey({ onClose }: { onClose: () => void }) {
  const { refresh, notify } = useStore();
  const [label, setLabel] = useState("termeow");
  const [kind, setKind] = useState("ed25519");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const go = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const k = await api.generateKey(label, kind);
      await refresh();
      setDone(k.public_key);
    } catch (e) { notify(errMsg(e), "err"); } finally { setBusy(false); }
  };
  return (
    <Modal title={t("generate_key")} onClose={onClose}>
      {done ? (
        <>
          <Field label={t("public_key")}><textarea readOnly rows={4} value={done} className="mono" /></Field>
          <div className="row"><span className="spacer" />
            <button className="btn" onClick={async () => { await copyText(done); notify(t("copied")); }}>{t("copy_public")}</button>
            <button className="btn primary" onClick={onClose}>{t("close")}</button>
          </div>
        </>
      ) : (
        <form onSubmit={go}>
          <Field label={t("label")}><input autoFocus value={label} onChange={(e) => setLabel(e.target.value)} /></Field>
          <Field label={t("key_type")}>
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="ed25519">Ed25519 (disarankan)</option>
              <option value="ecdsa-p256">ECDSA P-256</option>
              <option value="ecdsa-p384">ECDSA P-384</option>
              <option value="rsa-4096">RSA 4096</option>
            </select>
          </Field>
          <div className="row"><button type="button" className="btn" onClick={onClose}>{t("cancel")}</button><span className="spacer" />
            <button className="btn primary" disabled={busy}>{busy ? "…" : t("generate_key")}</button></div>
        </form>
      )}
    </Modal>
  );
}

function ImportKey({ onClose }: { onClose: () => void }) {
  const { refresh, notify } = useStore();
  const [label, setLabel] = useState("");
  const [pem, setPem] = useState("");
  const [pass, setPass] = useState("");
  const [needPass, setNeedPass] = useState(false);
  const [err, setErr] = useState("");
  const go = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    try {
      await api.importKey(label, pem, pass || null);
      await refresh();
      notify(t("saved"));
      onClose();
    } catch (e) {
      if (errCode(e) === "need_passphrase") setNeedPass(true);
      setErr(errMsg(e));
    }
  };
  const loadFile = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > 64 * 1024) return setErr("File terlalu besar");
    setPem(await f.text());
    if (!label) setLabel(f.name);
  };
  return (
    <Modal title={t("import_key")} onClose={onClose} wide>
      <form onSubmit={go}>
        <Field label={t("label")}><input autoFocus value={label} onChange={(e) => setLabel(e.target.value)} /></Field>
        <Field label={t("private_key")}>
          <textarea rows={8} className="mono small" value={pem} onChange={(e) => setPem(e.target.value)} spellCheck={false} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
        </Field>
        <input type="file" onChange={(e) => loadFile(e.target.files?.[0])} />
        {(needPass || pass) && <Field label={t("passphrase")}><PasswordInput value={pass} onChange={(e) => setPass(e.target.value)} autoFocus /></Field>}
        {err && <p className="error">{err}</p>}
        <div className="row"><button type="button" className="btn" onClick={onClose}>{t("cancel")}</button><span className="spacer" />
          <button className="btn primary" disabled={!pem.trim()}>{t("import_key")}</button></div>
      </form>
    </Modal>
  );
}

function IdentityForm({ identity, onClose }: { identity?: Identity; onClose: () => void }) {
  const { data, refresh, notify } = useStore();
  const [f, setF] = useState<IdentityInput>(() => identity ? { ...identity, password: null } : { id: "", label: "", username: "", password: null, key_id: null });
  const [pw, setPw] = useState("");
  const [revealed, setRevealed] = useState<string | null>(null);
  const [askReveal, setAskReveal] = useState(false);
  const [askCopy, setAskCopy] = useState(false);
  const [err, setErr] = useState("");
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.saveIdentity({ ...f, password: pw ? pw : null });
      await refresh();
      notify(t("saved"));
      onClose();
    } catch (e) { setErr(errMsg(e)); }
  };
  useEffect(() => {
    if (revealed === null) return;
    const id = setTimeout(() => setRevealed(null), 30_000);
    return () => clearTimeout(id);
  }, [revealed]);
  return (
    <Modal title={identity ? `${t("edit")}: ${identity.label}` : t("new_identity")} onClose={onClose}>
      <form onSubmit={save}>
        <Field label={t("label")}><input autoFocus required value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} /></Field>
        <Field label={t("username")}><input required value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} spellCheck={false} /></Field>
        <Field label={t("password")} hint={identity?.has_password ? t("password_saved") : undefined}>
          <PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} />
        </Field>
        {identity?.has_password && (
          <div className="row">
            {revealed !== null ? <code className="reveal">{revealed} <span className="dim tiny">({t("hidden_in", { n: 30 })})</span></code>
              : <button type="button" className="btn small ghost" onClick={() => setAskReveal(true)}>👁 {t("reveal")}</button>}
            <button type="button" className="btn small ghost" onClick={() => setAskCopy(true)}>⧉ {t("copy_password")}</button>
          </div>
        )}
        <Field label={t("key")}>
          <select value={f.key_id ?? ""} onChange={(e) => setF({ ...f, key_id: e.target.value || null })}>
            <option value="">{t("none")}</option>
            {data.keys.map((k) => <option key={k.id} value={k.id}>{k.label} ({k.key_type})</option>)}
          </select>
        </Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><button type="button" className="btn" onClick={onClose}>{t("cancel")}</button><span className="spacer" />
          <button className="btn primary">{t("save")}</button></div>
      </form>
      {askCopy && identity && (
        <PasswordGate title={t("copy_password")} desc={t("copy_desc")} onClose={() => setAskCopy(false)}
          run={async (pw) => { await api.secretCopy("identity", identity.id, pw); notify(t("copied_60")); }} />
      )}
      {askReveal && identity && <RevealDialog kind="identity" id={identity.id} onClose={() => setAskReveal(false)} onRevealed={setRevealed} />}
    </Modal>
  );
}

export function PasswordGate({ title, desc, onClose, run }: { title: string; desc: string; onClose: () => void; run: (pw: string) => Promise<void> }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Modal title={title} onClose={onClose}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try { await run(pw); onClose(); } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
      }}>
        <p className="dim small">{desc}</p>
        <Field label={t("master_password")}><PasswordInput autoFocus value={pw} onChange={(e) => setPw(e.target.value)} /></Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><span className="spacer" /><button className="btn primary" disabled={!pw || busy}>{busy ? "…" : t("confirm")}</button></div>
      </form>
    </Modal>
  );
}

export function RevealDialog({ kind, id, onClose, onRevealed }: { kind: "host" | "identity"; id: string; onClose: () => void; onRevealed: (s: string) => void }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  return (
    <Modal title={t("reveal")} onClose={onClose}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        try { onRevealed(await api.secretReveal(kind, id, pw)); onClose(); } catch (e) { setErr(errMsg(e)); }
      }}>
        <p className="dim small">{t("reveal_desc")}</p>
        <Field label={t("master_password")}><PasswordInput autoFocus value={pw} onChange={(e) => setPw(e.target.value)} /></Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><span className="spacer" /><button className="btn primary" disabled={!pw}>{t("reveal")}</button></div>
      </form>
    </Modal>
  );
}

export function KnownHostsPanel() {
  const { data, refresh, notify } = useStore();
  return (
    <div className="panel">
      <div className="panel-head"><h2>{t("known_hosts")}</h2></div>
      <div className="list">
        {data.known_hosts.length === 0 && <p className="empty dim">{t("no_known_hosts")}</p>}
        {[...data.known_hosts].sort((a, b) => a.host_pattern.localeCompare(b.host_pattern)).map((k) => (
          <div key={k.id} className="item">
            <div className="item-main">
              <b>{k.host_pattern}</b> <span className="dim small">{k.key_type}</span>
              <code className="tiny dim">{k.fingerprint_sha256}</code>
              <span className="tiny dim">{t("added")}: {new Date(k.added_at * 1000).toLocaleString()}</span>
            </div>
            <div className="row-actions show">
              <button className="icon-btn" title={t("delete")} onClick={async () => {
                if (!confirm(t("confirm_delete", { name: k.host_pattern }))) return;
                try { await api.deleteKnownHost(k.id); await refresh(); } catch (e) { notify(errMsg(e), "err"); }
              }}><Icon name="trash" /></button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SettingsPanel({ info, dataDir, status, onStatus }: { info: AppInfo | null; dataDir: string; status: VaultStatus | null; onStatus: () => void }) {
  const { settings, notify } = useStore();
  const [modeTo, setModeTo] = useState<SecurityMode | null>(null);
  const [s, setS] = useState<Settings | null>(settings);
  const [chpw, setChpw] = useState(false);
  const [regen, setRegen] = useState(false);
  const [challenge, setChallenge] = useState<RecoveryChallenge | null>(null);
  useEffect(() => setS(settings), [settings]);
  if (!s) return null;
  const update = async (patch: Partial<Settings>) => {
    const next = { ...s, ...patch };
    setS(next);
    try {
      await api.saveSettings(next);
      useStore.setState({ settings: next });
      if (patch.theme) applyUiTheme(themeById(next.theme));
      if (patch.language) setLang(next.language);
    } catch (e) { notify(errMsg(e), "err"); }
  };
  if (challenge) return <div className="overlay-full"><RecoveryFlow challenge={challenge} onDone={() => { setChallenge(null); notify(t("saved")); }} /></div>;
  return (
    <div className="panel settings">
      <div className="panel-head"><h2>{t("settings")}</h2></div>
      <div className="list pad">
        <h3 className="section-title">{t("appearance")}</h3>
        <Field label={t("language")}>
          <select value={s.language} onChange={(e) => update({ language: e.target.value })}>
            {LANGS.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
          </select>
        </Field>
        <Field label={t("theme")}>
          <select value={s.theme} onChange={(e) => update({ theme: e.target.value })}>
            {THEMES.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
          </select>
        </Field>
        <Field label={t("font_family")} hint={t("font_hint")}>
          <input list="termeow-fonts" value={s.font_family} onChange={(e) => setS({ ...s, font_family: e.target.value })} onBlur={() => update({})} spellCheck={false} />
          <datalist id="termeow-fonts">{FONT_SUGGESTIONS.map((f) => <option key={f} value={f} />)}</datalist>
        </Field>
        <Field label={t("font_size")}><input type="number" min={8} max={40} value={s.font_size} onChange={(e) => update({ font_size: Number(e.target.value) || 14 })} /></Field>
        <h3 className="section-title">{t("terminal")}</h3>
        <Field label={t("scrollback")}><input type="number" min={1000} max={200000} step={1000} value={s.scrollback} onChange={(e) => setS({ ...s, scrollback: Number(e.target.value) })} onBlur={() => update({})} /></Field>
        <label className="check"><input type="checkbox" checked={s.cursor_blink} onChange={(e) => update({ cursor_blink: e.target.checked })} /> {t("cursor_blink")}</label>
        <label className="check"><input type="checkbox" checked={s.copy_on_select} onChange={(e) => update({ copy_on_select: e.target.checked })} /> {t("copy_on_select")}</label>
        <label className="check"><input type="checkbox" checked={s.confirm_multiline_paste} onChange={(e) => update({ confirm_multiline_paste: e.target.checked })} /> {t("confirm_paste")}</label>
        <Field label={t("default_shell")} hint={info?.default_shell}>
          {info?.shells?.length ? (
            <select value={s.default_local_shell ?? ""} onChange={(e) => update({ default_local_shell: e.target.value || null })} data-testid="shell-select">
              <option value="">{t("shell_system_default", { shell: info.default_shell })}</option>
              {info.shells.map((sh) => <option key={sh} value={sh}>{sh}</option>)}
              {s.default_local_shell && !info.shells.includes(s.default_local_shell) && <option value={s.default_local_shell}>{s.default_local_shell}</option>}
            </select>
          ) : (
            <input value={s.default_local_shell ?? ""} placeholder={info?.default_shell} onChange={(e) => setS({ ...s, default_local_shell: e.target.value || null })} onBlur={() => update({})} />
          )}
        </Field>
        <h3 className="section-title">{t("security")}</h3>
        <Field label={t("mode_current")} hint={status?.store_available ? undefined : t("mode_unavailable")}>
          <select
            value={status?.mode ?? "protected"}
            data-testid="mode-select"
            onChange={(e) => setModeTo(e.target.value as SecurityMode)}
          >
            <option value="standard" disabled={!status?.store_available}>{t("mode_standard")} — {status?.store_name}</option>
            <option value="protected">{t("mode_protected")}</option>
          </select>
        </Field>
        <p className="dim tiny">{status?.mode === "standard" ? t("mode_standard_desc", { store: status?.store_name ?? "" }) : t("mode_protected_desc")}</p>
        <label className="check"><input type="checkbox" checked={s.lock_on_os_lock} onChange={(e) => update({ lock_on_os_lock: e.target.checked })} /> {t("lock_on_os")}</label>
        <Field label={t("auto_lock")}><input type="number" min={0} max={1440} value={s.auto_lock_minutes} onChange={(e) => update({ auto_lock_minutes: Math.max(0, Number(e.target.value) || 0) })} /></Field>
        <div className="row">
          <button className="btn small" onClick={() => setChpw(true)}>{t("change_password")}</button>
          <button className="btn small" onClick={() => setRegen(true)}>{t("regenerate_recovery")}</button>
        </div>
        <SshHandlerToggle />
        <BackupSection />
        <UpdateSettings enabled={s.auto_update} beta={s.update_beta} update={update} />
        <CrashSection s={s} update={update} />
        <h3 className="section-title">{t("about")}</h3>
        <p className="small">Termeow {info?.version} · {info?.os}</p>
        <p className="tiny dim">{t("core_mode")}: {info?.core_mode}</p>
        <p className="tiny dim mono">{t("data_location")}: {dataDir}</p>
      </div>
      {chpw && <ChangePassword onClose={() => setChpw(false)} />}
      {modeTo && (
        <PasswordGate
          title={`${t("mode_change")}: ${t(modeTo === "standard" ? "mode_standard" : "mode_protected")}`}
          desc={modeTo === "standard" ? t("mode_standard_desc", { store: status?.store_name ?? "" }) : t("mode_protected_desc")}
          onClose={() => setModeTo(null)}
          run={async (pw) => { await api.vaultSetMode(pw, modeTo); onStatus(); notify(t("saved")); }}
        />
      )}
      {regen && <RegenRecovery onClose={() => setRegen(false)} onChallenge={(c) => { setRegen(false); setChallenge(c); }} />}
    </div>
  );
}

function ChangePassword({ onClose }: { onClose: () => void }) {
  const { notify } = useStore();
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [c, setC] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <Modal title={t("change_password")} onClose={onClose}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        if (b !== c) return setErr(t("pw_mismatch"));
        setBusy(true);
        try { await api.vaultChangePassword(a, b); notify(t("saved")); onClose(); } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
      }}>
        <Field label={t("old_password")}><PasswordInput autoFocus value={a} onChange={(e) => setA(e.target.value)} /></Field>
        <Field label={t("new_master_password")}><PasswordInput value={b} onChange={(e) => setB(e.target.value)} /></Field>
        <Field label={t("confirm_password")}><PasswordInput value={c} onChange={(e) => setC(e.target.value)} /></Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><span className="spacer" /><button className="btn primary" disabled={busy || [...b].length < 12}>{busy ? "…" : t("save")}</button></div>
      </form>
    </Modal>
  );
}

function RegenRecovery({ onClose, onChallenge }: { onClose: () => void; onChallenge: (c: RecoveryChallenge) => void }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  return (
    <Modal title={t("regenerate_recovery")} onClose={onClose}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        try { onChallenge(await api.vaultRegenerateRecovery(pw)); } catch (e) { setErr(errMsg(e)); }
      }}>
        <Field label={t("master_password")}><PasswordInput autoFocus value={pw} onChange={(e) => setPw(e.target.value)} /></Field>
        {err && <p className="error">{err}</p>}
        <div className="row"><span className="spacer" /><button className="btn primary" disabled={!pw}>{t("confirm")}</button></div>
      </form>
    </Modal>
  );
}

function SshHandlerToggle() {
  const notify = useStore((s) => s.notify);
  const [on, setOn] = useState<boolean | null>(null);
  useEffect(() => { links.sshHandlerStatus().then(setOn).catch(() => setOn(false)); }, []);
  if (on === null) return null;
  return (
    <>
      <label className="check" title={t("ssh_handler_hint")}>
        <input type="checkbox" checked={on} data-testid="ssh-handler"
          onChange={async (e) => { try { setOn(await links.sshHandlerSet(e.target.checked)); } catch (x) { notify(errMsg(x), "err"); } }} />
        {t("ssh_handler")}
      </label>
      <p className="dim tiny">{t("ssh_handler_hint")}</p>
    </>
  );
}

/** PLT-03: crash reporting opt-in ke server milik pengguna (Sentry/GlitchTip). */
function CrashSection({ s, update }: { s: Settings; update: (p: Partial<Settings>) => Promise<void> }) {
  const notify = useStore((st) => st.notify);
  const [dsn, setDsn] = useState(s.crash_dsn ?? "");
  const [stat, setStat] = useState<{ pending: number; dir: string } | null>(null);
  const [dsnErr, setDsnErr] = useState<string | null>(null);
  const reload = () => crashApi.status().then(setStat).catch(() => {});
  useEffect(() => {
    reload();
    const t = setInterval(reload, 5000); // crash bisa terjadi saat panel terbuka (sidecar)
    return () => clearInterval(t);
  }, []);
  const saveDsn = async (): Promise<boolean> => {
    const v = dsn.trim();
    if (!v) { await update({ crash_dsn: null, crash_reports: false }); setDsnErr(null); return false; }
    try { await crashApi.validateDsn(v); setDsnErr(null); } catch (e) { setDsnErr(errMsg(e)); return false; }
    if (v !== s.crash_dsn) await update({ crash_dsn: v });
    return true;
  };
  return (
    <>
      <h3 className="section-title">{t("crash_title")}</h3>
      <p className="dim tiny">{t("crash_desc")}</p>
      <Field label={t("crash_dsn")} hint={dsnErr ?? t("crash_dsn_hint")}>
        <input value={dsn} spellCheck={false} placeholder="https://<key>@glitchtip.example.org/1" data-testid="crash-dsn"
          onChange={(e) => setDsn(e.target.value)} onBlur={saveDsn} className={dsnErr ? "invalid" : undefined} />
      </Field>
      <label className="check">
        <input type="checkbox" checked={s.crash_reports} data-testid="crash-enable"
          onChange={async (e) => {
            if (e.target.checked) { if (await saveDsn()) await update({ crash_dsn: dsn.trim(), crash_reports: true }); else if (!dsn.trim()) setDsnErr(t("crash_need_dsn")); }
            else await update({ crash_reports: false });
          }} />
        {t("crash_enable")}
      </label>
      <label className="check"><input type="checkbox" checked={s.crash_scrub_hosts} onChange={(e) => update({ crash_scrub_hosts: e.target.checked })} /> {t("crash_scrub_hosts")}</label>
      {stat && (
        <div className="row small">
          <span className="dim" data-testid="crash-pending">{t("crash_pending", { n: String(stat.pending) })}</span>
          <span className="spacer" />
          {stat.pending > 0 && s.crash_reports && (
            <button className="btn small" onClick={async () => { try { notify(t("crash_sent", { n: String(await crashApi.sendNow()) })); } catch (e) { notify(errMsg(e), "err"); } reload(); }}>{t("crash_send_now")}</button>
          )}
          {stat.pending > 0 && <button className="btn small ghost" onClick={async () => { await crashApi.clear(); reload(); }}>{t("crash_clear")}</button>}
        </div>
      )}
    </>
  );
}
