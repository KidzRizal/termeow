// Onboarding + layar kunci (US-07, US-15, 07 bagian 4.1).
import { useEffect, useState } from "react";
import { api, errCode, errMsg, type RecoveryChallenge, type SecurityMode, type VaultStatus } from "../api";
import { LANGS, setLang, t } from "../lib/i18n";
import { strength } from "../lib/strength";
import { copyText, Field, PasswordInput, useAutoFocus } from "./ui";

function Brand() {
  return (
    <div className="brand">
      <img src="/icon.png" alt="" width={72} height={72} />
      <h1>Termeow</h1>
      <p className="dim">{t("app_tagline")}</p>
    </div>
  );
}

function StrengthBar({ pw }: { pw: string }) {
  const s = strength(pw);
  return (
    <div className="strength" aria-label={`${t("strength")}: ${s}/4`}>
      {[0, 1, 2, 3].map((i) => <span key={i} className={i < s ? `on s${s}` : ""} />)}
    </div>
  );
}

export function CreateVault({ status, onCreated, lang, onLang }: { status: VaultStatus | null; onCreated: (c: RecoveryChallenge) => void; lang: string; onLang: (l: string) => void }) {
  const storeOk = status?.store_available ?? false;
  const [mode, setMode] = useState<SecurityMode>(storeOk ? "standard" : "protected");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const ref = useAutoFocus<HTMLInputElement>();
  const tooShort = [...pw].length < 12;
  const mismatch = pw2.length > 0 && pw !== pw2;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (tooShort || pw !== pw2) return;
    setBusy(true);
    setErr("");
    try {
      onCreated(await api.vaultCreate(pw, storeOk ? mode : "protected"));
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="center-screen">
      <form className="card" onSubmit={submit}>
        <Brand />
        <div className="lang-row">
          {LANGS.map((l) => (
            <button type="button" key={l.id} className={`chip ${lang === l.id ? "on" : ""}`} onClick={() => { setLang(l.id); onLang(l.id); }}>
              {l.name}
            </button>
          ))}
        </div>
        <h2>{t("welcome")}</h2>
        <p className="dim small">{t("create_vault_desc")}</p>
        <Field label={t("master_password")} hint={tooShort && pw ? t("pw_short") : undefined}>
          <PasswordInput ref={ref} value={pw} onChange={(e) => setPw(e.target.value)} disabled={busy} />
        </Field>
        <StrengthBar pw={pw} />
        <Field label={t("confirm_password")} hint={mismatch ? t("pw_mismatch") : undefined}>
          <PasswordInput value={pw2} onChange={(e) => setPw2(e.target.value)} disabled={busy} />
        </Field>
        <h3 className="section-title">{t("mode_title")}</h3>
        {storeOk ? (
          <div className="mode-pick" role="radiogroup">
            {(["standard", "protected"] as const).map((m) => (
              <label key={m} className={`mode-opt ${mode === m ? "on" : ""}`}>
                <input type="radio" name="mode" checked={mode === m} onChange={() => setMode(m)} />
                <span>
                  <b>{t(m === "standard" ? "mode_standard" : "mode_protected")}</b>
                  <span className="dim small">{m === "standard" ? t("mode_standard_desc", { store: status?.store_name ?? "" }) : t("mode_protected_desc")}</span>
                </span>
              </label>
            ))}
          </div>
        ) : (
          <p className="dim small">{t("mode_unavailable")}</p>
        )}
        {err && <p className="error">{err}</p>}
        <button className="btn primary block" disabled={busy || tooShort || pw !== pw2}>
          {busy ? "…" : t("create_vault")}
        </button>
      </form>
    </div>
  );
}

function QrSvg() {
  const [qr, setQr] = useState<[number, boolean[]] | null>(null);
  useEffect(() => { api.recoveryQr().then(setQr).catch(() => {}); }, []);
  if (!qr) return null;
  const [n, m] = qr;
  const q = 4;
  let d = "";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (m[r * n + c]) d += `M${c + q} ${r + q}h1v1h-1z`;
  return (
    <svg className="qr" viewBox={`0 0 ${n + 2 * q} ${n + 2 * q}`} width={150} height={150} role="img" aria-label={t("scan_qr")} shapeRendering="crispEdges">
      <rect width="100%" height="100%" fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}

export function RecoveryFlow({ challenge, onDone }: { challenge: RecoveryChallenge; onDone: () => void }) {
  const [step, setStep] = useState<"show" | "confirm">("show");
  const [kitMsg, setKitMsg] = useState("");
  const [answers, setAnswers] = useState(["", "", ""]);
  const [err, setErr] = useState("");
  const [copied, setCopied] = useState(false);
  if (step === "show") {
    return (
      <div className="center-screen">
        <div className="card wide">
          <h2>🔑 {t("recovery_title")}</h2>
          <p className="warn-box">{t("recovery_desc")}</p>
          <div className="recovery-body">
            <ol className="words" data-testid="recovery-words">
              {challenge.words.map((w, i) => (
                <li key={i}><span className="dim">{i + 1}.</span> {w}</li>
              ))}
            </ol>
            <div className="qr-box">
              <QrSvg />
              <span className="dim tiny">{t("scan_qr")}</span>
            </div>
          </div>
          {kitMsg && <p className="small ok-text">{kitMsg}</p>}
          <div className="row">
            <button
              type="button"
              className="btn"
              data-testid="save-kit"
              onClick={async () => {
                try {
                  const p = await api.saveEmergencyKit(document.documentElement.lang || "id");
                  if (p) setKitMsg(t("kit_saved", { path: p }));
                } catch (e) { setKitMsg(errMsg(e)); }
              }}
            >
              {t("emergency_kit")}
            </button>
            <button
              type="button"
              className="btn"
              onClick={async () => {
                await copyText(challenge.words.join(" "));
                setCopied(true);
                setTimeout(() => copyText("").catch(() => {}), 60_000);
              }}
            >
              {copied ? t("copied") : t("copy")}
            </button>
            <span className="spacer" />
            <button className="btn primary" onClick={() => setStep("confirm")}>{t("recovery_written")}</button>
          </div>
        </div>
      </div>
    );
  }
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.vaultConfirmRecovery(answers);
      onDone();
    } catch (e) {
      setErr(errMsg(e));
    }
  };
  return (
    <div className="center-screen">
      <form className="card" onSubmit={submit}>
        <h2>{t("recovery_confirm_title")}</h2>
        <p className="dim small">{t("recovery_confirm_desc")}</p>
        {challenge.confirm_indices.map((idx, i) => (
          <Field key={idx} label={t("word_n", { n: idx + 1 })}>
            <input
              autoFocus={i === 0}
              value={answers[i]}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => setAnswers(answers.map((a, j) => (j === i ? e.target.value : a)))}
            />
          </Field>
        ))}
        {err && <p className="error">{err}</p>}
        <div className="row">
          <button type="button" className="btn" onClick={() => setStep("show")}>{t("back")}</button>
          <span className="spacer" />
          <button className="btn primary" disabled={answers.some((a) => !a.trim())}>{t("confirm")}</button>
        </div>
      </form>
    </div>
  );
}

export function UnlockVault({ status, onUnlocked, allowAuto }: { status: VaultStatus; onUnlocked: (c: RecoveryChallenge | null) => void; allowAuto: boolean }) {
  const [mode, setMode] = useState<"pw" | "recovery">("pw");
  const [pw, setPw] = useState("");
  const [words, setWords] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(status.retry_after_secs ? `⏳ ${status.retry_after_secs}s` : "");
  const ref = useAutoFocus<HTMLInputElement>();
  // Buka otomatis (mode Standard) hanya saat aplikasi baru dijalankan; setelah
  // kunci manual/idle/layar OS, master password tetap diminta.
  const [auto, setAuto] = useState(allowAuto && status.mode === "standard");

  useEffect(() => {
    if (!(allowAuto && status.mode === "standard")) return;
    let live = true;
    api.vaultUnlockOs()
      .then(() => live && onUnlocked(null))
      .catch((e) => { if (live) { setAuto(false); setErr(t("unlock_auto_fail", { msg: errMsg(e) })); } });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      if (mode === "pw") onUnlocked(await api.vaultUnlock(pw));
      else onUnlocked(await api.vaultUnlockRecovery(words, pw));
    } catch (e) {
      setErr(errMsg(e));
      if (errCode(e) === "wrong_password") setPw("");
    } finally {
      setBusy(false);
    }
  };
  if (auto) {
    return (
      <div className="center-screen">
        <div className="card"><Brand /><p className="dim center-text">{t("unlock_auto")}</p></div>
      </div>
    );
  }
  return (
    <div className="center-screen">
      <form className="card" onSubmit={submit}>
        <Brand />
        <h2>🔒 {t("unlock_title")}</h2>
        {mode === "recovery" && (
          <Field label={t("recovery_words")}>
            <textarea rows={4} value={words} onChange={(e) => setWords(e.target.value)} spellCheck={false} autoComplete="off" />
          </Field>
        )}
        <Field label={mode === "pw" ? t("master_password") : t("new_master_password")}>
          <PasswordInput ref={ref} value={pw} onChange={(e) => setPw(e.target.value)} disabled={busy} />
        </Field>
        {mode === "recovery" && <StrengthBar pw={pw} />}
        {err && <p className="error" role="alert">{err}</p>}
        <button className="btn primary block" disabled={busy || !pw || (mode === "recovery" && [...pw].length < 12)}>
          {busy ? "…" : mode === "pw" ? t("unlock") : t("restore")}
        </button>
        <button type="button" className="link" onClick={() => { setMode(mode === "pw" ? "recovery" : "pw"); setErr(""); }}>
          {mode === "pw" ? t("forgot") : t("back")}
        </button>
        <p className="dim tiny mono">{status.data_dir}</p>
      </form>
    </div>
  );
}
