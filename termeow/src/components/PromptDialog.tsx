// Dialog prompt dari core: host key (US-01 AC2/AC3), password, passphrase, keyboard-interactive.
import { useState } from "react";
import { api, type PromptAnswer } from "../api";
import { useStore, type PendingPrompt } from "../store";
import { t } from "../lib/i18n";
import { Modal, PasswordInput } from "./ui";

export function PromptDialog({ p }: { p: PendingPrompt }) {
  const pop = useStore((s) => s.popPrompt);
  const [values, setValues] = useState<string[]>(() => (p.prompt.kind === "keyboard_interactive" ? p.prompt.prompts.map(() => "") : [""]));
  const [typed, setTyped] = useState("");
  const answer = (a: PromptAnswer) => {
    pop(p.promptId);
    api.answer(p.promptId, a).catch(() => {});
  };
  const cancel = () => answer({ type: "cancel" });
  const pr = p.prompt;

  if (pr.kind === "host_key") {
    const changed = pr.status === "changed";
    const vars = { host: pr.host, port: pr.port };
    return (
      <Modal title={changed ? `⚠ ${t("hk_changed_title")}` : t("hk_unknown_title")} onClose={cancel} danger={changed}>
        <p>{changed ? t("hk_changed_desc", vars) : t("hk_unknown_desc", vars)}</p>
        {changed && pr.old_fingerprints.length > 0 && (
          <div className="fp-box old"><span className="dim small">{t("hk_old")}</span><code>{pr.old_fingerprints.join("\n")}</code></div>
        )}
        <div className="fp-box"><span className="dim small">{changed ? t("hk_new") : pr.key_type}</span><code data-testid="fp">{pr.fingerprint_sha256}</code></div>
        {changed ? (
          <>
            <label className="field">
              <span className="field-label">{t("hk_type_host", { host: pr.host })}</span>
              <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
            </label>
            <div className="row">
              <button className="btn primary" autoFocus onClick={cancel}>{t("cancel")}</button>
              <span className="spacer" />
              <button className="btn danger" disabled={typed.trim() !== pr.host} onClick={() => answer({ type: "accept_save" })}>{t("replace_key")}</button>
            </div>
          </>
        ) : (
          <div className="row">
            <button className="btn" onClick={cancel}>{t("cancel")}</button>
            <span className="spacer" />
            <button className="btn" onClick={() => answer({ type: "accept_once" })}>{t("accept_once")}</button>
            <button className="btn primary" autoFocus onClick={() => answer({ type: "accept_save" })}>{t("accept_save")}</button>
          </div>
        )}
      </Modal>
    );
  }

  const title =
    pr.kind === "password" ? t("pw_prompt_title", { user: pr.username, host: pr.host })
    : pr.kind === "passphrase" ? t("passphrase_title", { label: pr.key_label })
    : pr.name || t("ki_title");
  const fields =
    pr.kind === "keyboard_interactive" ? pr.prompts : [{ text: pr.kind === "password" ? t("password") : t("passphrase"), echo: false }];
  return (
    <Modal title={title} onClose={cancel}>
      <form onSubmit={(e) => { e.preventDefault(); answer({ type: "text", values }); }}>
        <p className="dim small">{p.paneTitle}</p>
        {pr.kind === "keyboard_interactive" && pr.instructions && <p>{pr.instructions}</p>}
        {fields.map((f, i) => (
          <label className="field" key={i}>
            <span className="field-label">{f.text}</span>
            {f.echo ? (
              <input autoFocus={i === 0} value={values[i]} onChange={(e) => setValues(values.map((v, j) => (j === i ? e.target.value : v)))} autoComplete="off" />
            ) : (
              <PasswordInput autoFocus={i === 0} value={values[i]} onChange={(e) => setValues(values.map((v, j) => (j === i ? e.target.value : v)))} />
            )}
          </label>
        ))}
        <div className="row">
          <button type="button" className="btn" onClick={cancel}>{t("cancel")}</button>
          <span className="spacer" />
          <button className="btn primary">{t("submit")}</button>
        </div>
      </form>
    </Modal>
  );
}
