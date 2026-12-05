// Lapisan IPC bertipe. WebView tidak pernah menerima rahasia (hanya has_*).
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Protocol = "ssh" | "local";
export type SecurityMode = "standard" | "protected" | "strict";

export interface HostDefaults {
  username?: string | null;
  port?: number | null;
  identity_id?: string | null;
  keepalive_secs?: number | null;
}
export interface Host {
  id: string;
  group_id: string | null;
  alias: string;
  address: string;
  protocol: Protocol;
  port: number | null;
  username: string | null;
  identity_id: string | null;
  key_id: string | null;
  keepalive_secs: number | null;
  has_password: boolean;
  tag_ids: string[];
  color: string | null;
  notes: string | null;
  pinned: boolean;
  local_shell: string | null;
}
export interface HostInput extends Omit<Host, "has_password"> {
  /** undefined/null = tidak diubah, "" = hapus */
  password?: string | null;
}
export interface Group {
  id: string;
  parent_id: string | null;
  name: string;
  color: string | null;
  defaults: HostDefaults;
}
export interface Tag { id: string; name: string }
export interface Identity { id: string; label: string; username: string; has_password: boolean; key_id: string | null }
export interface IdentityInput { id: string; label: string; username: string; password?: string | null; key_id: string | null }
export interface SshKey { id: string; label: string; key_type: string; public_key: string; fingerprint_sha256: string; has_passphrase: boolean }
export interface KnownHost { id: string; host_pattern: string; key_type: string; fingerprint_sha256: string; added_at: number }
export interface AllData { hosts: Host[]; groups: Group[]; tags: Tag[]; identities: Identity[]; keys: SshKey[]; known_hosts: KnownHost[] }
export interface Settings {
  id: string;
  language: string;
  theme: string;
  font_family: string;
  font_size: number;
  scrollback: number;
  cursor_blink: boolean;
  copy_on_select: boolean;
  confirm_multiline_paste: boolean;
  auto_lock_minutes: number;
  default_local_shell: string | null;
  recovery_confirmed: boolean;
  lock_on_os_lock: boolean;
}
export interface VaultStatus {
  exists: boolean;
  unlocked: boolean;
  mode: SecurityMode | null;
  store_available: boolean;
  store_name: string;
  retry_after_secs: number | null;
  pending_recovery_confirm: boolean;
  data_dir: string;
}
export interface RecoveryChallenge { words: string[]; confirm_indices: [number, number, number] }
export interface AppInfo { version: string; core_mode: string; default_shell: string; os: string }
export interface AppError { code: string; message: string }
export interface Opened { sid: number; title: string }

export type HostKeyStatus = "unknown" | "changed";
export type Prompt =
  | { kind: "host_key"; host: string; port: number; key_type: string; fingerprint_sha256: string; status: HostKeyStatus; old_fingerprints: string[] }
  | { kind: "password"; host: string; username: string }
  | { kind: "passphrase"; key_label: string }
  | { kind: "keyboard_interactive"; name: string; instructions: string; prompts: { text: string; echo: boolean }[] };

export type ErrorKind =
  | "dns" | "timeout" | "refused" | "host_key_rejected" | "host_key_changed" | "auth_failed"
  | "algorithm" | "disconnected" | "pty" | "cancelled" | "other";

export type SessionEvent =
  | { type: "ready"; sid: number; banner: string | null }
  | { type: "error"; sid: number; kind: ErrorKind; message: string }
  | { type: "exit"; sid: number; status: number | null; reason: string; lost: boolean }
  | { type: "prompt"; sid: number; prompt_id: number; prompt: Prompt }
  | { type: "host_key_saved"; sid: number; host: string; port: number; fingerprint: string };

export type PromptAnswer =
  | { type: "accept_save" }
  | { type: "accept_once" }
  | { type: "text"; values: string[] }
  | { type: "cancel" };

export function errMsg(e: unknown): string {
  if (e && typeof e === "object" && "message" in e) return String((e as AppError).message);
  return String(e);
}
export function errCode(e: unknown): string | undefined {
  if (e && typeof e === "object" && "code" in e) return String((e as AppError).code);
  return undefined;
}

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  vaultStatus: () => invoke<VaultStatus>("vault_status"),
  vaultCreate: (password: string, mode: SecurityMode) => invoke<RecoveryChallenge>("vault_create", { password, mode }),
  vaultUnlockOs: () => invoke<void>("vault_unlock_os"),
  vaultSetMode: (password: string, mode: SecurityMode) => invoke<void>("vault_set_mode", { password, mode }),
  recoveryQr: () => invoke<[number, boolean[]]>("recovery_qr"),
  saveEmergencyKit: (lang: string) => invoke<string | null>("save_emergency_kit", { lang }),
  secretCopy: (kind: "host" | "identity", id: string, password: string) => invoke<void>("secret_copy", { kind, id, password }),
  vaultConfirmRecovery: (answers: string[]) => invoke<void>("vault_confirm_recovery", { answers }),
  vaultUnlock: (password: string) => invoke<RecoveryChallenge | null>("vault_unlock", { password }),
  vaultUnlockRecovery: (words: string, newPassword: string) =>
    invoke<RecoveryChallenge>("vault_unlock_recovery", { words, newPassword }),
  vaultLock: () => invoke<void>("vault_lock"),
  vaultTouch: () => invoke<void>("vault_touch"),
  vaultChangePassword: (oldPassword: string, newPassword: string) =>
    invoke<void>("vault_change_password", { oldPassword, newPassword }),
  vaultRegenerateRecovery: (password: string) => invoke<RecoveryChallenge>("vault_regenerate_recovery", { password }),

  listAll: () => invoke<AllData>("list_all"),
  saveHost: (host: HostInput) => invoke<string>("save_host", { host }),
  deleteHost: (id: string) => invoke<void>("delete_host", { id }),
  saveGroup: (group: Group) => invoke<string>("save_group", { group }),
  deleteGroup: (id: string) => invoke<void>("delete_group", { id }),
  saveTag: (tag: Tag) => invoke<string>("save_tag", { tag }),
  deleteTag: (id: string) => invoke<void>("delete_tag", { id }),
  saveIdentity: (identity: IdentityInput) => invoke<string>("save_identity", { identity }),
  deleteIdentity: (id: string) => invoke<void>("delete_identity", { id }),
  generateKey: (label: string, kind: string) => invoke<SshKey>("generate_key", { label, kind }),
  importKey: (label: string, privateKey: string, passphrase: string | null) =>
    invoke<SshKey>("import_key", { label, privateKey, passphrase }),
  deleteKey: (id: string) => invoke<void>("delete_key", { id }),
  publicKey: (id: string) => invoke<string>("public_key", { id }),
  deleteKnownHost: (id: string) => invoke<void>("delete_known_host", { id }),
  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  secretReveal: (kind: "host" | "identity", id: string, password: string) =>
    invoke<string>("secret_reveal", { kind, id, password }),

  openHost: (hostId: string, cols: number, rows: number) => invoke<Opened>("session_open_host", { hostId, cols, rows }),
  openLocal: (shell: string | null, cols: number, rows: number) => invoke<Opened>("session_open_local", { shell, cols, rows }),
  quickConnect: (spec: string, cols: number, rows: number) => invoke<Opened>("session_quick_connect", { spec, cols, rows }),
  write: (sid: number, data: string) => invoke<void>("session_write", { sid, data }),
  resize: (sid: number, cols: number, rows: number) => invoke<void>("session_resize", { sid, cols, rows }),
  close: (sid: number) => invoke<void>("session_close", { sid }),
  answer: (promptId: number, answer: PromptAnswer) => invoke<void>("prompt_answer", { promptId, answer }),
};

export function onOutput(cb: (sid: number, data: Uint8Array) => void): Promise<UnlistenFn> {
  return listen<{ sid: number; data: string }>("term-output", (e) => cb(e.payload.sid, b64decode(e.payload.data)));
}
export function onSessionEvent(cb: (e: SessionEvent) => void): Promise<UnlistenFn> {
  return listen<SessionEvent>("session-event", (e) => cb(e.payload));
}
export function onVaultLocked(cb: () => void): Promise<UnlistenFn> {
  return listen("vault-locked", () => cb());
}

export function b64decode(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
