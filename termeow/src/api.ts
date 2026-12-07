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
  jump_host_ids?: string[];
  env?: [string, string][];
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
  jump_host_ids: string[];
  env: [string, string][];
  charset: string | null;
}
export const CHARSETS = [
  "utf-8", "iso-8859-1", "iso-8859-2", "iso-8859-5", "iso-8859-15", "windows-1250", "windows-1251",
  "windows-1252", "koi8-r", "shift_jis", "euc-jp", "euc-kr", "gbk", "gb18030", "big5",
] as const;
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
  crash_reports: boolean;
  crash_dsn: string | null;
  crash_scrub_hosts: boolean;
  auto_update: boolean;
  update_beta: boolean;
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
export interface AppInfo { version: string; core_mode: string; default_shell: string; shells: string[]; os: string }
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

// ---------- M2: SFTP, port forwarding, snippet, import, backup ----------
export type FileKind = "file" | "dir" | "symlink" | "other";
export interface FileEntry { name: string; path: string; kind: FileKind; size: number; mode: number | null; mtime: number | null; link_target: string | null }
export interface LocalEntry { name: string; path: string; kind: FileKind; size: number; mtime: number | null }
export type SftpOp =
  | { op: "realpath"; path: string }
  | { op: "list"; path: string }
  | { op: "stat"; path: string }
  | { op: "mkdir"; path: string }
  | { op: "remove"; path: string; recursive: boolean }
  | { op: "rename"; from: string; to: string }
  | { op: "chmod"; path: string; mode: number }
  | { op: "symlink"; target: string; link: string }
  | { op: "upload"; transfer_id: number; local: string; remote: string; resume?: boolean }
  | { op: "download"; transfer_id: number; remote: string; local: string; resume?: boolean };
export type SftpReply =
  | { type: "done" }
  | { type: "path"; path: string }
  | { type: "entries"; path: string; entries: FileEntry[] }
  | { type: "entry"; entry: FileEntry }
  | { type: "error"; message: string; code: number | null };
export type ForwardKind = "local" | "remote" | "dynamic";
export interface PfRule { id: string; host_id: string; label: string; kind: ForwardKind; bind_host: string; bind_port: number; dest_host: string; dest_port: number; auto_start: boolean }
export interface SnippetPackage { id: string; name: string }
export interface Snippet { id: string; name: string; script: string; package: string | null; variables: string[] }
export interface ImportedHost { alias: string; address: string; port: number | null; username: string | null; jump: string[]; group: string | null; identity_file: string | null; exists: boolean }
export interface ImportPreview { format: "ssh_config" | "putty" | "csv"; hosts: ImportedHost[]; warnings: string[] }
export interface BackupPreview { created_at: number; app_version: string; counts: [string, number][] }

export const m2 = {
  sftpOpen: (hostId: string) => invoke<Opened>("sftp_open", { hostId }),
  sftpOp: (sid: number, op: SftpOp) => invoke<number>("sftp_op", { sid, op }),
  transferCancel: (transferId: number) => invoke<void>("transfer_cancel", { transferId }),
  localList: (path: string | null) => invoke<[string, LocalEntry[]]>("local_list", { path }),
  localParent: (path: string) => invoke<string | null>("local_parent", { path }),
  pfList: () => invoke<PfRule[]>("pf_list"),
  pfSave: (rule: PfRule, confirmExposed: boolean) => invoke<string>("pf_save", { rule, confirmExposed }),
  pfDelete: (id: string) => invoke<void>("pf_delete", { id }),
  pfStart: (ruleId: string) => invoke<Opened>("pf_start", { ruleId }),
  snippetList: () => invoke<Snippet[]>("snippet_list"),
  snippetSave: (snippet: Snippet) => invoke<string>("snippet_save", { snippet }),
  snippetDelete: (id: string) => invoke<void>("snippet_delete", { id }),
  snippetPackageList: () => invoke<SnippetPackage[]>("snippet_package_list"),
  snippetPackageSave: (pkg: SnippetPackage) => invoke<string>("snippet_package_save", { package: pkg }),
  snippetPackageDelete: (id: string, withSnippets: boolean) => invoke<number>("snippet_package_delete", { id, withSnippets }),
  snippetMove: (ids: string[], pkg: string | null) => invoke<void>("snippet_move", { ids, package: pkg }),
  snippetRender: (id: string, values: [string, string][]) => invoke<string>("snippet_render", { id, values }),
  snippetRun: (id: string, values: [string, string][], sids: number[]) => invoke<void>("snippet_run", { id, values, sids }),
  keyInstall: (keyId: string, hostId: string) => invoke<Opened>("key_install", { keyId, hostId }),
  importPick: () => invoke<ImportPreview | null>("import_pick"),
  importCommit: (indices: number[], groupName: string | null) => invoke<number>("import_commit", { indices, groupName }),
  backupExport: (masterPassword: string, backupPassword: string | null, recoveryWords: string | null) =>
    invoke<string | null>("backup_export", { masterPassword, backupPassword, recoveryWords }),
  backupOpen: (backupPassword: string | null, recoveryWords: string | null) =>
    invoke<BackupPreview | null>("backup_open", { backupPassword, recoveryWords }),
  backupRestore: (replace: boolean, masterPassword: string) => invoke<number>("backup_restore", { replace, masterPassword }),
};

export type DeepLink =
  | { kind: "ssh"; user: string | null; host: string; port: number; password_dropped: boolean }
  | { kind: "host"; id: string };
export type UpdateState =
  | { state: "disabled"; reason: string }
  | { state: "idle" }
  | { state: "checking" }
  | { state: "up_to_date"; checked_at: number }
  | { state: "downloading"; version: string; done: number; total: number | null }
  | { state: "ready"; version: string; notes: string | null }
  | { state: "error"; message: string };
export const updates = {
  status: () => invoke<UpdateState>("update_status"),
  check: () => invoke<UpdateState>("update_check"),
  install: (force: boolean) => invoke<void>("update_install", { force }),
  onExit: (enabled: boolean) => invoke<void>("update_on_exit", { enabled }),
};
export function onUpdateState(cb: (s: UpdateState) => void): Promise<UnlistenFn> {
  return listen<UpdateState>("update-state", (e) => cb(e.payload));
}
export const crashApi = {
  status: () => invoke<{ pending: number; dir: string }>("crash_status"),
  sendNow: () => invoke<number>("crash_send_now"),
  clear: () => invoke<number>("crash_clear"),
  validateDsn: (dsn: string) => invoke<string>("crash_validate_dsn", { dsn }),
};
export const links = {
  take: () => invoke<{ Ok: DeepLink } | { Err: string } | null>("deeplink_take"),
  sshHandlerStatus: () => invoke<boolean>("ssh_handler_status"),
  sshHandlerSet: (enabled: boolean) => invoke<boolean>("ssh_handler_set", { enabled }),
};
export function onDeepLink(cb: () => void): Promise<UnlistenFn> {
  return listen("deep-link", () => cb());
}

export function onSftpResult(cb: (e: { sid: number; req_id: number; reply: SftpReply }) => void): Promise<UnlistenFn> {
  return listen<{ sid: number; req_id: number; reply: SftpReply }>("sftp-result", (e) => cb(e.payload));
}
export function onTransfer(
  progress: (e: { id: number; done: number; total: number; current: string }) => void,
  done: (e: { id: number; error: string | null; cancelled: boolean }) => void,
): Promise<UnlistenFn[]> {
  return Promise.all([
    listen<{ id: number; done: number; total: number; current: string }>("transfer-progress", (e) => progress(e.payload)),
    listen<{ id: number; error: string | null; cancelled: boolean }>("transfer-done", (e) => done(e.payload)),
  ]);
}
export function onForward(cb: (e: { sid: number; bound_port?: number; active?: number }) => void): Promise<UnlistenFn> {
  return listen<{ sid: number; bound_port?: number; active?: number }>("forward-event", (e) => cb(e.payload));
}
export function onExecResult(cb: (e: { sid: number; exit_code: number | null; stdout: string; stderr: string }) => void): Promise<UnlistenFn> {
  return listen<{ sid: number; exit_code: number | null; stdout: string; stderr: string }>("exec-result", (e) => cb(e.payload));
}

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
