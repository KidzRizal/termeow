<div align="center">

<img src="termeow/public/icon.png" width="96" alt="Termeow logo" />

# Termeow

**A beautiful, fast SSH client that can't read your secrets.** 🐾

Open-source SSH client and terminal built with Tauri 2, Rust, React and xterm.js.
Your hosts, passwords and keys stay in an encrypted vault on your own device.

![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)
![Tauri](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-8A6FDF)
![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)

<img src="docs/assets/screenshot.png" alt="Termeow running a local bash session" width="900" />

</div>

---

## ✨ Features

**🔐 Encrypted vault**
- SQLCipher 4 database plus per-item XChaCha20-Poly1305 envelopes, with the master password run through Argon2id
- 24-word BIP39 recovery key, with a QR code and a printable Emergency Kit PDF
- Two unlock modes: Standard (OS keychain: Windows Credential Manager or Secret Service) and Protected (always ask for the password)
- Auto-lock when idle or when the OS screen locks; passwords and private keys never reach the WebView

**🖥️ Terminal**
- Tabs, split panes up to 4×4, and broadcast input to every pane in a tab
- Local shell with a shell picker (ConPTY on Windows, PTY on Linux) and an automatic Nerd Font fallback for prompt icons
- In-terminal search, themes (Meow Dark, Meow Light, Solarized Dark) and configurable scrollback
- Per-host character encoding (Shift_JIS, GBK, Big5, EUC-*, KOI8-R, Windows-125x, ISO-8859-*)

**🌐 SSH**
- Password, public key and keyboard-interactive (OTP) auth; Ed25519, ECDSA and RSA keys
- Host key verification with known hosts stored in the vault
- Jump host chains up to 5 hops, with each hop's host key verified
- Keepalive, environment variables and auto-reconnect

**📂 SFTP and port forwarding**
- Two-pane SFTP browser with drag and drop, chmod, rename and recursive delete
- Transfer queue with progress and ETA, plus resumable uploads and downloads
- Local (-L), remote (-R) and dynamic SOCKS5 (-D) forwarding

**🗂️ Organization**
- Host dashboard with card and list views, nested groups that pass defaults down to their hosts, and tags
- Fuzzy search (5,000 hosts in under 50 ms) and a command palette (`Ctrl+K`) with quick connect `user@host`
- Snippets with `{{variables}}`, organized into packages
- Import from `ssh_config`, PuTTY, SecureCRT and CSV; backup and restore with `age`-compatible encrypted files

**🚀 Platform**
- Signed auto-updates (stable and beta channels)
- `termeow://` deep links, with opt-in `ssh://` handling
- Opt-in crash reporting with scrubbing of sensitive data
- English and Bahasa Indonesia

Per-feature status and test evidence are in [`IMPLEMENTATION_STATUS.md`](IMPLEMENTATION_STATUS.md).

## 📦 Project layout

```
Cargo.toml                  Rust workspace
crates/
  termeow-proto/            host <-> core messages (serde), MessagePack framing
  termeow-crypto/           zeroizing secrets, XChaCha20-Poly1305 envelope, HKDF, Argon2id, BIP39
  termeow-vault/            key slots, SQLCipher storage, group inheritance, fuzzy search
  termeow-import/           ssh_config / PuTTY / SecureCRT / CSV importers
  termeow-core/             SSH sessions (russh), SFTP, forwarding, local PTY, keygen
                            bin `termeow-core` = stdio sidecar; examples/dev_sshd = test server
termeow/                    Tauri 2 app
  src/                      React 19 + TypeScript + xterm.js + zustand
  src-tauri/                Rust host: typed IPC commands, sidecar supervisor, auto-lock
tools/
  linux/                    Linux build, tests, Flatpak and headless smoke scripts
  release/                  signing and release manifest
  smoke/                    real-app end-to-end UI tests over DevTools Protocol
```

## 🛠️ Building

### Prerequisites

- Rust stable (MSVC toolchain on Windows)
- Node.js 20+
- Windows: VS Build Tools 2022 ("Desktop development with C++"), Perl for vendored OpenSSL, and the WebView2 Runtime (included in Windows 11)
- Linux: WebKitGTK 4.1 and the usual Tauri system dependencies

### Windows

```
build.bat                  NSIS + MSI installers -> target\release\bundle\
build.bat --no-bundle      only target\release\termeow.exe (+ termeow-core.exe)
dev.bat                    Vite + tauri dev with hot reload
```

### Linux

```
tools/linux/build.sh       AppImage, deb, rpm and Flatpak
tools/linux/test.sh        full test suite with a real Secret Service
```

Or build the app directly:

```
cd termeow && npm ci && npm run build && cd ..
cargo build --release -p termeow-core --bin termeow-core
cp target/release/termeow-core termeow/src-tauri/binaries/termeow-core-x86_64-unknown-linux-gnu
cargo build --release -p termeow-app --features custom-protocol
./target/release/termeow
```

## 🧪 Testing

```
cargo test --workspace                                   Rust unit + in-process SSH E2E tests
cargo clippy --workspace --all-targets -- -D warnings
cd termeow && npm test                                   vitest (layout, fuzzy search, i18n, fonts)
```

(On Windows, run cargo through `cargo-msvc.bat`.)

### Try it against a local SSH server

```
cargo run -p termeow-core --example dev_sshd -- 2222
  login: meow / purr-purr-123      (keyboard-interactive: otp / 424242)
```

Then in Termeow, quick connect to `meow@127.0.0.1:2222` or add it as a host.

### End-to-end UI smoke test (Windows)

```
set TERMEOW_DATA_DIR=%TEMP%\tmeow-e2e          (empty folder)
set TERMEOW_FAST_KDF_FOR_TESTS=1
set WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333
start target\debug\termeow.exe                 (built with --features custom-protocol)
node tools\smoke\e2e-ui.mjs                    vault -> recovery -> host -> SSH -> split -> palette
```

## ⚙️ Environment variables

| Variable | Purpose |
|---|---|
| `TERMEOW_DATA_DIR` | Vault location (default `%APPDATA%\Termeow` on Windows) |
| `TERMEOW_IN_PROCESS=1` | Run the core in-process instead of as a sidecar |
| `TERMEOW_LOG` | Log filter, e.g. `debug` |
| `TERMEOW_FAST_KDF_FOR_TESTS` | Minimum Argon2id cost (64 MiB). Tests only |

## 📄 License

Dual-licensed under Apache-2.0 or MIT, at your option.
