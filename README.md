# Termeow (apps/)

SSH client & terminal open source (Tauri 2 + Rust + React/xterm.js). Implementasi
**M1 Desktop MVP-core (Windows)** sesuai `../docs` (01-PRD, 03-architecture, 07, 09).

## Struktur

```
apps/
  Cargo.toml                  workspace Rust
  crates/
    termeow-proto/            pesan host<->core (serde) + framing MessagePack + Transport mpsc
    termeow-crypto/           Key256/SecretString (zeroize), XChaCha20-Poly1305 envelope v1,
                              HKDF label, Argon2id, HMAC header, recovery key BIP39 24 kata
    termeow-vault/            key slots (LUKS-style, CBOR), SQLCipher 4 (raw key), entity
                              terenkripsi per item, resolver pewarisan grup, fuzzy search, throttle
    termeow-core/             sesi SSH (russh, ring), terminal lokal (ConPTY via portable-pty),
                              prompt host key/password/passphrase/keyboard-interactive, keygen;
                              bin `termeow-core` = sidecar stdio; examples/dev_sshd = server uji
  termeow/                    app Tauri 2
    src/                      React 19 + TypeScript + xterm.js + zustand
    src-tauri/                app host Rust: command IPC bertipe, supervisor sidecar, auto-lock
  tools/smoke/                E2E UI nyata lewat WebView2 DevTools Protocol
  build.bat / dev.bat         build rilis / mode dev
  cargo-msvc.bat              cargo lewat vcvars VS Build Tools 2022
```

## Prasyarat (Windows)

- Rust stable (MSVC), VS Build Tools 2022 "Desktop development with C++"
- Node.js 20+ (npm)
- Perl untuk build OpenSSL vendored (SQLCipher): Strawberry Perl portable di
  `D:\Software\cargo-tools\strawberry-perl` (dipakai lewat `OPENSSL_SRC_PERL` di skrip .bat)
- WebView2 Runtime (sudah ada di Windows 11)

## Perintah

```
build.bat                  installer NSIS + MSI -> target\release\bundle\
build.bat --no-bundle      hanya target\release\termeow.exe (+ termeow-core.exe)
dev.bat                    Vite + tauri dev (hot reload UI)

cargo-msvc.bat test --workspace                          44 tes Rust (unit + E2E SSH in-process)
cargo-msvc.bat clippy --workspace --all-targets -- -D warnings
cd termeow && npm test                                   tes vitest (layout, fuzzy, i18n, strength)
```

## Uji manual cepat dengan server SSH lokal

```
cargo-msvc.bat run -p termeow-core --example dev_sshd -- 2222
  login: meow / purr-purr-123     (keyboard-interactive: otp / 424242)
```
Di Termeow: Koneksi cepat `meow@127.0.0.1:2222`, atau tambah host.

## Smoke E2E UI (aplikasi nyata)

```
set TERMEOW_DATA_DIR=%TEMP%\tmeow-e2e   (folder kosong)
set TERMEOW_FAST_KDF_FOR_TESTS=1
set WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333
start target\debug\termeow.exe          (build dengan --features custom-protocol)
node tools\smoke\e2e-ui.mjs             16 langkah: vault -> recovery -> host -> SSH -> ... -> palette
```

## Variabel lingkungan

| Variabel | Fungsi |
|---|---|
| `TERMEOW_DATA_DIR` | Lokasi vault (default `%APPDATA%\Termeow`) |
| `TERMEOW_IN_PROCESS=1` | Paksa core in-process (tanpa sidecar) |
| `TERMEOW_LOG` | Filter log (mis. `debug`) |
| `TERMEOW_FAST_KDF_FOR_TESTS` | Argon2id minimum (64 MiB). HANYA untuk tes |

Status per fitur: lihat `IMPLEMENTATION_STATUS.md`.
