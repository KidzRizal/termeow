# Status implementasi Termeow — M1 Desktop MVP-core (Windows)

Tanggal: 2026-12-05. Referensi: docs/04-roadmap.md (M1), 02-feature-mapping.md, 09-vault-security.md.

Legenda: **Selesai** = jalan + ada tes otomatis · **Parsial** = jalan, sebagian AC belum · **Belum**.

## User story M1

| US | Status | Bukti |
|---|---|---|
| US-01 Koneksi SSH pertama | Selesai | Form host (alias/address/port 22/username/auth); dialog fingerprint SHA256 Accept/Accept once/Cancel; host key berubah = blokir merah + ketik nama host untuk ganti. Tes: `termeow-core/tests/e2e.rs` (unknown/accept, known skip, changed blocked), smoke UI langkah 6-8, 15. Latensi klik→ready di LAN lokal: ~66 ms (AC4 < 1,5 s) |
| US-02 Organisasi host | Selesai | Grup bertingkat + default diwariskan (username/port/identity/keepalive), tag, fuzzy search. Tes: `resolve.rs` (nearest group wins, siklus aman), `search.rs` + `fuzzy.test.ts` (5.000 host < 50 ms) |
| US-03 Split & broadcast | Selesai | Split kanan/bawah s.d. 16 pane (4x4), resize drag, broadcast per tab (Ctrl+Shift+B). Tes: `layout.test.ts`, smoke langkah 10 |
| US-07 Vault terenkripsi | Selesai (kecuali Strict) | SQLCipher 4 (raw key HKDF) + envelope XChaCha20-Poly1305 per entity (AAD id/type/vault/revision, padding 256 B); master password Argon2id (dikalibrasi, min 64 MiB); auto-lock idle; lock manual Ctrl+L; rahasia tidak pernah ke WebView (`has_password`); reveal password butuh re-auth + auto-hide 30 dtk. Tes: `no_plaintext_on_disk`, `tampering_detected`, `entity_type_confusion_rejected`, `host_dto_never_contains_password`. Mode Standard: slot `os` dengan kunci pembungkus acak di Windows Credential Manager (Linux: Secret Service), dipilih saat onboarding, bisa diganti di Pengaturan (re-auth); ganti ke Protected menghapus entri store. Buka otomatis hanya saat app dijalankan; setelah lock tetap minta password. Fallback ke Protected bila store tidak ada. Lock saat layar Windows terkunci (WTS, cek tiap 3 dtk, bisa dimatikan). Salin password ke clipboard: re-auth, dikecualikan dari riwayat/cloud clipboard, dihapus 60 dtk. Tes: `standard_mode_auto_unlock_and_switch`, `os_slot_*`, `windows_credential_manager_roundtrip`. **Belum:** mode Strict (FIDO2) |

## Fitur M1 (02-feature-mapping)

| ID | Fitur | Status | Catatan |
|---|---|---|---|
| CON-01 | SSH password/key | Selesai | russh 0.66 (ring), kex curve25519/mlkem, ed25519/ecdsa/rsa-sha2 |
| CON-02 | Host key verification | Selesai | known_hosts di vault (terenkripsi), per host:port |
| CON-03 | Exec | Selesai (core) | `session.exec` + `ExecResult` (belum dipakai UI) |
| CON-04 | Keyboard-interactive | Selesai | Prompt multi-field, OTP. Tes e2e |
| CON-05 | Passphrase prompt | Selesai | Diminta maks 3x bila key terenkripsi tanpa passphrase tersimpan |
| CON-15 | Terminal lokal | Selesai | ConPTY; default pwsh → powershell → cmd; shell kustom per host / setting |
| KEY-01 | Keygen & import | Selesai | Ed25519/ECDSA P-256/P-384/RSA-4096; import OpenSSH/PEM/PuTTY (+passphrase). Tes `keys.rs` |
| KEY-02 | Identities | Selesai | Username + password/key, dipakai host & default grup |
| TRM-01 | Tabs | Selesai | Ctrl+Tab/PgUp/PgDn, middle-click tutup |
| TRM-02 | Split view | Selesai | Lihat US-03 |
| TRM-05 | Search di terminal | Selesai | Ctrl+Shift+F (xterm addon-search) |
| TRM-06 | Tema & font | Selesai | Meow Dark/Light, Solarized Dark; font, ukuran, scrollback (default 10.000) |
| VLT-01 | Host/grup/tag | Selesai | |
| VLT-02 | Enkripsi at-rest | Selesai | Lihat US-07 |
| VLT-07 | Mode keamanan & key slots | Parsial | Slot `password` + `recovery`; header_mac HMAC; tulis atomik + `.prev`. Slot `os`/`biometric`/`fido2` belum |
| VLT-08 | Recovery key wajib | Selesai | 24 kata BIP39, konfirmasi 3 kata acak tidak bisa dilewati (juga dipaksa ulang saat unlock bila onboarding terputus); pulihkan + set password baru; regenerasi. QR di layar recovery; Emergency Kit PDF (A4, ID/EN, QR vektor) via dialog simpan native — QR tervalidasi dengan decoder zxing |
| VLT-10 | Reveal/copy aman | Parsial | Reveal identitas dengan re-auth + auto-hide 30 dtk; copy-with-clear belum |
| PLT-07 | Settings | Selesai | Tersimpan terenkripsi di vault |
| UPD-11 | Command palette | Selesai | Ctrl+K: host + perintah + koneksi cepat `user@host` |
| UPD-19 | Bahasa Indonesia | Selesai | id (default) + en; tes kunci & placeholder identik |
| PLT-01 | Auto update | Belum | Butuh kunci signing + endpoint rilis |
| DST-01 | Paket Windows | Parsial | `build.bat` → NSIS + MSI (unsigned). Signing Authenticode/winget belum |
| DST-02 | Paket Linux | Belum | Struktur siap (portable-pty/openpty, Secret Service belum) |

## Keamanan yang sudah diverifikasi otomatis

- Tidak ada plaintext (alias, address, password, username, header SQLite, master password) di file mana pun di folder vault setelah checkpoint WAL.
- Mengubah `mode` di file key slot → unlock ditolak (header_mac); menukar slot id → AAD gagal.
- Menukar blob antar entity / beda tipe → ditolak (AAD mengikat id+tipe+revisi).
- `SecretString`, `Key256`, `WireSecret` disensor di Debug; DTO UI tidak memuat password/private key.
- Password salah → jeda bertingkat 1, 2, 4 … 60 dtk.
- CSP ketat, capability Tauri hanya command aplikasi (tanpa plugin fs/shell/http), `freezePrototype`.

## Hasil verifikasi (2026-12-05)

- `cargo test --workspace`: 44 lulus, 0 gagal (termasuk 6 E2E SSH vs server russh in-process).
- `cargo clippy --workspace --all-targets -D warnings`: bersih. `cargo fmt`: bersih.
- `vitest`: 8 lulus. `tsc --noEmit`: bersih.
- Smoke UI nyata (`tools/smoke/e2e-ui.mjs`, app debug + sidecar + dev_sshd): 16/16 langkah lulus.

## Langkah berikutnya yang direkomendasikan

Gap M1 di atas sudah ditutup (Standard/WCM, QR + PDF, clipboard sensitif, auto-reconnect CON-11: deteksi putus vs selesai di core, backoff 1-2-4-8-15-30 dtk maks 8x, banner + Batal/Sekarang, scrollback tetap). Berikutnya: M2 (SFTP, port forwarding, sinkronisasi).
4. M2: SFTP (SFT-01/03), port forwarding (PFW-01), snippet (TRM-08), jump host (CON-08).
5. Paket: signing + updater (PLT-01), Linux AppImage/deb.
