# Status implementasi Termeow — M1 + M2 Desktop (Windows)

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
| CON-03 | Exec | Selesai | Dipakai untuk pasang public key (KEY-03) |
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
| VLT-07 | Mode keamanan & key slots | Parsial | Slot `password` + `recovery` + `os` (Standard); header_mac HMAC; tulis atomik + `.prev`. Slot `biometric`/`fido2` belum |
| VLT-08 | Recovery key wajib | Selesai | 24 kata BIP39, konfirmasi 3 kata acak tidak bisa dilewati (juga dipaksa ulang saat unlock bila onboarding terputus); pulihkan + set password baru; regenerasi. QR di layar recovery; Emergency Kit PDF (A4, ID/EN, QR vektor) via dialog simpan native — QR tervalidasi dengan decoder zxing |
| VLT-10 | Reveal/copy aman | Selesai | Reveal + salin dengan re-auth; auto-hide 30 dtk; clipboard dikecualikan dari riwayat dan dihapus 60 dtk |
| PLT-07 | Settings | Selesai | Tersimpan terenkripsi di vault |
| UPD-11 | Command palette | Selesai | Ctrl+K: host + perintah + koneksi cepat `user@host` |
| UPD-19 | Bahasa Indonesia | Selesai | id (default) + en; tes kunci & placeholder identik |
| PLT-01 | Auto update | Selesai | tauri-plugin-updater; paket & versi ditandatangani Ed25519 (public key tertanam, `requireSignedVersion` menolak downgrade); unduh latar, banner restart/pasang saat keluar, tidak memaksa restart saat ada sesi; kanal stable/beta; `policy.json` (matikan/mirror); kunci di `%USERPROFILE%\.termeow-keys` (password DPAPI). Smoke `e2e-update.mjs`: signature rusak & versi palsu ditolak, 0.1.0 -> 0.1.1 terpasang & berjalan. Endpoint publik (`termeow-releases`) belum dibuat |
| DST-01 | Paket Windows | Parsial | `build.bat` → NSIS + MSI. Authenticode lewat `tools/release/sign.ps1` (signCommand Tauri: exe app, sidecar, plugin NSIS, installer); sumber sertifikat .pfx/thumbprint/sertifikat uji self-signed (`new-test-cert.ps1`), terverifikasi signtool + timestamp DigiCert. Saat ini memakai sertifikat UJI (penerbit tidak dikenal di PC lain). Sertifikat publik (beli) & winget belum |
| DST-02 | Paket Linux | Selesai (AppImage, deb, rpm, Flatpak) | Build di WSL Ubuntu 22.04 (`tools/linux/build.sh`), ditandatangani untuk updater; Secret Service (mode Standard) dengan timeout bila keyring terkunci; deteksi layar terkunci via logind/ScreenSaver; clipboard sensitif (penanda password manager). `cargo test --workspace` di Linux 104/104 (termasuk Secret Service nyata); deb terpasang + smoke headless (Xvfb) app/sidecar/jendela/Secret Service OK. rpm (Tauri, ditandatangani untuk updater; isi & dependensi dicek, belum diuji di Fedora). Flatpak `id.meng.termeow` (GNOME 50, bungkus deb; updater internal mati; shell lokal di host via `flatpak-spawn --host`): smoke `MODE=flatpak` app/sidecar/jendela/UI/shell host OK |

## User story & fitur M2 (beta desktop)

| ID | Fitur | Status | Catatan / bukti |
|---|---|---|---|
| US-04 / SFT-01 | SFTP browser | Selesai | Tab SFTP dua panel lokal/remote; drag and drop, multi-select (Ctrl), rename, chmod (oktal + pratinjau rwx), mkdir, symlink, hapus rekursif dengan konfirmasi. Tes: `sftp_browse_ops_and_recursive_transfer`, smoke M2 langkah 5-8 |
| US-04 / SFT-03 | Antrian transfer | Selesai | Upload/download rekursif di task core (UI tidak tertahan), progress + kecepatan + ETA, cancel, Ulangi = resume (download dari `.part`, upload dari ukuran remote, file lengkap dilewati); panel kembali ke folder terakhir setelah sambung ulang; path keluar folder tujuan ditolak. Tes: `sftp_resume_continues_partial_transfers`, `sftp_transfer_cancel_cleans_partial_file`, smoke langkah 8 (server dimatikan di tengah download 24 MiB, hasil identik) |
| US-05 / PFW-01 | Port forwarding | Selesai | Local (-L), remote (-R), dinamis SOCKS5 (-D); rule per host tersimpan terenkripsi; status port + jumlah koneksi; auto-start saat connect; bind default 127.0.0.1, selain loopback wajib konfirmasi. Tes: `port_forward_local_remote_dynamic`, `socks5_*`, smoke langkah 9-11 |
| US-06 / TRM-08 | Snippet | Selesai | Variabel `{{nama}}` dirender di Rust, pratinjau wajib, jalankan di satu/beberapa sesi. Tes: `variables_and_render`, smoke langkah 4. Paket snippet: entity `snippet_package` (ikut backup/restore), buat/ganti nama (nama unik)/lipat, pindah snippet antar paket, hapus paket dengan pilihan snippet dipertahankan (pindah ke Tanpa paket) atau ikut dihapus. Tes: `snippet_package_delete_moves_or_removes`, smoke M2 langkah 5 |
| US-08 / CON-08 | Jump host | Selesai | Rantai s.d. 5 hop via direct-tcpip; host key setiap hop diverifikasi dengan known_hosts milik hop itu; diwariskan dari grup; siklus ditolak. Tes: `jump_host_chain_verifies_each_hop_and_env_is_sent`, `jump_chain_*`, smoke langkah 3 |
| TRM-03 | Broadcast | Selesai (M1) | |
| CON-11 | Auto-reconnect | Selesai | Lihat gap M1 |
| CON-06 | Keepalive, env, charset | Selesai | Keepalive + env (SetEnv, diwariskan grup) + encoding terminal per host (Shift_JIS, GBK, Big5, EUC-*, KOI8-R, Windows-125x, ISO-8859-*) via encoding_rs, streaming. Tes: `ssh_charset_converts_both_directions`, `charset::*` |
| VLT-03 | Impor | Selesai | Crate `termeow-import` (fungsi murni): ssh_config (Host/pola/negasi, ProxyJump, SetEnv), PuTTY .reg (UTF-16), SecureCRT (ekspor XML + sesi .ini, folder jadi grup), CSV RFC 4180; password tidak pernah diimpor; pratinjau + deteksi host yang sudah ada |
| VLT-09 | Backup & restore | Selesai | `.tmeow-backup` = age v1; penerima password (scrypt 2^18) atau recovery key (X25519 deterministik); bisa dibuka dengan `age` CLI resmi (diuji); restore Merge/Replace + pratinjau; backup otomatis sebelum restore (maks 3). Tes: `backup_roundtrip_merge_replace_and_auto_backup`, `recovery_key_roundtrip_and_tamper` |
| KEY-03 | Pasang public key | Selesai | Append idempoten ke `~/.ssh/authorized_keys` (umask 077, chmod 600). Smoke langkah 12 |
| PLT-02 | Deeplink | Selesai | `termeow://` selalu terdaftar, `ssh://` opt-in di Pengaturan; selalu dialog konfirmasi, tidak pernah auto-connect; password di URL dibuang; link menunggu sampai vault terbuka; single-instance meneruskan link ke jendela yang ada. Tes: `deeplink::*`, smoke `e2e-deeplink.mjs` 4/4 |
| PLT-03 | Crash reporting opt-in | Selesai | Default OFF; panic app & sidecar ditulis lokal setelah scrubber (password/token/PEM/kunci SSH/hex/base64/user@host/IP/hostname opsional/path home/frasa recovery); kirim hanya bila opt-in ke DSN Sentry/GlitchTip milik pengguna (envelope, https; http hanya localhost). Tes: `crash::*`, `opt_in_upload_sends_envelope_and_deletes`, smoke `e2e-crash.mjs` 2/2 |

## Keamanan yang sudah diverifikasi otomatis

- Tidak ada plaintext (alias, address, password, username, header SQLite, master password) di file mana pun di folder vault setelah checkpoint WAL.
- Mengubah `mode` di file key slot → unlock ditolak (header_mac); menukar slot id → AAD gagal.
- Menukar blob antar entity / beda tipe → ditolak (AAD mengikat id+tipe+revisi).
- `SecretString`, `Key256`, `WireSecret` disensor di Debug; DTO UI tidak memuat password/private key.
- Password salah → jeda bertingkat 1, 2, 4 … 60 dtk.
- CSP ketat, capability Tauri hanya command aplikasi (tanpa plugin fs/shell/http), `freezePrototype`.

## Hasil verifikasi (2026-12-05)

- `cargo test --workspace`: 102 lulus, 0 gagal (14 E2E SSH vs server russh in-process: shell, auth, SFTP, transfer + cancel + resume, forward L/R/D, jump host, exec, charset).
- `cargo clippy --workspace --all-targets -D warnings`: bersih. `cargo fmt`: bersih.
- `vitest`: 14 lulus. `tsc --noEmit`: bersih.
- Smoke UI nyata M1 (`tools/smoke/e2e-ui.mjs`): 19/19 langkah lulus.
- Smoke UI nyata M2 (`tools/smoke/e2e-m2.mjs`): 15/15 langkah lulus (termasuk resume setelah server dimatikan).
- Smoke deeplink (`tools/smoke/e2e-deeplink.mjs`): 4/4. Smoke crash reporting (`tools/smoke/e2e-crash.mjs`): 2/2.

## Langkah berikutnya yang direkomendasikan

1. M2 lengkap (13/13 fitur, termasuk paket snippet).
2. Rilis publik: artefak v0.1.0 + `stable.json` + `SHA256SUMS` siap di `target/release-upload/v0.1.0` (`manifest.mjs --stage`). Belum: buat repo publik `KidzRizal/termeow-releases` + unggah; sertifikat Authenticode publik; rpm diuji di Fedora; publikasi Flathub.
3. M3: hardware key (KEY-04), agent forwarding, dll.
