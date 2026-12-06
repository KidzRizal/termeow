# Rilis Termeow

## Kunci signing updater (PLT-01)

- Kunci privat: `%USERPROFILE%\.termeow-keys\updater.key` (folder hanya bisa dibaca akun Windows pemilik).
- Password kunci: `updater.key.password.dpapi`, terenkripsi DPAPI (CurrentUser). `tools\release\keypass.ps1`
  mencetaknya; `build.bat` memakainya otomatis.
- Public key: `updater.key.pub`, sudah ditanam di `termeow/src-tauri/tauri.conf.json` (`plugins.updater.pubkey`).
- **Backup** ketiga file ini ke tempat offline (mis. flashdisk terenkripsi). Jika kunci hilang, pengguna versi
  lama tidak bisa menerima update lagi (harus instal ulang manual dengan kunci baru).
- DPAPI terikat ke akun Windows ini. Untuk CI/komputer lain, set env `TAURI_SIGNING_PRIVATE_KEY` (isi file kunci)
  dan `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` dari secret store CI.

## Authenticode (tanda tangan exe/installer Windows)

`tauri build` memanggil `tools/release/sign.ps1` untuk tiap exe, sidecar, installer NSIS dan MSI
(`bundle.windows.signCommand`). Sumber sertifikat, berurutan:

1. `TERMEOW_SIGN_PFX` (+ `TERMEOW_SIGN_PFX_PASSWORD`): file .pfx (sertifikat beli / CI).
2. `TERMEOW_SIGN_THUMBPRINT`: sertifikat di `Cert:\CurrentUser\My`.
3. `%USERPROFILE%\.termeow-keys\authenticode.thumbprint` (dibuat `new-test-cert.ps1`).

Tanpa sertifikat file dilewati (installer unsigned). `TERMEOW_SIGN_REQUIRED=1` membuat build gagal bila
sertifikat tidak ada; pakai ini untuk rilis resmi. Timestamp: `TERMEOW_SIGN_TIMESTAMP` (default DigiCert).

Sertifikat uji (self-signed, hanya untuk uji; SmartScreen tetap menganggap penerbit tidak dikenal):

```
powershell -ExecutionPolicy Bypass -File tools\release\new-test-cert.ps1          :: buat + pakai
powershell -ExecutionPolicy Bypass -File tools\release\new-test-cert.ps1 -Trust   :: + percayai di PC ini
powershell -ExecutionPolicy Bypass -File tools\release\new-test-cert.ps1 -Remove  :: hapus
```

Saat beli sertifikat: set `TERMEOW_SIGN_PFX`/`TERMEOW_SIGN_THUMBPRINT` dan hapus sertifikat uji (`-Remove`).

## Build

Windows (di repo `apps/`):

```
build.bat                                   :: installer NSIS + MSI + .sig untuk updater
build.bat --config path\versi.json          :: argumen tambahan diteruskan ke `tauri build`
```

Linux (WSL Ubuntu 22.04, distro `termeow-build` di `D:\Software\cargo-tools\wsl\termeow-build`; lihat `tools/linux/`).
Buat ulang distro bila hilang:

```
wsl --import termeow-build D:\Software\cargo-tools\wsl\termeow-build ubuntu-jammy-wsl-amd64-ubuntu22.04lts.rootfs.tar.gz
wsl -d termeow-build -u root -- bash /mnt/d/Document/Project/Termeow/apps/tools/linux/setup-wsl.sh
powershell -ExecutionPolicy Bypass -File tools\linux\push-key.ps1     :: kunci signing updater ke distro
```

Build:

```
wsl -d termeow-build -u builder -- bash /mnt/d/Document/Project/Termeow/apps/tools/linux/build.sh
```

Hasil: `target/release/bundle/{nsis,msi}` (Windows) dan `target-linux/release/bundle/{appimage,deb,rpm,flatpak}` (Linux).
Flatpak membungkus deb yang sama (`tools/linux/flatpak/`), memakai runtime GNOME 50 (naikkan bila runtime EOL), update lewat
`flatpak update` (updater internal mati di dalam Flatpak), dan menjalankan shell lokal di host lewat
`flatpak-spawn --host`.

## Manifest updater

Updater membaca `https://github.com/KidzRizal/termeow-releases/releases/latest/download/<kanal>.json`
(`stable.json` atau `beta.json`). Repo kode (`termeow`) private, jadi file rilis ditaruh di repo publik terpisah
`KidzRizal/termeow-releases`. Endpoint bisa dipindah ke server sendiri lewat `update_endpoint` di
`<data>/policy.json` (berlaku per mesin) atau dengan mengubah `DEFAULT_BASE` di `src-tauri/src/updater.rs`.

Langkah rilis:

1. Naikkan `version` di `termeow/src-tauri/tauri.conf.json` dan `Cargo.toml` workspace.
2. `build.bat` (Windows) dan `tools/linux/build.sh` (Linux).
3. Buat manifest + folder siap unggah (Windows dan Linux sekaligus):
   ```
   node tools/release/manifest.mjs --base https://github.com/KidzRizal/termeow-releases/releases/download/v0.2.0 ^
        --notes "Ringkasan perubahan" --out stable.json ^
        --bundle target/release/bundle,target-linux/release/bundle --stage target/release-upload/v0.2.0
   ```
   `--stage` menyalin installer, `.sig`, Flatpak, `stable.json` dan `SHA256SUMS` ke satu folder.
4. Unggah installer + `.sig` + `stable.json` ke release `v0.2.0` di `termeow-releases`, lalu tandai sebagai
   *latest* (URL `releases/latest/download/stable.json` mengikuti release latest).
5. Kanal beta: buat `beta.json` dari build beta dan unggah juga ke release latest.

Keamanan: paket diverifikasi terhadap public key yang tertanam; manifest wajib cocok dengan versi yang
ditandatangani (`requireSignedVersion`), sehingga manifest palsu tidak bisa memaksa downgrade.

## Kebijakan organisasi / distro

- `<data>/policy.json`: `{ "updates": false }` mematikan updater; `{ "update_endpoint": "https://mirror/termeow/{{channel}}.json" }`
  memakai mirror internal.
- Build distro/package manager: set `TERMEOW_DISABLE_UPDATER=1` saat kompilasi.
