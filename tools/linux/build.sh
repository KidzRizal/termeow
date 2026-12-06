#!/usr/bin/env bash
# Build Termeow untuk Linux (AppImage, deb, rpm, Flatpak) di WSL Ubuntu 22.04 (distro `termeow-build`, user `builder`).
# Sumber disalin (rsync) dari repo Windows ke ~/termeow agar build cepat (bukan dari /mnt/d).
# Hasil disalin balik ke <repo>/target-linux/release/bundle/{appimage,deb}.
#
# Kunci signing updater: env TAURI_SIGNING_PRIVATE_KEY(+_PASSWORD) atau file
# ~/.termeow-keys/updater.key + ~/.termeow-keys/password (dibuat oleh pemanggil, mode 600).
set -euo pipefail
export PATH="$HOME/node/bin:$HOME/.cargo/bin:$PATH"
SRC="${SRC:-/mnt/d/Document/Project/Termeow/apps}"
WORK="$HOME/termeow"
mkdir -p "$WORK"
rsync -a --delete \
  --exclude target --exclude target-linux --exclude node_modules --exclude dist \
  --exclude 'termeow/src-tauri/binaries/*' --exclude .git \
  "$SRC/" "$WORK/"
cd "$WORK"

echo "[1/4] npm ci"
(cd termeow && npm ci --no-audit --no-fund --loglevel=error)

echo "[2/4] termeow-core (sidecar)"
cargo build --release -p termeow-core --bin termeow-core
mkdir -p termeow/src-tauri/binaries
cp target/release/termeow-core termeow/src-tauri/binaries/termeow-core-x86_64-unknown-linux-gnu

echo "[3/5] tauri build (appimage, deb, rpm)"
if [ -z "${TAURI_SIGNING_PRIVATE_KEY:-}" ] && [ -f "$HOME/.termeow-keys/updater.key" ]; then
  export TAURI_SIGNING_PRIVATE_KEY="$HOME/.termeow-keys/updater.key"  # tauri build menerima path
  export TAURI_SIGNING_PRIVATE_KEY_PASSWORD="$(cat "$HOME/.termeow-keys/password")"
fi
# linuxdeploy (AppImage) butuh FUSE; di WSL/CI jalankan tanpa FUSE
export APPIMAGE_EXTRACT_AND_RUN=1 NO_STRIP=true
(cd termeow && npx tauri build --bundles appimage,deb,rpm "$@")

echo "[4/5] flatpak"
OUT="$SRC/target-linux/release/bundle"
mkdir -p "$OUT/appimage" "$OUT/deb" "$OUT/rpm" "$OUT/flatpak"
VER="$(node -p "require('./termeow/src-tauri/tauri.conf.json').version")"
if command -v flatpak-builder >/dev/null; then
  bash tools/linux/build-flatpak.sh "target/release/bundle/deb/Termeow_${VER}_amd64.deb" "$OUT/flatpak"
else
  echo "flatpak-builder tidak ada: Flatpak dilewati (jalankan setup-wsl.sh)"
fi

echo "[5/5] salin hasil"
rm -f "$OUT"/appimage/* "$OUT"/deb/* "$OUT"/rpm/*
cp -f target/release/bundle/appimage/*.AppImage* "$OUT/appimage/"
cp -f target/release/bundle/deb/*.deb* "$OUT/deb/" 2>/dev/null || true
cp -f target/release/bundle/rpm/*.rpm* "$OUT/rpm/" 2>/dev/null || true
ls -la "$OUT/appimage" "$OUT/deb" "$OUT/rpm" "$OUT/flatpak"
