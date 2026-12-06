#!/usr/bin/env bash
# Bungkus deb hasil build.sh menjadi bundle Flatpak (termeow.flatpak).
# Pemakaian: build-flatpak.sh <path deb> <folder output>
set -euo pipefail
DEB="$1"; OUT="$2"
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
cp "$HERE/flatpak/id.meng.termeow.yml" "$HERE/flatpak/id.meng.termeow.metainfo.xml" "$W/"
cp "$DEB" "$W/termeow.deb"
cd "$W"
appstream-util validate-relax --nonet id.meng.termeow.metainfo.xml
VER="$(dpkg-deb -f termeow.deb Version)"
flatpak-builder --user --force-clean --disable-rofiles-fuse --repo=repo build id.meng.termeow.yml
mkdir -p "$OUT"
flatpak build-bundle repo "$OUT/Termeow_${VER}_x86_64.flatpak" id.meng.termeow \
  --runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo
ls -la "$OUT"
