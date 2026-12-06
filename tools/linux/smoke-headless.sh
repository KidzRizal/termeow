#!/usr/bin/env bash
# Smoke Linux headless: Xvfb + DBus session + gnome-keyring, app dari paket deb terinstal.
# MODE=flatpak: jalankan id.meng.termeow (Flatpak terpasang --user) dan cek juga shell host.
# Mengecek: app & sidecar hidup, jendela "Termeow" muncul, UI dirender (screenshot),
# dan Secret Service menerima/menghapus rahasia (dasar mode Standard di Linux).
set -uo pipefail
OUT="${OUT:-/mnt/c/Users/Mocha/AppData/Local/hermes/cache/scratch}"
export FLATPAK_USER_DIR="${FLATPAK_USER_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/flatpak}"  # tetap lihat instalasi --user
export XDG_DATA_HOME=$(mktemp -d)   # keyring uji terisolasi (koleksi login baru, password kosong)
MODE="${MODE:-deb}"
exec dbus-run-session -- bash -s "$OUT" "$MODE" <<'EOS'
OUT="$1"; MODE="$2"
# WSLg/desktop menyediakan WAYLAND_DISPLAY: paksa GTK ke X11 (Xvfb) agar headless
unset WAYLAND_DISPLAY
export GDK_BACKEND=x11 DISPLAY=:99
rm -f /tmp/.X11-unix/X99 /tmp/.X99-lock
Xvfb :99 -nolisten tcp -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 &
XV=$!
sleep 1
# keyring uji tanpa prompt: password kosong (baris baru) di stdin, env daemon di-eval
eval $(printf "
" | timeout 5 gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)
export TERMEOW_DATA_DIR=$(mktemp -d)
export TERMEOW_FAST_KDF_FOR_TESTS=1
export WEBKIT_DISABLE_COMPOSITING_MODE=1 WEBKIT_DISABLE_DMABUF_RENDERER=1 LIBGL_ALWAYS_SOFTWARE=1
if [ "$MODE" = flatpak ]; then
  flatpak run --user --nosocket=wayland --env=GDK_BACKEND=x11 --env=TERMEOW_FAST_KDF_FOR_TESTS=1 \
    --env=WEBKIT_DISABLE_COMPOSITING_MODE=1 --env=WEBKIT_DISABLE_DMABUF_RENDERER=1 --env=LIBGL_ALWAYS_SOFTWARE=1 \
    id.meng.termeow >/tmp/termeow.log 2>&1 &
else
  termeow >/tmp/termeow.log 2>&1 &
fi
APP=$!
for i in $(seq 1 60); do sleep 0.5; xwininfo -root -tree 2>/dev/null | grep -q '"Termeow"' && break; done
sleep 4
echo "app hidup: $(kill -0 $APP 2>/dev/null && echo ya || echo tidak)"
echo "sidecar: $(pgrep -f 'bin/termeow-core' >/dev/null && echo ya || echo tidak)"
if [ "$MODE" = flatpak ]; then
  echo "shell host: $(flatpak run --user --command=flatpak-spawn id.meng.termeow --host sh -c 'test -f /.flatpak-info && echo sandbox || echo host' 2>/dev/null)"
fi
echo "jendela Termeow: $(xwininfo -root -tree 2>/dev/null | grep -c '"Termeow"')"
import -window root "$OUT/linux-shot.png" 2>/dev/null && echo "screenshot: $(stat -c %s "$OUT/linux-shot.png") byte"
if printf 'x' | secret-tool store --label=termeow-probe app termeow-probe 2>/tmp/ss.err && [ "$(secret-tool lookup app termeow-probe)" = x ]; then
  secret-tool clear app termeow-probe; echo "secret service: ok"
else
  echo "secret service: GAGAL ($(cat /tmp/ss.err))"
fi
grep -iE "panic|error" /tmp/termeow.log | grep -v updater | head -5
[ "$MODE" = flatpak ] && flatpak kill id.meng.termeow 2>/dev/null
kill $APP 2>/dev/null; sleep 1; pkill -x termeow-core; kill $XV
EOS
