#!/usr/bin/env bash
# Smoke Linux headless: Xvfb + DBus session + gnome-keyring, app dari paket deb terinstal.
# Mengecek: app & sidecar hidup, jendela "Termeow" muncul, UI dirender (screenshot),
# dan Secret Service menerima/menghapus rahasia (dasar mode Standard di Linux).
set -uo pipefail
OUT="${OUT:-/mnt/c/Users/Mocha/AppData/Local/hermes/cache/scratch}"
export XDG_DATA_HOME=$(mktemp -d)   # keyring uji terisolasi (koleksi login baru, password kosong)
exec dbus-run-session -- bash -s "$OUT" <<'EOS'
OUT="$1"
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
termeow >/tmp/termeow.log 2>&1 &
APP=$!
for i in $(seq 1 60); do sleep 0.5; xwininfo -root -tree 2>/dev/null | grep -q '"Termeow"' && break; done
sleep 4
echo "app hidup: $(kill -0 $APP 2>/dev/null && echo ya || echo tidak)"
echo "sidecar: $(pgrep -x termeow-core >/dev/null && echo ya || echo tidak)"
echo "jendela Termeow: $(xwininfo -root -tree 2>/dev/null | grep -c '"Termeow"')"
import -window root "$OUT/linux-shot.png" 2>/dev/null && echo "screenshot: $(stat -c %s "$OUT/linux-shot.png") byte"
if printf 'x' | secret-tool store --label=termeow-probe app termeow-probe 2>/tmp/ss.err && [ "$(secret-tool lookup app termeow-probe)" = x ]; then
  secret-tool clear app termeow-probe; echo "secret service: ok"
else
  echo "secret service: GAGAL ($(cat /tmp/ss.err))"
fi
grep -iE "panic|error" /tmp/termeow.log | grep -v updater | head -5
kill $APP 2>/dev/null; sleep 1; pkill -x termeow-core; kill $XV
EOS
