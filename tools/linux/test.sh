#!/usr/bin/env bash
# Jalankan seluruh test workspace di Linux (WSL): Secret Service nyata (gnome-keyring di
# DBus session sementara) dan terminal lokal via openpty. Ringkasan di akhir output.
set -uo pipefail
export PATH="$HOME/node/bin:$HOME/.cargo/bin:$PATH"
SRC="${SRC:-/mnt/d/Document/Project/Termeow/apps}"
WORK="$HOME/termeow"
rsync -a --delete --exclude target --exclude target-linux --exclude node_modules --exclude dist \
  --exclude 'termeow/src-tauri/binaries/*' --exclude .git "$SRC/" "$WORK/"
cd "$WORK"
mkdir -p termeow/dist termeow/src-tauri/binaries
[ -f termeow/dist/index.html ] || echo '<!doctype html>' > termeow/dist/index.html
[ -f termeow/src-tauri/binaries/termeow-core-x86_64-unknown-linux-gnu ] || touch termeow/src-tauri/binaries/termeow-core-x86_64-unknown-linux-gnu
# keyring uji terisolasi: XDG_DATA_HOME sementara -> koleksi "login" baru, dibuka dengan password kosong
KR=$(mktemp -d)
XDG_DATA_HOME="$KR" dbus-run-session -- bash -c '
  # keyring uji tanpa prompt: password kosong (baris baru) di stdin, env daemon di-eval
  eval $(printf "\n" | timeout 5 gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)
  cargo test --workspace
' > /tmp/linux-test.log 2>&1
rc=$?
rm -rf "$KR"
grep -E '^test result|FAILED|panicked|lewati' /tmp/linux-test.log
grep -E '^test result' /tmp/linux-test.log | awk '{s+=$4; f+=$6} END {print "TOTAL " s " lulus, " f " gagal"}'
grep -E '^error' -A8 /tmp/linux-test.log | head -40
exit $rc
