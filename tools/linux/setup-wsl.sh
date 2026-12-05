#!/usr/bin/env bash
# Siapkan Ubuntu 22.04 (WSL) untuk build Termeow Linux (AppImage + deb).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  build-essential curl wget file pkg-config ca-certificates git perl \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev \
  libssl-dev libxdo-dev libdbus-1-dev patchelf xdg-utils desktop-file-utils \
  gnome-keyring dbus-x11 libsecret-tools xvfb fuse libfuse2 squashfs-tools >/dev/null
# user build non-root
id builder >/dev/null 2>&1 || useradd -m -s /bin/bash builder
su - builder -c 'command -v cargo >/dev/null || (curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null)'
su - builder -c 'command -v node >/dev/null || (curl -fsSL https://nodejs.org/dist/v22.12.0/node-v22.12.0-linux-x64.tar.xz -o /tmp/node.txz && mkdir -p ~/node && tar -xJf /tmp/node.txz -C ~/node --strip-components=1)'
grep -q 'node/bin' /home/builder/.profile || echo 'export PATH="$HOME/node/bin:$HOME/.cargo/bin:$PATH"' >> /home/builder/.profile
su - builder -c 'cargo --version; node --version'
