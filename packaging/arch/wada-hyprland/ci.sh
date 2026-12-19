#!/bin/bash
# Runs in an archlinux container: builds the package, then serves its
# headless output through the guest side of the Wada display. llvmpipe
# stands in for the GPU on the same surfaceless EGL path.
# Expects the repository at /src and the wada-display test binary at
# /wada-display-test.
set -euo pipefail

pacman -Syu --noconfirm --needed base-devel git hyprland libxkbcommon \
    cmake glaze hyprland-protocols hyprwayland-scanner ninja wayland-protocols xorgproto
useradd -m builder
cp -r /src/packaging/arch/wada-hyprland /home/builder/pkg
chown -R builder /home/builder/pkg
su builder -c 'cd ~/pkg && makepkg --noconfirm'
pacman -U --noconfirm /home/builder/pkg/wada-hyprland-*.pkg.tar.zst

su builder -c '
set -euo pipefail
export XDG_RUNTIME_DIR=/tmp/xdg
mkdir -m 700 "$XDG_RUNTIME_DIR"
wada-hyprland > /tmp/hyprland.out 2>&1 &
for i in $(seq 100); do [ -S "$XDG_RUNTIME_DIR/wayland-1" ] && break; sleep 0.2; done
export HYPRLAND_INSTANCE_SIGNATURE=$(ls "$XDG_RUNTIME_DIR/hypr")
export WAYLAND_DISPLAY=wayland-1
hyprctl output create headless WADA-1
WADA_TEST_OUTPUT=WADA-1 /wada-display-test --ignored --nocapture compositor_round_trip
' || { cat /tmp/hyprland.out; cat /tmp/xdg/hypr/*/hyprland.log; exit 1; }
