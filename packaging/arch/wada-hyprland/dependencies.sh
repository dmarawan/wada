#!/bin/bash
# Only for the disposable Arch build container.
set -euo pipefail

if [[ $1 == omarchy ]]; then
    curl -fsSL --retry 3 -o /tmp/omarchy.gpg https://raw.githubusercontent.com/omacom/openpgpkey/3358c016246e2105a13714ed8322c7a1baba0466/omarchy.gpg
    echo '9f8c649ef5cf9326d276f74383d4811c08cf91f4a3eb6748f7eb8cd7ba645989  /tmp/omarchy.gpg' | sha256sum -c -
    pacman-key --init
    pacman-key --add /tmp/omarchy.gpg
    pacman-key --lsign-key 40DFB630FF42BCFFB047046CF0134EE680CAC571 0C370F6E842C95CE724A651F8421F6BC798B6132
    # Match the guest's repository priority AND snapshot. Downgrade any
    # newer packages that came with the rolling Arch base image.
    sed -i '/^\[core\]$/i [omarchy]\nServer = https://pkgs.omarchy.org/stable/$arch\nSigLevel = Required DatabaseOptional\n' /etc/pacman.conf
    echo 'Server = https://stable-mirror.omarchy.org/$repo/os/$arch' > /etc/pacman.d/mirrorlist
    pacman -Syyuu --noconfirm
fi

pacman -Syu --noconfirm --needed base-devel git hyprland libxkbcommon \
    cmake glaze hyprland-protocols hyprwayland-scanner ninja wayland-protocols xorgproto
pacman -Q hyprland hyprgraphics
