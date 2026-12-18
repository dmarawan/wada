#!/usr/bin/bash
# Inside the disposable Arch container. The hook files and binary are
# read-only bind mounts. Only the kernel and initramfs leave this container.
set -euo pipefail
pacman -Syu --noconfirm --needed linux mkinitcpio busybox kmod
kernel=$(pacman -Qlq linux | awk -F/ '/\/pkgbase$/ {print $5}')
cp "/usr/lib/modules/$kernel/vmlinuz" /out/vmlinuz
cat >/tmp/fixture.conf <<'CONFIG'
MODULES=()
BINARIES=()
FILES=()
HOOKS=(base udev wada-nbd wada-check)
COMPRESSION=cat
CONFIG
mkinitcpio -k "$kernel" -c /tmp/fixture.conf -g /out/initramfs
# mkinitcpio defaults to root-only access. QEMU runs as the unprivileged
# runner outside this container and these two fixtures contain no secrets.
chmod 0644 /out/vmlinuz /out/initramfs
