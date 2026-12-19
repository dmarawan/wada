#!/usr/bin/bash
# Inside the disposable Arch container. The only output is an EFI boot
# ISO. Run the synthetic sender straight out of RAM, without a root disk.
set -euo pipefail
pacman -Syu --needed --noconfirm linux mkinitcpio busybox kmod grub libisoburn mtools
kernel=$(pacman -Qlq linux | awk -F/ '/\/pkgbase$/ {print $5}')
mkdir -p /iso/boot/grub
cp "/usr/lib/modules/$kernel/vmlinuz" /iso/boot/vmlinuz
cat >/etc/initcpio/install/display <<'HOOK'
build() {
    add_module hv_vmbus
    add_module hv_sock
    add_binary /usr/bin/wada-display
    add_runscript
}
HOOK
cat >/etc/initcpio/hooks/display <<'HOOK'
run_hook() {
    modprobe hv_vmbus
    modprobe hv_sock
    # hv_sock can bind to VMBus asynchronously after module load.
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        /usr/bin/wada-display send stall && break
        sleep 1
    done
    poweroff -f
}
HOOK
printf 'HOOKS=(base display)\nCOMPRESSION=cat\n' >/tmp/display.conf
mkinitcpio -k "$kernel" -c /tmp/display.conf -g /iso/boot/initramfs
cat >/iso/boot/grub/grub.cfg <<'GRUB'
set timeout=0
menuentry "Wada display fixture" {
    linux /boot/vmlinuz panic=5
    initrd /boot/initramfs
}
GRUB
grub-mkrescue -d /usr/lib/grub/x86_64-efi -o /out/display.iso /iso
