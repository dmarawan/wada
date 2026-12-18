#!/bin/bash
# Run as the CI user. Boot this runner's Linux build under TCG, without
# relying on a cloud guest image or a network in the guest.
set -euo pipefail
src=$(dirname "$(realpath "$0")")
cd "$RUNNER_TEMP"
mkdir -p guest/{bin,dev,proc,sys,tmp,scratch,etc} native
dd if=/dev/zero of=native/payload bs=1M count=96 conv=fsync status=none
touch native/WADA_FIO_ONLY
cp "$src/init" "$src/run.sh" guest/
chmod +x guest/init
cp /usr/bin/fio /bin/busybox guest/bin/
ldd /usr/bin/fio | awk '{for (i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' |
    while read -r file; do cp -L --parents "$file" guest/; done
release=$(uname -r)
sudo install -m644 "/boot/vmlinuz-$release" kernel
touch guest/load
modprobe --show-depends virtio_pci > modules
modprobe --show-depends virtio_blk >> modules
modprobe --show-depends ext4 >> modules
awk '$1=="insmod" && !seen[$2]++ {print $2}' modules |
    while read -r file; do
        name=$(basename "$file" .zst)
        case $file in
            *.zst) zstd -qd -c "$file" > "guest/$name" ;;
            *.ko) cp "$file" "guest/$name" ;;
            *) exit 1 ;;
        esac
        echo "insmod /$name" >> guest/load
    done
(cd guest && find . -print0 | cpio -o --null -H newc --quiet | gzip -1 > ../initrd)
truncate -s 256M bench.img
mkfs.ext4 -q -d native bench.img
# No writable host directory needs to be accessible to the VM identity.
sudo mkdir -m755 /run/wada-fio
sudo install -m644 kernel initrd bench.img /run/wada-fio/
sh "$src/run.sh" "$PWD/native" > native.log
