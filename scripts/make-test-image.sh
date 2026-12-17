#!/usr/bin/env bash
# Builds a realistic dual-boot disk image for testing Wada, with real
# filesystems made by the standard tools. Never touches a real disk: every
# filesystem is made in a plain file, then copied into the image file.
#
# Usage: scripts/make-test-image.sh OUT.img [windows] [512|4096]
#   windows: what the Windows partition holds
#     ntfs (default)  an empty NTFS volume, with nothing that shows it holds Windows
#     bitlocker       a fake BitLocker signature
#     shut-down       NTFS with a zeroed hiberfil.sys: Windows was shut down fully
#     hibernated      NTFS with a hiberfil.sys that starts with HIBR: Windows is
#                     hibernated or was shut down with Fast Startup
# Needs: sgdisk (gdisk), mkfs.vfat (dosfstools), mkfs.ntfs and ntfscp (ntfs-3g),
#        mkfs.btrfs (btrfs-progs), python3 for 4Kn.
set -euo pipefail

out=${1:?usage: make-test-image.sh OUT.img [ntfs|bitlocker|shut-down|hibernated] [512|4096]}
windows_fs=${2:-ntfs}
sector=${3:-512}
case $sector in
  512) esp=100 ;;
  # Enough clusters for FAT32 even with 4 KiB logical sectors.
  4096) esp=300 ;;
  *) echo "unsupported logical sector size: $sector" >&2; exit 1 ;;
esac
if [[ -L $out || ( -e $out && ! -f $out ) ]]; then
  echo "expected an image file" >&2
  exit 1
fi
case $windows_fs in
  ntfs | bitlocker | shut-down | hibernated) ;;
  *) echo "unknown Windows partition kind: $windows_fs" >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Leave slack at both ends and align all partitions to MiB boundaries.
# sgdisk uses 512-byte sectors on regular files. Convert the GPT last.
truncate -s "$((esp + 900))M" "$out"
sgdisk --clear \
  --new=1:1M:+"${esp}M" --typecode=1:ef00 --change-name=1:"EFI system partition" \
  --new=2:0:+16M --typecode=2:0c01 --change-name=2:"Microsoft reserved partition" \
  --new=3:0:+400M --typecode=3:0700 --change-name=3:"Basic data partition" \
  --new=4:0:+480M --typecode=4:8300 --change-name=4:"arch" \
  "$out" >/dev/null

# Copies a filesystem file into partition $2 of the image.
place() {
  local start
  start=$(sgdisk --info="$2" "$out" | awk '/First sector/ {print $3}')
  dd if="$1" of="$out" bs=1M seek="$((start * 512))B" conv=notrunc status=none
}

truncate -s "${esp}M" "$work/esp" && mkfs.vfat -F 32 -S "$sector" "$work/esp" >/dev/null
truncate -s 400M "$work/win" && mkfs.ntfs --sector-size "$sector" --quiet --fast --force "$work/win" >/dev/null 2>&1
if [[ $windows_fs == bitlocker ]]; then
  printf -- '-FVE-FS-' | dd of="$work/win" bs=1 seek=3 conv=notrunc status=none
elif [[ $windows_fs == shut-down || $windows_fs == hibernated ]]; then
  # ntfscp writes into the NTFS image file directly; nothing is mounted.
  # A real hiberfil.sys is as large as RAM; 1 MiB keeps it non-resident.
  truncate -s 1M "$work/hiberfil.sys"
  if [[ $windows_fs == hibernated ]]; then
    printf 'HIBR' | dd of="$work/hiberfil.sys" conv=notrunc status=none
  fi
  ntfscp --quiet "$work/win" "$work/hiberfil.sys" hiberfil.sys
fi
truncate -s 400M "$work/linux" && mkfs.btrfs -q "$work/linux"

place "$work/esp" 1
place "$work/win" 3
place "$work/linux" 4
if [[ $sector == 4096 ]]; then
  # Re-express sgdisk's byte intervals in 4K LBAs, including the PMBR,
  # and relocate both copies without leaving stale 512-byte metadata.
  python3 - "$out" <<'GPT'
import os, struct, sys, zlib

with open(sys.argv[1], 'r+b') as image:
    last = os.fstat(image.fileno()).st_size // 4096 - 1
    mbr = bytearray(image.read(512))
    header = bytearray(image.read(92))
    if header[:8] != b'EFI PART' or struct.unpack_from('<QII', header, 72) != (2, 128, 128):
        raise ValueError('unexpected sgdisk entry layout')
    image.seek(1024)
    entries = bytearray(image.read(16384))
    for offset in range(0, len(entries), 128):
        if entries[offset:offset+16] == bytes(16):
            continue
        start, end = struct.unpack_from('<QQ', entries, offset + 32)
        if start % 8 or (end + 1) % 8:
            raise ValueError('unaligned fixture partition')
        struct.pack_into('<QQ', entries, offset + 32, start // 8, (end + 1) // 8 - 1)

    struct.pack_into('<I', mbr, 458, last)
    image.seek(0)
    image.write(mbr)
    image.write(bytes(4096 - 512))
    for here, other, array in [(1, last, 2), (last, 1, last - 4)]:
        struct.pack_into('<QQQQ', header, 24, here, other, 6, last - 5)
        struct.pack_into('<Q', header, 72, array)
        struct.pack_into('<I', header, 88, zlib.crc32(entries))
        struct.pack_into('<I', header, 16, 0)
        struct.pack_into('<I', header, 16, zlib.crc32(header))
        image.seek(here * 4096)
        image.write(header + bytes(4096 - len(header)))
        image.seek(array * 4096)
        image.write(entries)
GPT
fi
echo "wrote $out"
