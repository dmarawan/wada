#!/usr/bin/env bash
# Build a tiny x64 EFI application in the test's temporary directory.
set -euo pipefail
src=$(dirname "$0")
# clang targets the Microsoft x64 ABI and lld-link writes the PE image
# directly, so no gnu-efi linker script or objcopy step is involved.
clang --target=x86_64-unknown-windows -ffreestanding -fno-stack-protector \
    -mno-red-zone -nostdlib -fuse-ld=lld-link \
    -Wl,-entry:efi_main -Wl,-subsystem:efi_application \
    "$src/probe.c" -o probe.efi

# Keep the fallback path empty. Only the seeded Boot0000 names this file.
truncate -s 64M esp
mformat -i esp -F ::
mmd -i esp ::/EFI ::/EFI/Microsoft ::/EFI/Microsoft/Boot
mcopy -i esp probe.efi ::/EFI/Microsoft/Boot/bootmgfw.efi
