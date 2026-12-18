# Limine, for the VM's boot disk

`BOOTX64.EFI` is Limine 11.4.1 for x86-64 UEFI, unmodified, from the
`v11.x-binary` branch of https://github.com/limine-bootloader/limine
(`BOOTX64.EFI` at the branch's state on 2026-12-18). Its licence is in
`LICENSE` (BSD 2-Clause).

SHA-256: `333f7a69379b1f47e019be215885cdc078b9edd6e9255cbe2f706d6c5ec0ef06`

Wada puts it on a small read-only disk of its own that a Linux guest on a
Windows host boots first (T50); it only chainloads the bootloader the PC's
firmware starts natively. A test checks the hash above.

To update: download `BOOTX64.EFI` and `LICENSE` from the newest
`vN.x-binary` branch, update the version, date and hash here and in
`crates/wada-core/src/host/vmware/boot_disk.rs`, and check that the
`efi` protocol and `guid()` paths in CONFIG.md still read the same.
