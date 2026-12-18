# wada-guest for Arch

Installs `wada-guest` and its `wada-nbd` mkinitcpio hook, which let a Linux
on a disk shared with Windows boot under Hyper-V (mode B in
[windows-host-hyperv.md](../../../docs/design/windows-host-hyperv.md)).
Native boots are unchanged: the hook does nothing without `wada.nbd=` on
the kernel command line.

The PKGBUILD builds from the checkout it sits in. It needs Rust's musl
target: `rust-musl` with Arch's `rust`, or `rustup target add
x86_64-unknown-linux-musl`.

```bash
cd packaging/arch/wada-guest && makepkg -si
```

Then run `sudo wada prepare --apply`, which puts the hook in the
initramfs and rebuilds it.
