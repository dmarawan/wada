# wada for Arch

Installs `wada` and, for booting this Linux under Hyper-V from a disk it
shares with Windows (mode B in
[windows-host-hyperv.md](../../../docs/design/windows-host-hyperv.md)),
`wada-guest` with its `wada-nbd` mkinitcpio hook. Native boots are
unchanged: the hook does nothing without `wada.nbd=` on the kernel command
line.

Pacman requires a signature for remote packages. Wada's Arch package is
unsigned. Download it and the checksums into an empty directory, then install
the local file only after the package is listed as `OK`. The checksum detects
a damaged download. It does not authenticate the publisher.

```bash
release=https://github.com/dmarawan/wada/releases/download/v0.1.3
curl -fLO "$release/wada-0.1.3-1-x86_64.pkg.tar.zst" &&
curl -fLO "$release/SHA256SUMS" &&
sha256sum --ignore-missing -c SHA256SUMS &&
sudo pacman -U ./wada-0.1.3-1-x86_64.pkg.tar.zst
```

To build it from a checkout instead, which needs Rust's musl target
(`rust-musl` with Arch's `rust`, or `rustup target add
x86_64-unknown-linux-musl`):

```bash
cd packaging/arch/wada && makepkg -si
```

Then `sudo wada prepare --apply` readies this Linux to run as a VM. The
Linux host service (`wada-service`) is not in this package yet; see
[packaging/README.md](../../README.md).
