# Wada

Boot the other system of your dual boot as a virtual machine, without
restarting: your real Windows inside Linux, or your real Linux inside Windows. It is the same
installation, with the same files and apps, and it still boots natively when you restart.

The name comes from the [Lakes of Wada](https://en.wikipedia.org/wiki/Lakes_of_Wada): three
regions that all share one boundary. Here two systems share one disk, and the boundary between
them is the part that must never break.

> **Early work.** Wada can look at your disks and tell you whether this is possible on your
> machine, and it boots the other system in the setups below. Expect rough edges. See
> [the roadmap](docs/DESIGN.md#roadmap).

## Safety first

Running one installation from two places is how disks get corrupted, so Wada's rule is that a
partition is only ever used by one running system at a time:

- `wada doctor` only reads. It never mounts, repairs or writes to anything.
- The VM only sees the other system's own partitions (the _partition firewall_), and Wada
  refuses to boot a system that is mounted, hibernated or already running.

## Try it

Each [release](https://github.com/dmarawan/wada/releases) has a Windows build (`wada.exe` and
`wada-display.exe` in a zip) and an Arch package. Pacman requires a signature for remote packages. Wada's Arch package is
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

Or build it yourself with Rust 1.88 or newer:

```bash
cargo build --release
sudo ./target/release/wada doctor
```

`sudo` is needed to read the partition tables; on Windows, run `wada.exe doctor` from a terminal
opened as administrator instead. Add `--json` for machine-readable output.

To try it without touching your disks, scan a test image instead:

```bash
scripts/make-test-image.sh /tmp/dual.img
./target/release/wada doctor --image /tmp/dual.img
```

## Status

| Direction | Scan (`doctor`) | Boot |
|---|---|---|
| Linux host → Windows guest | Yes | QEMU/KVM, tested on disk images in CI |
| Windows host → Linux guest | Yes | VMware Workstation, working on a real dual boot |
| Windows host → Linux guest | Yes | Hyper-V from a disk shared with Windows, working on a real dual boot; the GPU share is untested |
| Wada display window (Hyper-V) | — | First version, tested in CI against headless sway, not yet against Hyprland; see [wada-display](crates/wada-display/README.md) |

## Contributing

Read [AGENTS.md](AGENTS.md) before changing anything: it has the safety rules every change
follows. The design is in [docs/DESIGN.md](docs/DESIGN.md).
