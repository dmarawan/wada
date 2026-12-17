# Wada

Boot the other system of your dual boot as a virtual machine, without
restarting: your real Windows inside Linux, or your real Linux inside Windows. It is the same
installation, with the same files and apps, and it still boots natively when you restart.

The name comes from the [Lakes of Wada](https://en.wikipedia.org/wiki/Lakes_of_Wada): three
regions that all share one boundary. Here two systems share one disk, and the boundary between
them is the part that must never break.

> **Early work.** Wada can look at your disks and tell you whether this is possible on your
> machine. It cannot boot anything yet. See [the roadmap](docs/DESIGN.md#roadmap).

## Safety first

Running one installation from two places is how disks get corrupted, so Wada's rule is that a
partition is only ever used by one running system at a time:

- `wada doctor` only reads. It never mounts, repairs or writes to anything.
- When booting arrives, the VM will only see the other system's own partitions (the
  _partition firewall_), and Wada will refuse to boot a system that is mounted, hibernated or
  already running.

## Try it

You need Rust 1.88 or newer.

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
| Linux host → Windows guest | Yes | Planned (phase 1) |
| Windows host → Linux guest | Yes, not yet tested on real Windows hardware | Planned (phase 2) |

## Contributing

Read [AGENTS.md](AGENTS.md) before changing anything: it has the safety rules every change
follows. The design is in [docs/DESIGN.md](docs/DESIGN.md).
