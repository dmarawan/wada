# Working on Wada

This file is for every contributor, people and coding agents alike. Agents read it
automatically; people should read it once.

Wada boots the other OS of a dual boot as a VM. The design and roadmap are in
[docs/DESIGN.md](docs/DESIGN.md).

## Safety rules

Wada reads and, later, boots real disks that hold people's only copy of their data. These rules
are not up for trade-offs:

1. **Read-only unless it must write.** Scanning and diagnosis code opens devices with
   `File::open` (read-only) and never writes. Only the future `firewall`, `boot` and `prepare`
   code may write, and only after the user has confirmed.
2. **Never test on real disks.** Tests and development use disk image files
   (`scripts/make-test-image.sh`, or `testutil` in `wada-core`). An agent never runs Wada against
   `/dev/*` or `\\.\PhysicalDrive*` itself. Ask the person to run it and paste the output.
3. **Never mount, fsck, repair or resize** a partition that belongs to the other OS.
4. **One running system per partition.** Anything that could let a VM and its host use the same
   partition at the same time is a release-blocking bug.
5. **Every change Wada makes inside an OS must be recorded and undoable** (the prepare agents).
6. **Changes to code that writes to disks need a human review** before they merge.

## Branches and reviews

1. **One change, one branch,** with a pull request into `main`. Another person or agent reviews
   it before it merges.
2. **Stay inside your change.** Found something else that needs doing? Open an issue instead of
   fixing it on the side.

## Before you push

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs the same commands on Linux and Windows.

## Code

- Rust, edition 2024. Workspace crates live in `crates/`.
- `wada-core` holds the logic and has no platform code outside `src/host/`. `wada-cli` is the
  `wada` command. A Tauri GUI will come later and use `wada-core` the same way.
- Errors: `thiserror` in `wada-core`, `anyhow` in binaries. No `unwrap()` on anything that can
  fail at run time.
- Every check in `doctor` gets a stable `code`, a message that says what is wrong in plain words,
  and a hint that says what to do.
- Tests build their disks with `testutil` (unit tests) or `scripts/make-test-image.sh` (real
  filesystems).
- Comments explain why, not what.
- Commit messages: one imperative sentence saying what changes for the user.
