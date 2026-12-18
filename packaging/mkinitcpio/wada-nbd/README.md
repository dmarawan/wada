# Wada root disk hook

`wada prepare` expects the release build of `wada-guest` for
`x86_64-unknown-linux-musl` at `/usr/bin/wada-guest`. The two hook files
go to `/usr/lib/initcpio/install/wada-nbd` and
`/usr/lib/initcpio/hooks/wada-nbd` (or the same under `/etc/initcpio`).
On Arch, [packaging/arch/wada-guest](../../arch/wada-guest) installs all
three. This is a BusyBox mkinitcpio runtime hook.
Place it after `udev` and before consumers such as `encrypt`, `lvm2` or
filesystem discovery. A systemd-based initramfs needs separate integration.

The VM boot entry adds `wada.nbd=<port>`. Native boots leave it out. The
hook loads the guest transports and attaches only nbd0. An explicit request
that fails stops root discovery to avoid falling back to a different disk.

The client negotiates the empty export on host CID 2. The minimum block
size determines the logical sector size, with a Linux minimum of 512.
Wada's NBD server advertises byte granularity and a 4096-byte transfer preference, so
its GPT must use 512-byte sectors. A 4Kn export must advertise a minimum
of 4096. The host must be trusted and must serve only the admitted layout.

[Linux restricts NBD sockets](https://github.com/torvalds/linux/commit/9f7c02e031570e8291a63162c6c046dc15ff85b0)
to TCP or Unix streams. The guest hands a private socket pair endpoint to
the kernel via generic netlink. A static relay copies the negotiated vsock
stream in both directions and exits when either side disconnects. It must
stay alive across switch-root. There is no reconnect or fallback to a local
disk. The CI guest checks the actual hook through partition discovery and
direct I/O. It does not exercise a full distribution boot or Hyper-V.
