# Showing the VM on the desktop (T44)

QEMU runs as the locked `wada-vm` account (T31). That account must never reach
the desktop user's session: their Wayland or X display, PipeWire, D-Bus or USB
devices. So the VM cannot open a window or play sound itself. Instead it serves
everything over SPICE, and the desktop user's own viewer receives each SPICE
channel as an already-connected socket.

## What the guest gets

| Device | For | Windows driver |
|---|---|---|
| `qxl-vga` (64 MiB) | display | built-in basic display; QXL driver for resizing |
| `usb-tablet` on `qemu-xhci` | absolute pointer, no grab | built-in |
| PS/2 keyboard (q35) | keyboard | built-in |
| `ich9-intel-hda` + `hda-duplex` on the SPICE audio backend | sound out and in | built-in |
| `virtserialport` `com.redhat.spice.0` | clipboard, resolution follows the window | vioserial and spice-vdagent |
| two `usb-redir` slots | USB devices the person picks in the viewer | built-in, per device |

Display, pointer, keyboard, sound and USB work with Windows' built-in drivers.
`wada prepare` stages the QXL and vioserial drivers with viostor and NetKVM
(T45, see [windows-prepare.md](windows-prepare.md)). The SPICE agent itself
is a program installed inside the VM; without it Windows keeps a fixed
resolution and has no shared clipboard.

## How a viewer connects

1. `wada start` records the session in `$XDG_RUNTIME_DIR/wada/session`.
2. `wada view` binds a private socket `$XDG_RUNTIME_DIR/wada/<session>.spice`
   (directory 0700) and starts `remote-viewer spice+unix://…` on it.
3. Each connection the viewer makes there (SPICE opens one per channel: main,
   display, inputs, cursor, playback, record, one per USB device) becomes one
   `display` request to the service on `/run/wada.sock`.
4. The service checks that the caller is the session's owner, from the same
   logind session, that the guest is `Running`, and that at most 32
   connections are handed out per second. It makes a socket pair,
   gives one end to the worker, and returns the other end with SCM_RIGHTS.
5. The worker passes its end to QEMU over the QMP socket (`getfd`) and calls
   `add_client protocol=spice`. QEMU's SPICE listener stays a socket in the
   `wada-vm`-owned state directory that only that account can open.
6. `wada view` copies bytes between the viewer's connection and the passed
   socket until either side closes.

No process opens a path on another's behalf, so a compromised QEMU cannot turn
the display into access to a root-only socket, and the desktop user gets
nothing beyond their own VM's SPICE channels. Sound plays through the viewer
into the user's PipeWire. USB redirection is done by the viewer, from devices
the user can already open, one device at a time and only when they pick it.

A failed `add_client` never stops the guest. A block error or guest shutdown
seen on the monitor meanwhile is kept and acted on at the next poll.

## Size

`sudo wada enroll` records the VM's memory and CPUs (`--memory`, `--cpus`).
By default it takes half the host, at least 2 GiB and 2 CPUs where the host has
them, at most 16 GiB and 8 CPUs. The service refuses a plan that would leave the
host less than 2 GiB or exceed its online CPUs, and shows the size in the plan
the person confirms. It is part of the consented digest.

## Graphics speed

QXL is a 2D device. Windows has no maintained virgl or Venus driver, so
`virtio-gpu` 3D (virgl, Venus) helps Linux guests only. For Windows, real 3D
needs GPU passthrough or SR-IOV, which needs a second GPU or a GPU that
supports it, and is outside v1. Measure office use, video playback and
scrolling on Intel, AMD and NVIDIA hosts before calling the display fast.

## Packages

- QEMU with SPICE, QXL, USB redirection and SPICE audio. Debian and Ubuntu:
  `qemu-system-modules-spice`. Arch: `qemu-full`, which includes them.
- `remote-viewer` from virt-viewer in the desktop session. `wada view` prints
  the `spice+unix://` address for any other SPICE client when it is missing.

## Tested

- The OVMF boot test passes one end of a socket pair to a paused VM with
  `add_display_client` and checks that SPICE answers a main-channel link
  message on the other end, then boots twice as before.
- Not yet tested end to end: a real Windows guest through `wada view`, sound,
  USB redirection and the guest tools, which need a KVM host.
