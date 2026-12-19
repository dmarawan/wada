# Preparing a native Linux installation

Run this on the Linux of the dual boot, booted natively (not in a VM), on a
systemd system.

```bash
wada prepare                                  # read-only preview; works as a normal user
sudo wada prepare --apply                     # asks you to type APPLY
sudo wada prepare --guard /mnt/shared --apply # also make /mnt/shared optional
sudo wada prepare --undo                      # asks you to type UNDO
```

`--yes` skips the typed confirmation, for automation only. `--virtio-win` is
refused here: Linux already ships its virtio drivers. Shut down fully, never
hibernate, before Windows boots this Linux as a VM.

## What changes

On a Windows host, VMware and Hyper-V share the real EFI system partition
(ESP) with the Linux guest. The private ESP with a different UUID belongs
to the Linux-host configuration. Prepare also includes drivers for QEMU's
virtio devices.

- **Initramfs drivers.** The root disk is found from the initramfs, so it
  needs `virtio_pci` and `virtio_blk`. Wada reads `modules.builtin` and
  `modules.dep` of every installed kernel (`/usr/lib/modules/*` and
  `/lib/modules/*`, a kernel being a release directory with `modules.dep`).
  A driver built into every kernel is skipped; a driver that is a module in
  any kernel is added; a kernel with neither is refused, as it cannot boot
  in the VM. Host-only images (mkinitcpio's `autodetect`, dracut's
  `hostonly`) would otherwise leave the drivers out on hardware without
  virtio.
  - mkinitcpio: `/etc/mkinitcpio.conf.d/wada.conf` with
    `MODULES+=(virtio_pci virtio_blk)`, then `mkinitcpio -P`. When
    `/usr/bin/limine-mkinitcpio` exists, both apply and undo run
    `limine-mkinitcpio` instead. This also works without presets. mkinitcpio
    appends drop-ins to `mkinitcpio.conf`, so your `MODULES` stay, and
    `MODULES` is never filtered by `autodetect`. mkinitcpio skips drop-ins
    when given `-c`, so Wada refuses if a preset sets `ALL_config` or
    `<preset>_config`, or if the installed mkinitcpio is too old to read
    `mkinitcpio.conf.d`.
  - dracut: `/etc/dracut.conf.d/90-wada.conf` with
    `add_drivers+=" virtio_pci virtio_blk "`, then
    `dracut --regenerate-all --force`.
  - initramfs-tools: with `MODULES=most` (Debian's default, checked in
    `initramfs.conf` and `conf.d`) the drivers are already in, so nothing
    changes. Any other value is refused for now; Wada does not edit
    `/etc/initramfs-tools/modules`.
  - The generator is the one whose program is installed and whose
    configuration exists. If none or several qualify, Wada refuses and names
    them rather than guessing.
- **fstab.** systemd drops a boot into emergency mode when an fstab mount
  fails. Every active `ntfs`, `ntfs3`, `ntfs-3g`, `lowntfs-3g` and `exfat`
  entry, and each mount named with `--guard`, gets whichever of `nofail` and
  `x-systemd.device-timeout=10s` it lacks, appended to its options. Every
  other byte of the file stays: comments, tabs, spacing, line endings, the
  final newline. `/` and swap are never changed, lines are never commented
  out or reordered, and `noauto` entries need nothing.
- **Hardware-only services.** For each unit below that is installed and not
  masked, `/etc/systemd/system/<unit>.d/90-wada.conf` sets
  `ConditionVirtualization=no`, so systemd skips it in any VM and runs it as
  before on the native boot:
  - `thermald.service`: Intel CPU thermal controls.
  - `tlp.service`, `auto-cpufreq.service`: laptop power and CPU frequency
    hardware.
  - `nvidia-persistenced.service`, `nvidia-powerd.service`,
    `nvidia-suspend.service`, `nvidia-hibernate.service`,
    `nvidia-resume.service`: an NVIDIA GPU, which the VM does not have.
  - `optimus-manager.service`: a hybrid-GPU switch.
  - `fprintd.service`: a fingerprint reader.

  `power-profiles-daemon` is left alone: it already copes with a VM.
- **Hyprland in VMware.** When Hyprland is installed, `/etc/profile.d/wada-vmware.sh`
  sets `QT_QUICK_BACKEND=software LIBGL_ALWAYS_SOFTWARE=1` only when
  `systemd-detect-virt --vm` says `vmware`. GPU clients fail on VMware's
  vmwgfx under Hyprland and Omarchy's desktop stays black
  ([the Linux guest](windows-host-vmware.md#the-linux-guest)); the native boot and
  other VMs keep the GPU. greetd and login shells read `/etc/profile.d`.
- **Hyper-V.** For Windows' Hyper-V backend
  ([windows-host-hyperv.md](windows-host-hyperv.md)), when some installed
  kernel has `hv_vmbus`. Every file applies only under Hyper-V.
  - Initramfs drivers: `hv_vmbus` and `hv_storvsc` (mode A's
    passed-through disk), `hv_sock` (mode B's disk over a Hyper-V socket),
    `hyperv_keyboard`, `hid_hyperv` and `hyperv_drm` (a disk passphrase
    prompt). A driver goes in when some kernel has it as a module and every
    kernel has it; a kernel without `hv_vmbus` or `hv_storvsc` is a warning,
    not a refusal, since VMware does not need them. mkinitcpio gets
    `/etc/mkinitcpio.conf.d/wada-hyperv.conf` with the drivers marked `?`
    (skipped by a kernel that lacks one); dracut gets
    `/etc/dracut.conf.d/90-wada-hyperv.conf`; initramfs-tools gets nothing
    and a note.
  - Mode B's hook: the same mkinitcpio drop-in puts `wada-nbd` before the
    first of `encrypt`, `lvm2`, `mdadm_udev`, `btrfs`, `resume` and
    `filesystems` (or last), so Linux's disk is attached before anything
    looks for root. It does so only while the wada package provides
    the hook (`/usr/lib/initcpio/install/wada-nbd` or `/etc/initcpio/...`)
    and only on a busybox initramfs (`udev`, no `systemd`), which is what
    the hook's run script is for. The check runs each time mkinitcpio
    builds, so a package installed later is picked up when pacman rebuilds
    the images. To check the effective `HOOKS`, even the preview sources
    the system's trusted `/etc/mkinitcpio.conf` and the drop-ins in
    `/etc/mkinitcpio.conf.d/*.conf` in name order in Bash, skipping Wada's files. This runs
    local configuration code as the caller. If evaluation fails Wada
    reports that it could not read the hooks. A systemd-based initramfs,
    or a later drop-in that resets `HOOKS`, triggers a warning.
    Hyper-V can then boot this Linux only from
    a disk of its own (mode A).
  - The GPU: `/etc/systemd/system/usr-lib-wsl.mount` mounts the WADAGPU disk
    (FAT32, written by Wada at each start with the host's driver-store
    folder and WSL's GPU libraries) read-only on `/usr/lib/wsl`, where those
    libraries look for the driver store dxgkrnl names. Its
    `ConditionVirtualization=microsoft` keeps it off elsewhere, and
    `/etc/udev/rules.d/90-wada-gpu.rules` starts it only when that disk
    appears, so a VM without a GPU never waits for it. systemd creates the
    empty `/usr/lib/wsl` directory the first time it mounts there; undo
    leaves that directory.
  - The Arch `wada` package owns `/usr/local/share/wayland-sessions/hyprland.desktop`
    and `/usr/lib/wada/hyprland-session`. The entry takes precedence over
    Hyprland's entry in `/usr/share`. Pacman removal reveals the original.
    Only a successful GPU and viewer probe selects
    `start-hyprland --path /usr/bin/wada-hyprland` with d3d12. Stock
    Hyprland on hyperv_drm crashes with a login-wide d3d12 override.
  - dxgkrnl itself is out of tree and not Wada's to build: a kernel without
    it is a note naming the dxgkrnl-dkms package.
- Then `systemctl daemon-reload` (fstab and the drop-ins), then the
  initramfs generator if a drop-in for it was written.

A Wada file that already exists with exactly Wada's contents is left as it
is and not recorded. A file of that name with other contents is refused.

### Upgrading a guest prepared by an earlier build

Ordinary upgrades only need pacman. If prepare previously created the
profile or session files, retire those journal entries once with
`sudo wada prepare --undo --legacy-display` and log in again. If the old
desktop entry blocks installation, run the new binary from the verified
package **before** installing it (one Wada package in the directory):

```sh
tmp=$(mktemp -d)
bsdtar -C "$tmp" -xf ./wada-[0-9]*.pkg.tar.zst usr/bin/wada
sudo "$tmp/usr/bin/wada" prepare --undo --legacy-display
sudo pacman -U ./wada-[0-9]*.pkg.tar.zst
```

This confirmed partial undo works inside a VM. It checks all three legacy
paths against the journal before removing anything, leaves unrelated files
and boot changes alone, and runs no system commands. Never use pacman's
overwrite flag to bypass a conflict. Full apply and undo remain native-only.

## Warnings only

- **The ESP and kernel updates.** Wada checks FAT mounts at `/boot`,
  `/efi` and `/boot/efi`. Windows-host backends keep the real ESP visible
  with its existing UUID. Leave the mount required if it holds kernels or
  initramfs images. Wada refuses `--guard` for these mounts because updating
  a kernel with an empty `/boot` can leave the native kernel without its
  matching modules. A private ESP on a Linux host has a different UUID.
  Only in that case, with kernels stored elsewhere, consider `--guard`
  for the ESP mount to avoid emergency mode.
- **Hibernation.** If the Linux can resume (`resume=` on the kernel command
  line, in `/etc/kernel/cmdline` or `/etc/default/grub`, mkinitcpio's
  `resume` hook, Debian's `RESUME=`, or `/sys/power/resume` other than
  `0:0`), the plan says to shut down fully: resuming an image after the VM
  used the disk loses data.

## Journal and undo

`/var/lib/wada/prepare-linux.json` (directory 0700, file 0600, written to a
temporary file, synced, renamed, directory synced) records each change
before it is made: every created file with its contents and SHA-256,
whether Wada created its directory, the fstab before and after (with
hashes), the generator to rerun, and the commands that finished. A lock on
`/var/lib/wada` keeps two runs apart. New files are written whole and then
hard-linked into place, so a crash leaves either nothing or the complete
file, and never replaces a file someone else made.

`--undo` first checks every recorded change: a Wada file must be absent (an
interrupted apply never wrote it) or hash to what Wada wrote; fstab must be
byte-identical to what Wada wrote or to the original. Anything else stops
the undo before it changes anything, and for fstab it shows the lines that
differ. Then it removes the files, removes directories Wada created if they
are empty, restores the original fstab bytes, runs `systemctl daemon-reload`
and the generator again, and deletes the journal. A failing command keeps
the journal, so `--undo` can be retried. The journal may name only Wada's
own files; a journal naming anything else is refused.

`--apply` and `--undo` need root and refuse to run inside a VM
(`systemd-detect-virt --vm`, the CPU's hypervisor flag, or a VM vendor in
the firmware's DMI data). `--apply` and the preview refuse while a journal
exists.

## Checked on Omarchy

The owner confirmed that `limine-mkinitcpio` rebuilds and signs the UKI
with Wada's drop-in. In Hyper-V mode B, `wada-nbd` runs between `block`
and `encrypt`. Linux unlocked LUKS and booted the btrfs root. Hyprland
0.57.2 with Lua configuration started on `hyperv_drm` using llvmpipe.
`Virtual-1` defaults to 1024×768 and offers modes up to 1920×1080 at 60 Hz.

## Limits

- Automated prepare tests use temporary system trees and record the
  rebuild commands. They do not sign or boot a UKI.
- initramfs-tools with `MODULES=dep` or `list` is refused, not fixed.
- Only systemd systems, a UTF-8 `/etc/fstab`, and option fields without
  quotes are handled. Units are looked for in `/usr/lib/systemd/system`,
  `/lib/systemd/system` and `/etc/systemd/system`.
- Rewriting `/etc/fstab` keeps its mode and owner but not extended
  attributes; on SELinux systems the new file gets the default label for
  `/etc`, which is fstab's usual label.
