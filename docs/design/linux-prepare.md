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

In the VM, Wada's QEMU gives the guest a q35 machine with OVMF, its disk on
virtio-blk (on virtio-pci), virtio-net and virtio-vga. The disk shows only
the Linux's own partitions; Windows' partitions are absent, and the ESP is a
private copy with a new partition GUID and a new FAT volume ID.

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
    `MODULES+=(virtio_pci virtio_blk)`, then `mkinitcpio -P`. mkinitcpio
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
    looks for root. It does so only while the wada-guest package provides
    the hook (`/usr/lib/initcpio/install/wada-nbd` or `/etc/initcpio/...`)
    and only on a busybox initramfs (`udev`, no `systemd`), which is what
    the hook's run script is for. The check runs each time mkinitcpio
    builds, so a package installed later is picked up when pacman rebuilds
    the images. A systemd-based initramfs, or a later drop-in that sets
    `HOOKS` again, is a warning: Hyper-V can then boot this Linux only from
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
  - `/etc/profile.d/wada-hyperv.sh` sets `GALLIUM_DRIVER=d3d12` and puts
    `/usr/lib/wsl/lib` on `LD_LIBRARY_PATH` only under Hyper-V with
    `/dev/dxg` (dxgkrnl loaded) and the libraries mounted. The FAT32 disk
    holds no symlinks, so the library path stands in for WSL's
    `ld.so.conf` entry, and `ldconfig` is never run in the VM, where it
    would rewrite the native boot's cache. Everything started from the
    login session gets it, Hyprland included; how well Hyprland draws that
    way is still to be measured.
  - dxgkrnl itself is out of tree and not Wada's to build: a kernel without
    it is a note naming the dxgkrnl-dkms package.
- Then `systemctl daemon-reload` (fstab and the drop-ins), then the
  initramfs generator if a drop-in for it was written.

A Wada file that already exists with exactly Wada's contents is left as it
is and not recorded. A file of that name with other contents is refused.

## Warnings only

- **The ESP and kernel updates.** If a FAT partition is mounted at `/boot`,
  `/efi` or `/boot/efi` (in fstab, or mounted by systemd), the VM will not
  find it: it sees a private ESP with a new UUID. When that partition holds
  the kernels or initramfs images (Arch with systemd-boot, for example),
  Wada leaves its mount as it is and refuses `--guard` for it. In the VM the
  boot then stops in emergency mode, which is safer than booting with an
  empty `/boot`: a kernel update there would write the new kernel into the
  root filesystem while changing `/usr/lib/modules`, and the native boot
  would load the old kernel without its modules. When the kernels are
  elsewhere, the plan suggests `--guard` for the ESP mount. Solving this
  (a private ESP for the Linux guest like the Windows guest's, and blocking
  or redirecting kernel and initramfs updates while running as a VM) is
  still open.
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

## Limits

- Nothing here has yet been tested by booting a real Linux in Wada's VM.
  The tests use fake system trees in temporary directories and only record
  the commands; mkinitcpio, dracut, update-initramfs and systemctl have not
  been run by Wada's tests.
- Booting a Linux whose kernels are on the ESP is not supported yet.
- Not yet checked on Omarchy: that `mkinitcpio -P` refreshes the UKI Limine
  boots (Omarchy installs it with limine-mkinitcpio-hook), and that Hyprland
  starts on `hyperv_drm`.
- The wada-guest package (the guest NBD program and its hook) is not packaged yet.
- initramfs-tools with `MODULES=dep` or `list` is refused, not fixed.
- Only systemd systems, a UTF-8 `/etc/fstab`, and option fields without
  quotes are handled. Units are looked for in `/usr/lib/systemd/system`,
  `/lib/systemd/system` and `/etc/systemd/system`.
- Rewriting `/etc/fstab` keeps its mode and owner but not extended
  attributes; on SELinux systems the new file gets the default label for
  `/etc`, which is fstab's usual label.
