# Linux guest on a Windows host with VMware Workstation (T47 to T50)

Status: proposed, **review**. This replaces, for this layout, the phase 2
plan in [partition-firewall.md](partition-firewall.md#windows-host-phase-2),
which rejected VMware's raw partition descriptors.

## The layout this is for

The first real machine: Windows on its own SSD (the boot and system disk), and
a 2 TB hard disk shared by both systems:

| # | Type | Size | Use |
|---|---|---|---|
| 1 | Microsoft basic data | 996 GB | NTFS, Windows drive D: |
| 2 | Microsoft basic data | 689 GB | NTFS, Windows drive E: |
| 3 | EFI system | 2 GiB + 512 B | Omarchy's ESP: Limine, kernels, initramfs |
| 4 | Linux filesystem | 313 GB | LUKS, btrfs root |

Windows has D: and E: mounted, so the VM can never have the whole disk. The
ESP on the hard disk is Linux's own: Windows boots from its own ESP on the SSD.

## Why VMware Workstation

Omarchy's desktop (Hyprland) needs 3D to be smooth. Of the engines on a
Windows host (T40's choice), only VMware gives a Linux guest 3D
acceleration (vmwgfx). Hyper-V and QEMU with WHPX leave it on software
rendering. VMware Workstation is free for personal use and works on Windows
Home and Pro. The cost: a separate, closed-source install, and slower runs
when Hyper-V or Memory integrity is on, because VMware then runs on Hyper-V.

## The disk the guest sees (T47)

Wada writes a VMware descriptor (`createType="partitionedDevice"`) from the
strict GPT read of the disk (`firewall::vmdk`), in the shape VMware itself
writes for "use individual partitions":

| Guest sectors | Backing | Access |
|---|---|---|
| Before the first usable LBA (MBR, primary GPT) | file: a copy of the disk's own sectors | read-only |
| Partition 3 and 4, each | `\\.\PhysicalDriveN` at the same offset | read-write |
| Every other partition (D:, E:), and every gap, each its own extent | none (`ZERO`) | `RW`, as VMware writes it |
| After the last usable LBA (backup GPT) | file: a copy of the disk's own sectors | read-only |

The first design gave the guest a private GPT that listed only partitions 3
and 4. VMware refused it on the first run (T49): it compares its copy of the
partition table with the disk and stops with "The partition table on the
physical disk has changed since the disk was created". A descriptor
VMware's own wizard made for the same throwaway VHDX showed the shape above:
an exact copy of the GPT, Windows' partitions included, and an `RW n ZERO`
extent for each partition not chosen. So the guest sees the whole partition
table: names, sizes and IDs of D: and E:. That is no more than the same
Linux sees when booted natively. Their contents stay out of reach: a `ZERO`
extent has no file and no device, so reads return zeros and writes reach
nothing.

- The copies are read from the drive just before planning, sized from the
  primary header's first and last usable LBA (at most 4 MiB each), and must
  parse, strictly, to exactly the table that admission checked. They are
  read again under the locks and must not have changed.
- Only Linux partition types (and the ESP) can be exposed. Microsoft types
  never can, even if approved.
- The descriptor is written fresh before every start, for the physical drive
  number resolved that boot (numbers change between boots), and then checked
  by `vmdk::verify`. The verifier parses it independently of the generator: every
  guest sector covered once and in order, the drive only read-write,
  identity-mapped and exactly over an exposed partition, each exposed
  partition once, the copied metadata read-only and only in its two places,
  no other extent types, no parent disk, nothing in the disk database that
  names a file or device. Tests include your disk's layout, tampered
  descriptors, metadata that does not match the table, and random layouts.

### Physical sectors

The disk has 4 KiB physical sectors, and the ESP ends one 512-byte sector
past a 4 KiB boundary. The strict GPT reader required every partition to
start and end on a physical boundary, which refused this disk on both
hosts. What matters is that the drive rewrites whole physical sectors:
two partitions, or a partition and the GPT, must never share one. The rule is
now exactly that. A partition's edge may sit inside a physical sector whose
rest is free space.

### The protective MBR

Windows writes a disk signature before the first MBR record and sizes the
protective record `0xFFFFFFFF` on every disk, whatever its size (seen on
the CI VHDX). The strict reader refused both, so no disk partitioned on
Windows could be admitted. It now ignores the boot code and signature,
which UEFI ignores too, and accepts `0xFFFFFFFF` as well as the exact
size. A boot flag, any type other than `0xEE`, a start other than LBA 1 and
any second record (a hybrid MBR) are still refused.

## What Windows enforces (T48)

`scripts/test-windows-disk-access.ps1` (CI: `windows-disk-access`) builds a
throwaway VHDX with this layout and checks, through `\\.\PhysicalDriveN` as
VMware opens it:

- A raw write inside a mounted NTFS volume is refused (access denied). So
  even a wrong descriptor could not write D: or E: while Windows has them
  mounted. Reads are not refused, which is why the holes must have no backing.
- A raw write inside the Linux partition succeeds.
- Whether Windows gives the ESP and the Linux partition volumes, and that
  locking and dismounting the ESP's volume makes it writable and refuses a
  second opener.

First CI results (windows-latest, VHDX with this layout):

| Check | Result |
|---|---|
| Raw write inside mounted NTFS E: and F: | refused, error 5 (access denied) |
| Raw write inside the Linux partition | succeeds, reads back |
| Volume for the Linux partition | none |
| Volume for the ESP | yes, mounted with no drive letter |
| Raw write inside the ESP, unlocked | refused, error 5 |
| Lock and dismount the ESP volume | succeed; a second opener is refused |
| Raw write inside the ESP, locked | succeeds |
| Raw write inside the locked ESP from another process | succeeds |

A later probe (`scripts/probe-esp-write-states.ps1`, informational) wrote
the ESP's boot sector and a middle sector from another process in each
volume state:

| ESP volume state | Raw write from another process |
|---|---|
| untouched, or after `Get-Volume` | error 5 |
| locked and dismounted, lock held | succeeds |
| lock released | succeeds until something remounts it, then error 5 |
| offline | error 21, "The device is not ready", reads still succeed |
| offline, then locked and dismounted, lock held | error 21 |
| brought back online | succeeds |

So an offline volume is invisible to VMware's lock: it locks and dismounts
it without complaint, the guest reads its bootloader, and its first write
fails. `IOCTL_VOLUME_IS_OFFLINE` answers on a handle opened for no data
access, which neither mounts the volume nor needs its lock. `diskpart`'s
`detail volume` said `Offline : No` for a volume that was offline.

The last row matters because VMware's process, not Wada's, writes: a
volume lock does not stop other handles to the physical drive, only
handles to the volume.

The same job then runs `host::windows::shared_disk_tests` against the
VHDX: `find_disk` finds it by GPT disk GUID and size (and not with the size
off by 4 KiB), `admit_disk` refuses the lettered data partition, admits the
ESP and Linux partitions with one lock (the ESP), the descriptor built from
the strict GPT passes the verifier with the real drive number, and a write
inside the ESP through `\\.\PhysicalDriveN` succeeds while Wada holds the
lock.

So Wada must lock the ESP's volume for the whole session: without the lock,
the guest's writes to its own ESP (kernel updates) would fail. The Linux
partition has no volume to lock; Windows never mounts it.

Admission on the host, before each start:

- The disk is not the Windows boot or system disk, and none of its exposed
  partitions is a Windows boot, system, page file, crash dump or recovery
  location.
- The disk is found by identity: GPT disk GUID, serial and size, never by
  drive number alone. The GPT is read strictly through the same handle
  VMware will use, and the exposed partitions match the enrollment.
- Each exposed partition with a volume has no mount point. VMware itself
  locks and dismounts those volumes when it opens the disk and holds them
  until the VM stops (`W32Util_DismountVolumes` in its log); it refuses
  to start, "The physical disk is already in use", if it cannot. So Wada
  must not hold the locks itself: the first run with VMware failed exactly
  that way while it did. Wada checks admission again right before
  starting and leaves the locking to VMware. `admit_disk`, which locks,
  stays as the CI probe of what Windows enforces.
- The GPT is read again after VMware exits.

Implemented in `host::windows_admit` (the decision, tested on every
platform from Windows' volume list) and `host::windows::admit_disk` (the
Windows calls). The boot partition's volume comes from
`HKLM\SYSTEM\Setup\SystemPartition`, matched against each volume's NT
device name; admission fails if it cannot be found. After locking, the GPT
is read again and must equal the first read.

## Starting the VM (T49)

Wada writes a per-session VM folder, readable but not writable by the user:
the `.vmx`, the descriptor and the two private files. The VM has UEFI
firmware without Secure Boot, a SATA disk (the native initramfs already has
`ahci`), vmwgfx with 3D, NAT networking, no shared folders, no drag and drop
of files, no snapshots and suspend disabled (a suspended raw-disk VM can
corrupt the disk when the host or the native boot touches it). Raw disks need
administrator rights. Wada starts the VM with `vmrun` and keeps the volume
locks until it exits.

Before the real disk, T49 runs the whole flow against a VHDX that copies the
layout, on the person's own machine, since CI has no VMware.

### What T49 does

From an elevated terminal:

```
wada enroll [--memory 8G] [--cpus 4] [--network internet|none]
wada start [ID]
wada enroll --remove ID
```

- `wada enroll` lists the disks whose GPT the strict reader accepts and that
  hold a Linux partition (asks which if there are several), offers every
  partition of a Linux type on that disk (the ESP and the Linux partitions;
  never Windows' basic data partitions), runs the admission check without
  locking anything, builds the descriptor once to prove it can, shows the
  plan and records the disk by identity in
  `%ProgramData%\Wada\enrolled\<id>.json`. The id is the start of the GPT
  disk GUID.
- `wada start` loads the enrollment, finds `vmrun.exe` (registry
  `InstallPath`, then Program Files), checks and shows the plan, asks,
  then: admits and locks; refuses if the disk changed since the plan was
  shown; refuses a VM folder holding suspend or snapshot state; writes
  `head.bin`, `tail.bin`, `disk.vmdk` and `wada.vmx`, reading each back;
  verifies the descriptor as written; runs `vmrun -T ws start wada.vmx gui`;
  polls `vmrun -T ws list` every 3 s until the VM is gone (an unanswered
  poll keeps the locks); requires the GPT unchanged; releases the locks.
  Ctrl+C is ignored meanwhile, with a message saying to shut Linux down
  from inside.
- `%ProgramData%\Wada` and every folder under it are owned by
  Administrators with a protected ACL: full control for SYSTEM and
  Administrators, read for Users. A link or junction in their place is
  refused. The VM folder also lets the user Wada runs as add files and
  folders (never change or remove existing ones), and makes that user
  owner of what it adds: VMware's VM process runs as that user without
  administrator rights on the folder and writes its log, UEFI variables
  and lock files there ("Unable to open vmware.log: Access is denied" on
  the first run). Wada's own four files are written in an
  administrators-only staging folder, given a protected ACL (read for
  Users) and only then moved in, so no handle opened by the user can
  outlive the ACL change. The VM folder is kept between starts so the guest's UEFI
  variables (`wada.nvram`) persist; Wada rewrites its own four files each
  time.
- Network: `internet` is VMware NAT. Services that listen only on
  Windows' localhost stay out of reach, as with passt on a Linux host.
  `internet-and-host` is refused: NAT cannot provide it. `none` removes the
  adapter.

CI (`windows-disk-access`) runs `wada enroll`, a second enroll (refused),
`wada start` and `wada enroll --remove` against the throwaway VHDX. Debug
builds read `WADA_TEST_VMRUN`, so CI can substitute a stand-in that reports
the VM running once, then stopped; release builds never read it. Checked:
the plan hides both data partitions, the descriptor maps the ESP onto the
VHDX's `PhysicalDriveN`, the private files are 1 MiB each, vmrun was asked
to start and then polled until the VM stopped, and the folder ACL is as
above.

The first run with VMware is `scripts/try-vmware-on-vhdx.ps1`, on the
person's machine: it builds a throwaway VHDX with the same layout, enrolls
it with `--disk`, starts it, and removes both afterwards. Its ESP is empty,
so reaching VMware's UEFI firmware with nothing to boot is success. The
`windows-disk-access` job uploads `wada.exe` and the script as the
`wada-windows` artifact. Only after that run does the real disk get
enrolled.

First runs on the person's machine (Workstation 25H2, throwaway VHDX):

| Run | Result | Change |
|---|---|---|
| 1 | "The partition table on the physical disk has changed since the disk was created" | Copy the disk's own GPT; `RW n ZERO` for partitions not given (from a descriptor VMware's wizard made for the same VHDX) |
| 2 | "The physical disk is already in use": VMware's own lock on the ESP volume failed, Wada held it; VM process could not write `vmware.log` | Leave locking to VMware; let the user add files to the VM folder, Wada's own files read-only |
| 3 | VM powered on; UEFI firmware tried "EFI VMware Virtual SATA Hard Drive (0.0)", found nothing to boot on the empty ESP | none: the expected result |

Then on the person's real disk (partitions 3 and 4 of disk 0):

| Run | Result | Change |
|---|---|---|
| 4 | No boot entry; Limine booted from the firmware's file browser, LUKS unlocked, then the guest's first write, the ESP's boot sector when mounting `/boot`, failed with "The device is not ready" | The ESP volume had been left offline, by what is unknown; it stayed online through run 5. `wada start` now brings exposed volumes back online after the confirmation, and warns if one is offline when the VM stops |
| 5 | Second `wada start` refused: VMware writes an empty `wada.vmsd` at every power-on | `.vmsd` is no longer leftover state |
| 6 | Omarchy booted to its desktop session; consoles and login work. Omarchy's Hyprland shows black (pointer only, "Cannot commit when a page-flip is awaiting"), plain Hyprland with no config draws normally | Found in T50: Omarchy's Quickshell shell and other GPU clients fail on vmwgfx (`wl_surface.attach` invalid arguments, then no EGL surface), and its startup cover stays up. With `QT_QUICK_BACKEND=software LIBGL_ALWAYS_SOFTWARE=1` the desktop, launcher and terminal work |
| 7 | The build from CI run 50316012820 (boot disk, virtual hardware 21, one-click start, `wada prepare`'s Hyprland fix): the person reports it works | |

Still open:

- Whether `suspend.disabled` really removes Suspend from VMware's menus.
- Closing the terminal window ends Wada, which then cannot recheck the
  partition table after the VM stops. The disk stays guarded: VMware, not
  Wada, holds the volume locks.

## The Linux guest (T50)

T10 already adds `nofail` to the NTFS mounts of D: and E:, which the guest
cannot read. Still to check:

- Boot: a new VM has empty firmware boot entries, so VMware's firmware
  looks for the fallback loader `EFI/BOOT/BOOTX64.EFI`. Omarchy's ESP has
  none ("No compatible bootloader found" in run 3), so Wada gives the VM a
  second, small boot disk instead of touching the ESP:
  - `wada start` reads the PC firmware's `BootOrder` and `Boot####`
    entries through Windows (`GetFirmwareEnvironmentVariableW`, with
    SeSystemEnvironmentPrivilege enabled for the process; read only) and
    takes the first active entry whose device path names the shared ESP's
    partition GUID and an `.efi` file.
  - It builds `boot.img` (38 MiB, GPT, one FAT32 ESP) holding Limine 11.4.1
    (vendored in `crates/wada-core/assets/limine`, hash checked by a test)
    as `EFI/BOOT/BOOTX64.EFI`, next to a `limine.conf` with no menu that
    chainloads `guid(<ESP partition GUID>):<that path>`. The same entry
    always gives the same bytes.
  - `boot.vmdk` describes it as a read-only flat extent; the `.vmx` puts it
    at `sata0:1`, independent-nonpersistent, after the shared disk. The
    firmware finds no loader on `sata0:0` and starts the boot disk's.
  - The confirmation names the path and the firmware entry it came from.
    With no entry, no shared ESP or no UEFI boot order, the VM gets no boot
    disk and Wada says it may stop at VMware's boot manager.
  - An ignored test boots the image in OVMF next to a disk whose ESP holds
    only a test loader at a non-fallback path, and waits for that loader's
    output; CI runs it in the `qemu-ovmf` job.
- The guest's clock: VMware gives the guest's RTC as local time by default,
  so the `.vmx` sets `rtc.diffFromUTC = "0"`: Omarchy keeps the RTC in UTC.
- Kernel updates inside the VM write the real ESP, the same one the native
  boot uses, so both stay consistent. The private ESP problem (T42) does not
  arise with this layout.
- Omarchy's Hyprland session draws nothing on vmwgfx (run 6): its GPU
  clients fail there. `wada prepare` on Linux adds
  `/etc/profile.d/wada-vmware.sh` when Hyprland is installed, recorded and
  undoable, which sets `QT_QUICK_BACKEND=software LIBGL_ALWAYS_SOFTWARE=1`
  only when `systemd-detect-virt --vm` says `vmware`, so the native session
  keeps the GPU. A fix on the GPU path (T51) would replace it.
- open-vm-tools for clipboard and resizing, optional.
- Shut Omarchy down fully, never hibernate, before booting it in the VM.

## One-click start (T53)

`wada shortcut [id] [--full-screen]`, run as administrator, puts
`Linux (Wada).lnk` on the desktop:

- It runs `ProgramData\Wada\bin\wada.exe start <id> --quick`. The
  shortcut asks for administrator rights on every click, so it runs a copy
  that only administrators can change, never the one in Downloads.
- The "Run as administrator" flag (RunAsUser in MS-SHLLINK) is set in the
  file, since WScript.Shell cannot set it. The icon is VMware's.

`wada start --quick` runs every check of a normal start and shows the same
plan. The question is skipped only when the plan's fingerprint equals the
one stored when the person last confirmed. The fingerprint is a SHA-256 over
the disk's identity, the GPT copies, the descriptor, the `.vmx` and the boot
disk, so a moved drive number, a changed partition table, other memory or a
new boot entry all ask again. It is stored in `enrolled\<id>.confirmed`, which
only administrators can write, after the checks that follow the question.
Removing the enrollment removes it.

From the shortcut the console closes when Wada ends: `--quick` minimizes it
once the VM runs, and shows it again and waits for Enter on an error or a
warning.

`--full-screen` starts the VM with Workstation's own `vmware.exe -X -q`
(power on full screen, close the tab at power off), since `vmrun` has no
full screen, then waits up to two minutes for `vmrun list` to show it.

## Graphics (T51)

VMware Workstation has no GPU passthrough. The guest's graphics go through
VMware's SVGA device: Mesa's `svga` driver in the guest, DirectX 11 on the
host's GPU. That is hardware accelerated, good for a desktop, video and
light 3D, and far from native for games. Near-native graphics from a
Windows host on a single-GPU PC would need Hyper-V GPU partitioning with
Microsoft's `dxgkrnl` driver, which is not in the mainline kernel and
needs closed parts of the Windows driver copied into the guest; Hyper-V
also attaches only whole, offline physical disks, not single partitions,
so the shared disk could not be guarded as it is here. Not pursued.

What Wada does:

- `virtualHW.version = "21"` (Workstation 17.5 and later). Version 20 is
  the first that gives Linux guests OpenGL 4.3; 19 gave 3.3.
- `svga.graphicsMemoryKB`: half the VM's memory, at most 4 GiB.
- Omarchy's GPU clients fail on vmwgfx (run 6): the shell and terminal
  disconnect with "invalid arguments for wl_surface.attach", which libwayland
  raises when a request names an object the compositor does not have, here
  most likely a buffer whose dmabuf Hyprland could not import. Until the
  cause is found, the guest runs them with software rendering (T50).

## Threat model and open questions

- A process running as the desktop user could change the VM folder between
  Wada's check and VMware opening it. Hence the folder's ACL: Administrators
  and SYSTEM write, the user reads. VMware's own logs and NVRAM go elsewhere.
- VMware enforces the descriptor; Wada cannot prove VMware never touches
  sectors outside it. The two independent guards are the verified
  descriptor with no backing for holes, and Windows refusing raw writes into
  mounted volumes. Software that opens the physical drive itself (another
  VM, `wsl --mount`, disk tools) is outside both.
- Relation to the open tasks: T33's VHDX tests become T48; T34's volume
  adapter becomes the descriptor; T40's choice is VMware. They stay open for
  layouts this does not cover.
