# Linux guest on a Windows host with Hyper-V

Draft. The [VMware backend](windows-host-vmware.md) works, but VMware cannot
give the guest the GPU ([graphics](windows-host-vmware.md#graphics)).
Hyper-V can share it through GPU partitioning (GPU-P). This backend is for
people with Windows Pro, Enterprise or Education who want the GPU in Linux.
Nothing here is built until the [GPU-P measurements](hyperv-gpu-p.md) say
the GPU path is worth it.

## What Hyper-V allows and what it does not

- A VM can use a physical disk only whole, and only while Windows has that
  disk offline. There is no equivalent of VMware's descriptor extents, so
  Wada cannot hide parts of a disk from Hyper-V itself.
- A GPU partition renders for the guest through Direct3D 12. The guest needs
  the `dxgkrnl` driver (not in the mainline kernel) and the host driver's
  Linux files, matching its version. Mesa's `d3d12` driver gives apps OpenGL
  on it. There is no DRM device or GBM, so the compositor (Hyprland) draws
  in software on Hyper-V's synthetic display, `hyperv_drm`, and apps copy
  their GPU-rendered frames into it.
- Generation 2 VMs boot UEFI from VHDX disks; Secure Boot can be off.
- Host and guest can talk over Hyper-V sockets (`AF_HYPERV` on Windows,
  `AF_VSOCK` with `hv_sock` in Linux) without a network.

## Disks

**Mode A, Linux on a disk of its own.** The common layout. Wada
passes the whole disk through:

- Admission: not the disk Windows booted from, no page file, and no volume
  on it that Windows uses (with a letter, a mount path, or open handles).
  Partitions that are not Linux's are listed, and the person confirms that
  the VM will see them.
- Wada takes the disk offline for the session (not persistently), attaches
  it as a SCSI pass-through disk, and brings it online after the VM stops.
  The offline/online change is recorded, so an interrupted session is
  repaired at the next start. One running system per partition holds,
  because Windows cannot use an offline disk.

How `wada start` runs a mode A session (`crates/wada-cli/src/windows_vm/hyperv.rs`):

1. If `enrolled/<id>.offline` exists, an earlier session ended without
   Wada. Once Hyper-V says the VM is off (or gone), Wada detaches the disk,
   brings it online and deletes the record; while the VM runs, it refuses.
2. Admission (`windows_admit::admit_whole`): not a disk of the running
   Windows or its boot partition, no volume with a drive letter or mount
   path (a page file needs one), no volume spanning another disk, and not
   read-only. Every partition is shown; those that are not Linux's are
   called out, with VMware as the way to keep them out of reach.
3. The boot VHDX is the VMware backend's Limine image as a fixed VHDX, written
   before every start. Without a firmware boot entry on the disk's ESP,
   the VM boots the disk's own fallback loader.
4. The plan's fingerprint covers the disk's identity and partition table,
   the VM's settings and the boot image, so `--quick` asks again when any
   of them changes.
5. With the GPU, the transfer VHDX is rewritten only when the host's
   driver files change (their paths, sizes and times).
6. Wada locks every volume on the disk (which fails while anything has one
   open), writes the record, then takes the disk offline with
   `IOCTL_DISK_SET_DISK_ATTRIBUTES`, not persistently: if Windows restarts
   mid-session, the disk comes back online by itself.
7. The script creates or updates the VM, attaches the boot VHDX, the disk
   and the transfer VHDX, and starts it. If that fails, the disk goes
   straight back online.
8. Wada opens `vmconnect` and waits for the VM to be off, then detaches all
   drives, brings the physical disk online and deletes the record. If it cannot tell
   whether the VM is off, the disk stays offline for step 1 to handle.

The PowerShell script is `crates/wada-core/src/host/hyperv/wada-hyperv.ps1`,
written to `ProgramData\Wada\bin` before use and run with every value in
`WADA_HV_*` variables. It changes or deletes only a VM whose notes say Wada
made it for that enrollment. CI cannot run Hyper-V: a stand-in for the
script runs the start flow on a throwaway VHDX
(`scripts/test-windows-hyperv.ps1`).

**Mode B, a disk shared with Windows.** The person's layout:
Windows keeps D: and E: on the same disk. Hyper-V would take all of it, so
Wada serves the disk itself:

- A block server in Wada (NBD) presents the same view as the VMware
  descriptor: Wada's private GPT copies, the approved partitions mapped onto
  the physical disk, zeros elsewhere, and writes outside the approved
  partitions refused. The approved partitions' volumes are locked and
  dismounted for the session as with [VMware](windows-host-vmware.md#what-windows-enforces).
- The guest reaches it over a Hyper-V socket. Its initramfs connects
  before it looks for the root filesystem; Wada's boot entry passes
  `wada.nbd` on the kernel command line, and without it the hook does
  nothing, so the native boot is unchanged.
- The kernel and initramfs live on the shared ESP, which the guest cannot
  read before the connection. At each start Wada reads them from the ESP
  (read-only, with its own FAT reader) and puts them on the boot disk with
  a Limine entry using the native entry's command line plus `wada.nbd`.

How `wada start` runs a mode B session (`run_shared` in
`crates/wada-cli/src/windows_vm/hyperv.rs`):

1. `wada enroll --hyperv` picks mode B when the whole-disk admission
   refuses the disk; the VMware backend's admission must then pass for the Linux
   partitions, and the disk must have 512-byte sectors (the guest's NBD
   client uses the export's 512-byte minimum).
2. Wada reads the shared ESP read-only with its FAT32 reader, finds
   `limine.conf` (next to the native loader, then where Limine looks) and
   takes the entry Limine boots by default (`crates/wada-core/src/limine.rs`).
   A `linux` entry gives a kernel and initramfs files; an `efi` entry, such
   as Omarchy's unified kernel image, gives one image, whose built-in
   `.cmdline` is used when the entry sets none.
3. The boot VHDX holds Limine, those files and a config that boots them at
   once with the native command line plus `wada.nbd=<port>`. The port is
   the enrollment id; its Hyper-V socket service is registered for Linux
   guests (`GuestCommunicationServices`, the GUID without braces, as Hyper-V reads it) and removed with the enrollment.
4. The fingerprint covers the disk's plan, the VM's settings, the boot
   entry and the command line, not the files: a kernel update does not
   make `--quick` ask again.
5. Wada locks the approved partitions' volumes for the session, as for
   VMware, configures the VM without a physical disk, and binds a Hyper-V
   socket listener on the wildcard address before starting it. Wada checks
   the peer VM ID and reports each accepted disk connection. It serves the
   NBD export of the VMware plan (`shared::export`): its copies of the GPT
   in memory, the approved partitions in place, zeros and refused writes
   elsewhere. A reboot inside Linux connects again.
6. Linux needs Wada for its disk until the VM is off, so Wada waits as long
   as that takes. Closing Wada's window takes Linux's disk away, as would
   Windows shutting down before the guest has.


As with [VMware](windows-host-vmware.md#the-linux-guest): a small boot VHDX
that Wada writes with Limine. Mode A chainloads the native loader
from the passed-through ESP by partition GUID; mode B boots the copied
kernel directly.

## GPU

- The VM gets a GPU partition with the GPU's own maximum and optimal
  values, as in the GPU-P spike script.
- At each start Wada writes a transfer VHDX (FAT32) with the host's NVIDIA
  driver-store folder and the WSL GPU libraries, so the guest's files always
  match the host's driver. A guest unit mounts it read-only on
  `/usr/lib/wsl`.
- `wada prepare` adds, recorded and undoable: the Hyper-V modules in
  the initramfs (`hv_vmbus`, `hv_storvsc`, `hv_sock`, `hyperv_drm`,
  `hyperv_keyboard`, `hid_hyperv`), mode B's `wada-nbd` hook once the
  wada package provides it, the transfer-disk unit, and
  `GALLIUM_DRIVER=d3d12` only when `systemd-detect-virt` says `microsoft`.
  `dxgkrnl` comes from the dxgkrnl-dkms package; prepare names it
  when a kernel lacks it. See
  [linux-prepare.md](linux-prepare.md#what-changes).

## Display

VMConnect on `hyperv_drm` handles boot, unlock and recovery. The
[Wada display proposal](wada-display.md) gives Hyprland a virtual output
rendered on GPU-P and presents it in a Windows window over a separate
Hyper-V socket. Sunshine and Moonlight remain a comparison for streaming.
See the [GPU-P research](hyperv-gpu-p.md) for the current evidence.

## Host control

Wada drives Hyper-V through Windows PowerShell's Hyper-V module, as
`wada shortcut` does: values go in environment variables, never into the
script text. The VM is kept per enrollment with checkpoints off and
`AutomaticStopAction ShutDown`: a saved state resumed against a changed disk
would corrupt it, so Wada never saves one.

In both modes, once the VM is off, `wait` detaches every hard drive,
including the boot VHDX, any physical disk and the GPU transfer VHDX.
Recovery through `detach` does the same after checking the VM is off.
The files remain intact. VMConnect still offers Start, but the VM has
nothing to boot from. At the next Wada start, `Set-WadaVm` attaches the
drives again after Wada checks the session.

## What Hyper-V lacks next to VMware

Hyper-V is not a full replacement, so VMware stays as the backend where
these matter:

- Windows Home has no Hyper-V.
- No USB passthrough to a Linux guest; VMware has it.
- No copy and paste or shared resizing in the plain VM window for a Linux
  guest; with streaming Sunshine and Moonlight bring their own.
- `dxgkrnl` is out of tree: a kernel update can break the guest's GPU until
  DKMS rebuilds it (the `arch-dxgkrnl` CI job shows when Arch's kernel
  breaks it).
- Turning Hyper-V on makes VMware slower.

Wada picks the backend at enrollment: Hyper-V where it is available and the
person wants the GPU, VMware otherwise.

## Open questions

- Is GPU-P fast enough on a mid-range GPU, and how much does the display
  path lose?
- Does `dxgkrnl` build and load on Arch's current kernels?
- VMware runs slower while Hyper-V is on. Wada should say so, not switch
  Hyper-V on and off.
- After a host driver update the guest needs the new files: the transfer
  disk handles that, but a running VM keeps the old ones until restarted.
