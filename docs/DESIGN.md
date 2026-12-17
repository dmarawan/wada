# Wada design

## The idea

A dual-boot user has two complete installations on one machine. Wada boots the one that is not
running as a VM inside the one that is, using the real partitions, so nothing is copied or
converted. Both directions are supported: Windows inside Linux, and Linux inside Windows.

The concept is not new: Parallels Desktop has run Boot Camp partitions as VMs on Intel Macs since
2007, and people have done it by hand on PCs for years with QEMU, VirtualBox and VMware. What does
not exist is a tool that makes it safe and simple on PCs, in both directions. Most hand-made
setups give the VM the whole disk, which is how they corrupt data.

## Pieces

```
wada-core   disk scan (GPT, filesystem signatures), roles, systems, doctor checks
host        what the running OS is using (Linux: sysfs and /proc; Windows: volumes and disk IOCTLs)
firewall    builds the disk the VM sees: only the guest's partitions (to do)
prepare     one-time agents that run natively inside each OS (to do)
backends    Linux host: QEMU/KVM.  Windows host: VMware Workstation or VirtualBox first,
            QEMU with Windows Hypervisor Platform later (to do)
wada-cli    the `wada` command
app         Tauri GUI (to do)
```

## Partition firewall

The VM never gets the physical disk. It gets a disk that Wada assembles:

- a generated GPT that lists only the guest's partitions;
- the guest's partitions themselves, passed through;
- a **private EFI system partition**: a small image holding a copy of the guest's boot files.

The host's partitions are simply not part of that disk, so the guest cannot touch them, whatever
it does. The private ESP matters because the real ESP is usually mounted by the running system
(`/boot` or `/efi` on Linux), and two systems writing to it at once would corrupt it.

On Linux the disk is a device-mapper `linear` table over small image files and the real
partitions. On Windows hosts, VMware and VirtualBox can already be given a list of partitions
through a VMDK descriptor; a Rust block server (NBD) may later do the same job on both.

## Checks before every boot

Wada refuses to boot the guest when any of its partitions is mounted, used as swap or held open by
another device; when Windows is hibernated or was shut down with Fast Startup (it would resume
from a stale state, then the host's view and the VM's view of the same volume diverge); or when
the guest is already running somewhere. `wada doctor` runs the same checks without booting.

## Making each OS boot in a VM

The VM's hardware differs from the real machine, so each OS needs a one-time preparation, done
from inside that OS while it runs natively. Every change is logged and can be undone.

- **Windows:** install the virtio storage and network drivers and make the storage driver start
  at boot (otherwise: `INACCESSIBLE_BOOT_DEVICE`), turn off Fast Startup, and keep the machine's
  SMBIOS identity available so activation survives.
- **Linux:** add the VM's storage drivers to the initramfs (Arch's `autodetect` hook leaves them
  out), keep fstab from mounting the Windows partitions inside the VM, and skip services that
  need the real hardware (the NVIDIA driver, for example) with `ConditionVirtualization=no`.

## Known hard problems

- **BitLocker** seals its key to the real TPM, so in a VM Windows asks for the recovery key every
  time. For now Wada warns about it; a better answer needs research (T12).
- **Graphics on Windows hosts:** consumer Windows cannot pass a GPU through to a Linux VM.
  VMware's 3D driver gives Linux guests OpenGL 4.3, which is fine for desktop use, not for games.
- **Graphics on Linux hosts:** virtio-gpu is enough for desktop use. Near-native Windows graphics
  needs GPU passthrough (a second GPU, or Intel iGPU SR-IOV) with Looking Glass.

## Roadmap

0. **`wada doctor`:** read-only, tells people whether their setup can work. _Linux: done. Windows:
   built, not yet tested on real hardware._
1. **Linux host, Windows guest** with QEMU/KVM: partition firewall, private ESP, Windows prepare
   agent, boot.
2. **Windows host, Linux guest** with VMware Workstation or VirtualBox, and the Linux prepare
   agent.
3. **Feeling native:** GPU options, shared clipboard and folders, automatic resolution, the GUI.
4. **No third-party hypervisor on Windows:** a bundled QEMU with Windows Hypervisor Platform.
