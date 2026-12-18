# Preparing a native Windows installation

Use an elevated terminal on x64 Windows 10 (1709 or later) or 11. Extract
[virtio-win](https://github.com/virtio-win/virtio-win-pkg-scripts#downloads)
to a trusted folder. The agent expects the media layout with `viostor` and
`NetKVM`, each containing `w10\amd64` or `w11\amd64` for the installed OS.
It also stages the display guest tools when the media has them (T45):
`vioserial` for the installed OS, and `qxldod`, which virtio-win ships only
for `w10` and which also serves Windows 11.

```powershell
wada prepare --virtio-win C:\Drivers\virtio-win
wada prepare --virtio-win C:\Drivers\virtio-win --apply
wada prepare --undo
```

The first command previews the plan. The second asks for `APPLY` before
changing this installation. Undo asks for `UNDO`. Use `--yes` only when
intentionally confirming one of these operations in automation. Shut down
fully before switching systems.

## What changes

- [SetupAPI stages](https://learn.microsoft.com/windows-hardware/drivers/install/preinstalling-driver-packages)
  up to four packages under Windows' signature policy: viostor and NetKVM,
  then vioserial and QXL if present. Each INF must be signed by its own
  catalog and name its device's PCI ID and setup class, x64 and its own
  binary: viostor `1AF4:1042`, NetKVM `1AF4:1041`, vioserial `1AF4:1043`
  (System class) and QXL `1B36:0100` (Display class). Staging publishes the
  INF and hardware IDs for Plug and Play. Each device binds when Windows
  enumerates it in the VM; native hardware never matches these IDs. A
  missing guest tool is skipped with a note; one that fails a check stops the
  plan. Undo removes every package it staged, newest first. The agent never installs a certificate or changes
  boot security policy.
- The boot volume must be accessible before ordinary PnP enumeration.
  [Microsoft describes boot-start ordering](https://learn.microsoft.com/windows-hardware/drivers/install/specifying-driver-load-order).
  The [viostor INF](https://github.com/virtio-win/kvm-guest-drivers-windows/blob/master/viostor/viostor.inx)
  matches virtio-blk and sets a boot-start SCSI miniport. Wada creates the
  missing service with Start and StartOverride 0 set to zero, pointing to the
  verified staged binary. Windows 10 1709 introduced general support for
  [running drivers from the store](https://learn.microsoft.com/windows-hardware/drivers/develop/run-from-driver-store).
  An existing service requires manual review. Wada leaves it alone.
- Fast Startup can [restore a saved kernel](https://learn.microsoft.com/windows-hardware/drivers/kernel/distinguishing-fast-startup-from-wake-from-hibernation).
  Wada disables Fast Startup and hibernation. It uses powercfg if a hibernation
  file exists. Undo restores the settings and file configuration. It cannot
  recover a previous hibernation image.
- The SPICE agent (spice-vdagent), which moves the clipboard and resizes the
  display, is a Windows service installed from an MSI, not a driver package.
  Wada does not install it. Install it inside the VM from the
  [SPICE guest tools](https://www.spice-space.org/download.html) or
  virtio-win's guest tools; uninstall it there as any program.

## Recovery

The administrator-only write path saves progress in the registry value
`HKLM\SOFTWARE\Wada.Prepare.v1`. If interrupted, use `wada prepare --undo`
on native Windows with the virtio controller absent. Undo checks hashes,
published names and service state before removal. Existing packages stay
installed. If ownership is unclear (including interruption between package
publication and recording its assigned name), the agent stops for manual
review. Do not discard the log or force-remove an active driver.

This is a preparation step. Before enabling physical guest boots, qualify
the selected Windows build, signed media, PCI IDs, Secure Boot and actual
virtio-blk boot on disposable installations. Native staging alone cannot
prove that a different machine's boot loader will accept the driver.
