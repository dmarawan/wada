# Preparing a native Windows installation

Use an elevated terminal on x64 Windows 10 (1709 or later) or 11. Extract
[virtio-win](https://github.com/virtio-win/virtio-win-pkg-scripts#downloads)
to a trusted folder. The agent expects the media layout with `viostor` and
`NetKVM`, each containing `w10\amd64` or `w11\amd64` for the installed OS.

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
  the two packages under Windows' signature policy. Staging publishes the
  INF and hardware IDs for Plug and Play. The network device can bind when
  Windows enumerates it. The agent never installs a certificate or changes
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
