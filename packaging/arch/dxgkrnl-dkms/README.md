# dxgkrnl for Arch Linux

The package uses Microsoft's [WSL 6.18.64.2 driver](https://github.com/microsoft/WSL2-Linux-Kernel/tree/3982a2100b5f763d875296f55a21df102a9c7dca/drivers/hv/dxgkrnl)
and the matching `include/uapi/misc/d3dkmthk.h`. The 6.18 tree already uses
the single-argument `eventfd_signal` and holds the mmap write lock when
remapping I/O. This avoids carrying the older WSL backports from Staralt.
The PKGBUILD pins the commit and verifies each input with SHA-256.

Install the headers for your kernel (`linux-headers`, `linux-lts-headers` or
`linux-omarchy-headers`), then run `makepkg -si` here as a regular user. Check `dkms status` and
`modinfo dxgkrnl`. Remove with `pacman -R dxgkrnl-dkms` as root.

CI builds the package in an Arch container and checks the module name and
kernel release with `modinfo` for `linux`, `linux-lts` and `linux-omarchy`. It never loads
the module. A working GPU-P session also requires a Hyper-V guest with a GPU
partition assigned and compatible userspace drivers.

Both linux 7.3.9-arch1-1 and linux-lts 6.18.68-2-lts initially failed in
`dxgmodule.c` because Arch lacks the two GPU-P VMBus channel GUIDs.
`vmbus-ids.patch` supplies only those missing definitions from the
[pinned hyperv.h](https://github.com/microsoft/WSL2-Linux-Kernel/blob/3982a2100b5f763d875296f55a21df102a9c7dca/include/linux/hyperv.h#L1444-L1454).

[CI](https://github.com/dmarawan/wada/actions/runs/50386091465/job/155451440242)
passed for both releases above and 7.3.8-4-omarchy with that patch alone.
The Omarchy check uses the stable x86_64 repository and its signed kernel and
headers as a pair. Install both from the same channel on Omarchy. A stock
Arch header tree with the same upstream version has a different release
string and configuration. See the [GPU-P notes](../../../docs/design/hyperv-gpu-p.md)
for the guest libraries and how to test each API.
