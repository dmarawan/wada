# Research: Linux guest with a GPU partition on Hyper-V

VMware Workstation has no GPU passthrough ([graphics](windows-host-vmware.md#graphics)).
On a Windows host with a single GPU, Hyper-V GPU partitioning (GPU-P) is
the only way to give a Linux guest the real GPU. This spike measures what
it gives before anything is designed around it.

## What is known before measuring

- The guest needs `dxgkrnl`, which is not in the mainline kernel (a v4
  series was posted in March 2026), built as an unsigned DKMS module
  ([staralt/dxgkrnl-dkms](https://github.com/staralt/dxgkrnl-dkms), Ubuntu
  22.04 to 26.04), plus the Windows driver's Linux user-mode files and
  Microsoft's D3D12 libraries copied from the host, matching its driver.
- Mesa reaches the GPU through its `d3d12` driver: OpenGL on Direct3D 12.
  There is no DRM device or GBM, so a compositor that needs them, such as
  Hyprland, cannot use the GPU for the desktop itself.
- The picture reaches the screen through Hyper-V's synthetic video or a
  Remote Desktop session, not through the GPU.
- Hyper-V attaches only whole physical disks that Windows has offline, so
  partition-level sharing as with [VMware](windows-host-vmware.md) is not
  possible with it. Hyper-V needs Windows Pro, Enterprise or Education.

## The spike

`scripts/spike-hyperv-gpu-p.ps1`, run as administrator on the person's
machine, builds a throwaway Generation 2 VM on new VHDX files (no physical
disk), adds a GPU partition with the GPU's own maximum and optimal values,
and attaches a FAT32 transfer disk holding the NVIDIA driver-store folder,
the WSL GPU libraries and the guest script. In the guest (Ubuntu 24.04),
`guest.sh install` copies those to `/usr/lib/wsl`, builds `dxgkrnl` after
asking, and sets up an xrdp LXQt session that renders with `d3d12`;
`guest.sh bench` records `/dev/dxg`, `nvidia-smi`, the OpenGL and Vulkan
renderers, and glmark2 off screen (rendering alone) and on screen
(rendering plus display) against llvmpipe. `-Remove` deletes the VM and its
folder.

## Results

To fill in from `~/wada-gpu-results.txt`, next to `glmark2 --off-screen`
on native Omarchy on the same PC.

| Measure | Native Omarchy | GPU-P guest, D3D12 | GPU-P guest, llvmpipe |
|---|---|---|---|
| OpenGL renderer | | | |
| glmark2 off screen | | | |
| glmark2 on screen | | | |
| Desktop feel over RDP | | | |
