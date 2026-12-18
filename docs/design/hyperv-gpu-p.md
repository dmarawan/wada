# GPU sharing in a Hyper-V guest

Keep the working Hyper-V console for unlock and recovery. Test accelerated
applications and video encoding independently, then prototype a separate
Hyprland session with a Windows presenter. A partitionable GPU is only the
first prerequisite. The synthetic display still scans out through
`hyperv_drm`. The `dxgkrnl` module gives applications `/dev/dxg` for DirectX
and compute, but supplies no DRM render node for stock Aquamarine.

## Results

The owner booted Omarchy on the shared disk through Wada, unlocked LUKS and
reached Hyprland 0.57.2 with Lua configuration. The Windows host reports 32
partitions for the GTX 1650. That count says nothing about guest throughput.
Only the CPU desktop has been observed on this PC.

| Measure | Native Omarchy | GPU-P guest, D3D12 | Guest, llvmpipe |
|---|---|---|---|
| Desktop | Hyprland 0.57.2 | Custom backend needed for composition | Desktop reached through VMConnect |
| Display | Not recorded | Presenter untested | Virtual-1 at 1024×768 by default, modes up to 1920×1080 at 60 Hz |
| OpenGL renderer | Not recorded | Check for D3D12 and the NVIDIA adapter | llvmpipe |
| glmark2 off screen | Unmeasured | Unmeasured | Unmeasured |
| glmark2 on screen | Unmeasured | Unmeasured | Unmeasured |
| H.264 / HEVC via VA-API or NVENC | Unmeasured | Unmeasured | Independent of desktop renderer |
| Desktop feel over RDP | N/A | Unmeasured | Unmeasured |

Record both `glmark2 --off-screen` and `glmark2` at the same window size and
refresh rate, with the renderer string, kernel, Mesa and Windows driver
versions. Compare identical scenes on the same PC. Separate GPU render time
from readback, transport and presentation. For the presenter measure frame
time percentiles, CPU use, bytes transferred and input latency while idle,
scrolling and playing full-screen video. Keep third-party numbers out of
this table.

### Kernel and package checks

[Arch CI](https://github.com/dmarawan/wada/actions/runs/50386091465/job/155451440242)
built dxgkrnl and verified the module name and kernel release with
`modinfo` on all three kernels. It did not load the module.

| Kernel | Release tested | DKMS and vermagic |
|---|---|---|
| linux-omarchy | 7.3.8-4-omarchy | Passed |
| linux | 7.3.9-arch1-1 | Passed |
| linux-lts | 6.18.68-2-lts | Passed |

The stock Arch build previously failed in `dxgmodule.c` because the
headers lacked Microsoft's two GPU-P VMBus IDs. The existing
[compatibility patch](../../packaging/arch/dxgkrnl-dkms/vmbus-ids.patch)
covers that issue on 7.3 and LTS. No additional 7.3 change was needed
with the pinned WSL driver. Install the matching headers for each kernel.

## Bring up the guest in layers

1. **Driver.** Use the [Arch DKMS package](../../packaging/arch/dxgkrnl-dkms/README.md)
   with the headers matching the kernel that actually booted. Check
   `dkms status`, `modinfo -k "$(uname -r)" dxgkrnl`, and the kernel log.
   A successful build does not prove that Secure Boot allows the module,
   that Windows assigned a GPU partition, or that VMBus bound the device.
   Check read/write access to `/dev/dxg` as the session user. Prefer a
   device-specific rule with group `render` and mode 0660 or seat ACLs.
   Do not loosen permissions on all graphics devices.
2. **Windows libraries.** [Wada's transfer step](../../crates/wada-core/src/host/hyperv/wada-hyperv.ps1)
   stages the host's WSL libraries under `lib/`, its matching driver-store
   directory under `drivers/<inf-folder>/` and the adapter and directory
   name in `wada-host.txt`. Check `findmnt /usr/lib/wsl` for the read-only
   WADAGPU FAT32 mount. Check for `libdxcore.so`, `libd3d12.so` and
   `libd3d12core.so` in `/usr/lib/wsl/lib`. Keep the vendor user-mode
   driver in its original directory. Refresh the transfer disk after a
   Windows driver update. Never replace the native NVIDIA stack.
3. **Library discovery.** FAT cannot hold WSL's symlinks. Adding the library
   directory to the search path works only for names actually present.
   For missing SONAMEs, resolve the single matching host driver version,
   verify its ELF identity and create aliases in a private runtime directory
   on Linux. In particular check `libcuda.so.1`, `libnvidia-ml.so.1` and
   `libnvidia-encode.so.1`. Refuse ambiguous versions. Keep the directory
   process-local and never run a global `ldconfig` on this dual-boot OS.
4. **Mesa.** Arch's `extra/mesa` 1:26.3.2-1 listed both drivers under
   `/usr/lib/dri` in the same CI run. Check the installed version with
   `pacman -Ql mesa`. To check the repositories use `pacman -F d3d12_dri.so d3d12_drv_video.so` with
   an up-to-date file database. Check the GL driver and VA driver separately.
   If missing, build a matching Mesa stack in an isolated prefix with
   DirectX-Headers, the d3d12 Gallium driver, EGL, the VA frontend,
   `-Dgallium-d3d12-video=enabled` and the `h264enc` and `h265enc` video
   codecs where permitted. Keep the Mesa loader, Gallium libraries and LLVM
   ABI together. See [Mesa build options](https://github.com/chaotic-cx/mesa-mirror/blob/463e59ebbbd8ac6721a284c682e244865fc5c905/meson.build)
   and the [D3D12 driver documentation](https://docs.mesa3d.org/drivers/d3d12.html).

### Probe each API as the guest user

Use `mesa-utils`, `libva-utils` and an FFmpeg build with the desired
encoders. Run these checks in a disposable shell after the mount and device
checks above. Adjust the loader paths for a private Mesa build. Check
`eglinfo` for a hardware renderer on the surfaceless platform and `glxinfo`
separately for Xwayland clients. A working application does not establish
which GPU composited its window.

```sh
export LD_LIBRARY_PATH="/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GALLIUM_DRIVER=d3d12 MESA_D3D12_DEFAULT_ADAPTER_NAME=NVIDIA
unset LIBGL_ALWAYS_SOFTWARE
eglinfo -B
glxinfo -B
/usr/lib/wsl/lib/nvidia-smi
```

**VA-API.** `LIBVA_DRIVER_NAME=d3d12` selects the video frontend.
`LIBVA_DRIVERS_PATH` must contain `d3d12_drv_video.so` if installed outside
the default directory. The DRM display still needs a real DRM file
descriptor. Never pass `/dev/dxg` as the VA device. Check for a render node
whose `/sys/class/drm/renderD*/device/driver` resolves to vgem. Omarchy's
[kernel configuration](https://github.com/omacom/omarchy-pkgs/blob/346a83195aa5b1ffaaf17f13844b477d13710f40/pkgbuilds/linux-omarchy/config.x86_64)
includes vgem as a module. Mesa's [VA frontend](https://github.com/chaotic-cx/mesa-mirror/blob/463e59ebbbd8ac6721a284c682e244865fc5c905/src/gallium/frontends/va/context.c)
has a [vgem path](https://github.com/chaotic-cx/mesa-mirror/blob/463e59ebbbd8ac6721a284c682e244865fc5c905/src/gallium/auxiliary/vl/vl_winsys_dri_vgem.c)
when built with DRISW KMS. That provides a candidate display handle.
Verify it on this guest before enabling it. Do not assume a fixed node
number or assume that the Hyper-V display alone supplies one.

```sh
# Set VA_NODE to the verified vgem render node for this boot.
export LIBVA_DRIVER_NAME=d3d12
vainfo --display drm --device "${VA_NODE:?select a verified render node}"
for codec in h264_vaapi hevc_vaapi; do
    ffmpeg -v error -vaapi_device "$VA_NODE" -f lavfi -i testsrc2=size=1280x720:rate=30 \
        -frames:v 60 -vf 'format=nv12,hwupload' -c:v "$codec" -f null - || break
done
```

Look for H.264 and HEVC encode entry points (`EncSlice` or
`EncSliceLP`) and require an actual encode for each. Decode profiles or a
compiled-in encoder list alone are insufficient.

**CUDA and NVENC.** These use NVIDIA's WSL libraries directly. NVENC does
not require a working VA display. Check CUDA with a small computation
such as the CUDA samples' vector addition. `nvidia-smi` alone checks NVML.
Use the matching `libcuda.so.1` and `libnvidia-encode.so.1`, and confirm
the Windows driver supports the FFmpeg build's NVENC API version. Neither
a native Linux NVIDIA kernel module in the guest nor an AV1 encoder is a
prerequisite for these tests. See [NVIDIA's CUDA on WSL guide](https://docs.nvidia.com/cuda/wsl-user-guide/index.html)
and [video codec support matrix](https://developer.nvidia.com/video-encode-and-decode-gpu-support-matrix-new).

```sh
for codec in h264_nvenc hevc_nvenc; do
    ffmpeg -v error -f lavfi -i testsrc2=size=1280x720:rate=30 \
        -frames:v 60 -c:v "$codec" -f null - || break
done
```

### What prepare should change

[Linux prepare](../../crates/wada-cli/src/prepare/linux/hyperv.rs) already
checks for the module, arranges a Hyper-V-only read-only mount on device
arrival, and sets `GALLIUM_DRIVER` and the WSL library path in a login
profile. The login profile can race the mount, affect the whole desktop,
or be skipped by a session manager.

- Report missing headers, DKMS status per bootable kernel, signature
  enforcement, device access and missing host libraries separately.
  Offer a Hyper-V-only load of dxgkrnl and, for VA, vgem. Never change the
  native default kernel or disable Secure Boot.
- Prefer a VM-only application launcher that waits a bounded time for the
  expected mount and checks its identity and contents. Add verified runtime
  aliases as needed. Scope Mesa and VA overrides to tested clients. Keep
  the default desktop on its working path. Avoid globally forcing software
  rendering, D3D12 or NVIDIA libraries. Skip GPU setup on a native boot.
- Make these changes opt-in, preview them, journal every created file and
  permission change, and undo only unchanged Wada-managed state. No copying
  host DLLs onto the native root and no permanent changes to the user's
  Hyprland configuration. These changes are proposed.

## Wada display

The [Wada display proposal](wada-display.md) turns these findings into a
guest session, frame protocol and Windows presenter for ordinary Hyper-V.

### What the WSL implementation changes

Reviewed [Arman4464/hyprland-wsl at b7fa494](https://github.com/Arman4464/hyprland-wsl/tree/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd).
The checked-in recipes pin Hyprland **0.56.2** and Aquamarine **0.15.1**.
The owner's **0.57.2** Lua setup needs a port and fresh tests against its
matching Aquamarine and Hypr libraries. The repository includes Lua config,
a launcher and a Windows executable. It does not contain the viewer's
buildable source. Do not replace Omarchy's compositor packages in place.

1. [Two Aquamarine patches](https://github.com/Arman4464/hyprland-wsl/tree/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd/arch/aquamarine)
   add a shared-memory allocator and a WSL backend with virtual outputs,
   input devices and software cursor handling. The guest listens on
   AF_VSOCK, or AF_UNIX for testing. The viewer connects over AF_HYPERV.
2. [Five Hyprland patches](https://github.com/Arman4464/hyprland-wsl/tree/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd/arch/hyprland)
   implement DRM-free rendering, select the backend via
   `HYPRLAND_BACKEND=wsl`, provide CPU cursors, support capture without
   dma-buf and fix absolute pointer coordinates. The [session script](https://github.com/Arman4464/hyprland-wsl/blob/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd/scripts/hyprland-session.sh)
   selects Mesa D3D12 and passes monitor, socket and token settings.
   Hyprland uses surfaceless EGL, renders into GL framebuffer textures and
   synchronously copies damaged areas to CPU buffers with `glReadPixels`.
   Even with a shared mapping the GPU readback still costs time.
3. The [WDP v2 implementation](https://github.com/Arman4464/hyprland-wsl/blob/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd/arch/aquamarine/0002-backend-wsl-a-remote-viewer-backend.patch)
   exchanges token proofs and monitor descriptions. Frames carry rectangles
   and either inline BGRX pixels or references to WSLg's section-backed
   virtio-fs DAX buffers under `/mnt/wslgshm`. The viewer sends frame
   acknowledgements for pacing, visibility, resize and input events.
   Womarchy's [Windows presenter source](https://github.com/sytelus/womarchy/blob/967bfb7b779662370a7a00de8216dda877179eae/windows/omarchy/src/viewer.rs)
   shows the related D3D11 design with a texture and flip-model swapchain
   per output. The bundled EXE remains unverified.

**License review.** The fork's README says “BSD-3-Clause / MIT” but its
[tree](https://github.com/Arman4464/hyprland-wsl/tree/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd)
has no standalone LICENSE file. Its [credits](https://github.com/Arman4464/hyprland-wsl/blob/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd/CREDITS.md)
point to Womarchy. [Womarchy's LICENSE](https://github.com/sytelus/womarchy/blob/967bfb7b779662370a7a00de8216dda877179eae/LICENSE)
says MIT for its own work, BSD-3-Clause for Aquamarine and Hyprland
patches, MIT for Mesa patches and 0BSD for the referenced Arch recipes.
Trace each file to a licensed revision, preserve notices and disclaimers,
and resolve the fork-specific changes, assets and viewer provenance before
redistribution. No patches, binaries or artwork were imported here.

### Proposed first experiment

Run a parallel build in a VM-only session with one virtual monitor and
the owner's Lua config. Keep VMConnect available for LUKS and recovery.
Test the backend with a local Unix socket first. For Wada, the guest
connects to a dedicated Windows listener that [checks the peer VM ID](wada-display.md#connection-and-trust-boundary)
on every connection. Keep the disk connection and protocol separate.
Use inline frames initially. An ordinary Hyper-V guest has no WSLg DAX
share, and the read-only transfer disk is unsuitable for a live framebuffer.

Bound dimensions, rectangle count, lengths and coordinates before allocating
or copying. Reject overflows, discard stale frames under backpressure,
request a full refresh on reconnect and release input on focus loss. Exclude
clipboard, file transfer and host commands. A 1920×1080×4-byte full frame
at 60 Hz needs about 498 MB/s before framing. Measure damage tracking
before considering compression. Evaluate NVENC or VA-API for sustained full-screen motion
only after proving the price of readback and upload. The WSL fork describes
a separate Mesa upload-heap workaround for WSL 3.0.x. Reproduce the issue
on plain Hyper-V before considering any Mesa fork.

### Alternative for stock Hyprland

[feroult/omarchy-hyperv](https://github.com/feroult/omarchy-hyperv/tree/bdb2c92617965d4b4d933e67f337ea1b3ec15212)
([MIT](https://github.com/feroult/omarchy-hyperv/blob/bdb2c92617965d4b4d933e67f337ea1b3ec15212/LICENSE))
uses an LTS kernel, dxgkrnl, a virtual KMS display, llvmpipe composition
and Sunshine KMS capture with NVENC. Moonlight receives the stream over an
internal virtual switch. Its [driver sync](https://github.com/feroult/omarchy-hyperv/blob/bdb2c92617965d4b4d933e67f337ea1b3ec15212/sync/sync-gpu-drivers.sh)
illustrates the SONAME problem. Its RTX results do not predict GTX 1650
performance. A CPU compositor plus hardware encoder is a useful control.
Avoid adopting the project's global environment, driver copies, kernel
selection and network configuration on the dual-boot installation.

The existing [Ubuntu spike](../../scripts/spike-hyperv-gpu-p.ps1) is a
separate disposable-VM experiment for LXQt, xrdp and glmark2. Its install
step replaces the WSL library directory. Do not run it on the native root.
