# Wada display

**Proposal for review · Windows host, Hyper-V, Omarchy guest**

Keep VMConnect for boot, LUKS and recovery. Once Linux is unlocked, start
a separate Hyprland session that composites on the shared GPU. Wada opens
one ordinary Windows window for that session. Resizing the window changes
the guest output. Keyboard and pointer input go back to Hyprland while
the window has focus. Closing it must leave Linux and its disk running.

## Decisions for the first prototype

| Decision | Reason |
|---|---|
| Run a private Hyprland build with a virtual Aquamarine output and seat | GPU-P exposes `/dev/dxg`. Stock Hyprland still needs a DRM path that this device cannot supply. |
| Render into a persistent texture using surfaceless EGL on Mesa D3D12 | A real GPU can composite the desktop without driving a physical connector. Verify the renderer in the compositor itself. |
| Accept one display connection from the selected VM on Windows | Reuse the disk listener's peer VM ID check. The viewer opens without a pairing prompt. |
| Send changed pixels inline over a dedicated Hyper-V socket | A regular Hyper-V VM lacks WSLg's shared framebuffer infrastructure. Raw pixels give us a lossless reference and measurable costs. |
| Retain the desktop in a D3D11 texture in an unelevated Windows presenter | Damage can update part of the image even when the next swapchain buffer has undefined contents. |
| Follow the client area and monitor rate for one SDR output within a 4K pixel budget | Make bandwidth, latency and memory bounded before adding codecs or monitors. |

```text
Linux guest                                            Windows host
Wayland clients
       ↓
Hyprland → Mesa D3D12 → GPU-P
       ↓ damaged pixels
Aquamarine → bounded sender ─── frames ──────────────→ D3D11 → Wada window
virtual seat + output      ←── input, size, ACK ──────┘
                           AF_VSOCK  ↔  AF_HYPERV

initramfs → kernel NBD     ←── separate disk socket ─→ Wada disk server
```

The [existing VM console](windows-host-hyperv.md#display) remains available.
The owner has reached Hyprland 0.57.2 on `hyperv_drm` with llvmpipe.
The [GPU-P results](hyperv-gpu-p.md#results) establish DKMS builds and
driver package availability. GPU composition, readback speed and end-to-end
latency remain unmeasured.

## First version: stock Hyprland

Before the private Hyprland build exists, `wada-display session` serves a
headless output of the running Hyprland as an ordinary Wayland client. It
copies frames with wlr-screencopy (with damage) and plays input through
the virtual keyboard and virtual pointer protocols. wlr-output-management
gives the output the viewer's exact size at scale 1. This needs no
patched packages. Composition still happens wherever Hyprland renders,
which under Hyper-V is llvmpipe today, so it does not replace the GPU
work below. The protocol, the viewer and the lock-on-disconnect rule are
the same. Known gaps: one keyboard layout group, a shared display service
key that `wada remove` leaves in place, and a viewer that runs with the
same rights as `wada start`.

## Work plan for GPU composition

Ordered so each step can be checked before the next. Steps 1 and 5 need
the owner's PC. The rest builds and tests in CI, with llvmpipe standing in
for the GPU on the same surfaceless EGL path.

1. **GPU partition in the guest.** Done: D3D12, 1080p readback 2.6 ms. Enroll with the GPU, then follow
   [Bring up the guest in layers](hyperv-gpu-p.md#bring-up-the-guest-in-layers).
   Done when `wada-display gpu-probe` prints a D3D12 renderer and its
   1080p readback time. It refuses software renderers.
2. **Aquamarine output buffers.** Done in
   [`aquamarine-shm-allocator.patch`](../../packaging/arch/wada-hyprland/aquamarine-shm-allocator.patch).
   When no backend has a DRM fd and a headless backend is present, the
   swapchains get memfd buffers instead of GBM ones. No new backend is
   needed: the headless backend already makes virtual outputs, and
   `wada-display session` already captures them with wlr-screencopy.
3. **Hyprland renderer without a DRM device.** Done in
   [`hyprland-headless-surfaceless.patch`](../../packaging/arch/wada-hyprland/hyprland-headless-surfaceless.patch).
   Only the headless backend is requested, so `hyperv_drm` in the guest
   never becomes the primary device. With no DRM fd the EGL display is
   made on the surfaceless platform. Output buffers in memory get plain
   GL renderbuffer storage and are never read back, because screencopy
   draws from the monitor's mirror texture. Hyprland already drops
   linux-dmabuf when it has no DRM device, so clients hand over wl_shm
   buffers, and GL clients on d3d12 copy into them as they do under WSLg.
4. **Packaging and CI.** Done in
   [`packaging/arch/wada-hyprland`](../../packaging/arch/wada-hyprland/PKGBUILD).
   It pins Hyprland 0.57.2 and Aquamarine 0.16.0, installs
   `/usr/bin/wada-hyprland` and keeps the patched Aquamarine in
   `/usr/lib/wada-hyprland`, so the system Hyprland is untouched. The
   `wada-hyprland` workflow builds it in an Arch container and runs
   `compositor_round_trip` against it on llvmpipe. In the guest,
   `wada prepare` routes Hyprland's session entry through a script that
   starts `wada-hyprland` as the session when the GPU share is there and
   the Wada window is waiting (see linux-prepare.md). Still to do: rebuild
   it whenever Arch rebuilds `hyprland`.
   Known upstream bug: Hyprland 0.57.2 can crash at exit when a capture
   session is still open, because the IPC socket is freed first.
5. **Owner trial.** The measurements in the review gates below.

Input keeps the virtual keyboard and pointer from `wada-display session`.

### Owner trial findings and the next patch

The first trial on a real GPU share drew the Omarchy session in the Wada
window through `wada-hyprland`. What it showed, as work for the next patch:

1. **Packages that match the guest's Hyprland.** The release build linked
   Arch's newer `libhyprgraphics.so.7`; Omarchy's own repositories were
   still on `.so.6`, so `wada-hyprland` did not start. A build against
   Omarchy's repositories (`pkgs.omarchy.org` and its pinned Arch mirror)
   loaded. Build both flavours in release, or ship the Hypr libraries next
   to the patched Aquamarine, and rebuild when either side moves.
2. **Session files without a native boot.** `wada prepare` refuses inside
   the VM, so a guest that is only ever updated from the VM never gets the
   session entry. Shipping the entry and its script in the `wada` package
   (owned and removed by pacman) would end that, and would let the
   profile.d script that exports d3d12 for the whole session go.
3. **Refresh and lag.** The original stream was capped at 60 Hz and 1920×1080 by the
   first-prototype decision, and it felt behind. Measure frame age end to
   end first, then follow the host monitor's rate and size.
4. **Resize and maximize.** Maximizing must send Resize and have the guest
   output follow (`hyprctl output` mode change), not stretch or close.
5. **Windows-key shortcuts.** Super and other combinations go to Windows.
   While the Wada window has focus, capture them as Remote Desktop does,
   with a visible escape shortcut. This needs a narrow exception to "never
   use global input hooks" above: a low-level keyboard hook installed only
   while the window has focus and removed on focus loss.
6. **No VM console for the disk password.** The LUKS prompt still needs
   VMConnect. Ask for it in the Wada window and answer the initramfs
   password agent over the Hyper-V socket, so the Wada window is the only
   window the person sees.
7. **Launch through start-hyprland.** Hyprland warns when started without
   its launcher; start `wada-hyprland` through it.
8. **One session at a time.** A second `wada start` while one runs failed
   on the socket instead of saying a session is running.

## What carries over from hyprland-wsl

The [source review](hyperv-gpu-p.md#what-the-wsl-implementation-changes)
covers [hyprland-wsl at b7fa494](https://github.com/Arman4464/hyprland-wsl/tree/b7fa4949eafebd1f68ce9ab98f3b59051c63abcd).
Its two Aquamarine patches provide CPU-accessible buffers, virtual outputs
and synthetic input. Five Hyprland patches cover DRM-free rendering,
backend selection, cursors, capture and absolute pointer coordinates.
Its WDP v2 protocol supports inline rectangles, frame acknowledgements
and a WSLg-specific section transport. The related [Womarchy viewer](https://github.com/sytelus/womarchy/blob/967bfb7b779662370a7a00de8216dda877179eae/windows/omarchy/src/viewer.rs)
shows how to present a retained image with D3D11.

Use those ideas with a smaller Wada protocol. Leave out DAX, WSLENV,
the bundled viewer and the WSL-specific Mesa workaround. The read-only
WADAGPU disk carries matching driver libraries. It must never carry live
frames or input. Sunshine with NVENC is a useful
comparison for streaming a CPU-composited desktop, but does not establish
that Hyprland itself used GPU-P.

**Before porting anything**, resolve provenance. The fork names
BSD-3-Clause and MIT in its README and has no standalone license file
at the reviewed commit. [Womarchy's license](https://github.com/sytelus/womarchy/blob/967bfb7b779662370a7a00de8216dda877179eae/LICENSE)
distinguishes the BSD-3-Clause compositor patches from its MIT code.
Verify each file and modification, keep the required notices and obtain
permission for anything unclear or implement it independently. The fork
targets Hyprland 0.56.2 and Aquamarine 0.15.1. Pin a compatible set for
0.57.2 and test the owner's Lua configuration before packaging.

## Starting and leaving a session

1. Start the VM as today. Keep the process that owns the volume locks and
   serves NBD alive independently of the viewer. VMConnect handles early
   boot, disk unlock and native Linux login. No display code runs in the
   initramfs. Never forward the LUKS prompt through the display protocol.
2. From a logged-in guest console, explicitly choose the Wada session.
   For the prototype, leave the stock graphical session first. Run the
   launcher as the desktop user. Require a Hyper-V guest, GPU-P device
   access and the expected read-only WADAGPU mount at `/usr/lib/wsl`.
   Wait at most ten seconds for the mount. Check the [matching libraries
   and Mesa drivers](hyperv-gpu-p.md#bring-up-the-guest-in-layers).
3. Scope the D3D12 adapter selection and library paths to the session.
   Create a surfaceless EGL context, render and read back a known image,
   and report the GL vendor, renderer and adapter. Refuse software fallback
   in this mode. Repeat the renderer check in Hyprland after startup.
   A successful CUDA or NVENC probe alone says nothing about composition.
4. Start the compositor with a private Wayland socket, one virtual output
   named `WADA-1` and one virtual seat. Open the Wada window on Windows.
   The guest launcher connects automatically when the viewer is ready.
   Use a session-local output override if the Lua config
   names a physical monitor. Leave native packages, login defaults,
   plugins and configuration files intact. Any later prepare integration
   must be opt-in, previewed, journaled and undoable.
5. On setup failure return to the console with a specific diagnostic and
   the option to start stock Hyprland. VMConnect can show the console,
   but it cannot mirror the virtual output. Keep a way to switch to a
   recovery VT and end only the Wada session. Verify this on Omarchy
   before offering automatic launch.

## Connection and trust boundary

**Anything in the guest VM is trusted as much as the guest OS itself.**
As with [mode B disk access](windows-host-hyperv.md), Hyper-V identifies
the VM. It cannot tell Wada which Linux user or process opened the socket.
Another process in that VM could connect first, supply the image and
receive input sent to the focused window. This design accepts that risk.
It assumes one trusted guest OS per VM and uses no pairing code or TLS.

1. When the Windows session owner opens the viewer, the host controller
   selects the running VM ID from its Wada enrollment. Bind a dedicated
   `AF_HYPERV` / `HV_PROTOCOL_RAW` listener with `HV_GUID_WILDCARD`.
   Use the [existing listener's peer check](../../crates/wada-core/src/host/windows/hvsock.rs)
   on **every** accept, including reconnects. Compare the `VmId` supplied
   by Hyper-V with the selected VM ID before reading or sending any
   protocol bytes. Close other connections immediately. Never accept an
   identity asserted in a guest message.
2. The guest launcher connects over `AF_VSOCK` to host CID 2 using
   `hv_sock`. Reserve display port `0x57414441` and service GUID
   `57414441-facb-11e6-bd58-64006a7986d3` for the prototype. Follow
   [Microsoft's registration guidance](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/make-integration-service)
   with an unbraced GUID key. Check for collisions with NBD and other
   services before enabling display. Refuse conflicts and remove only
   Wada's own registration when the last dependent enrollment goes away.
   Keep the disk listener, stream and lifetime independent.
3. Allow one viewer and one active display stream. A second click brings
   the existing window forward. Reject additional streams without
   displacing the first. Pass only the checked display stream to the
   unelevated viewer in the owner's Windows session. The viewer never
   receives disk handles or an elevated token.

**All guest data is untrusted on Windows.** Check the type, direction,
state, sizes and bounds of every message before acting on it. Treat
pixels strictly as data. Never execute guest-supplied content or use it
to open a host path. The channel has no clipboard, file transfer, audio
or host commands. Only the local window can enable input by gaining focus.

## From a client commit to a Windows frame

The guest launcher owns the socket. It hands validated input and frame
credit to the backend over a private local channel. The backend lends
it a bounded CPU buffer for each frame, with
explicit release after the sender finishes copying. The guest can keep
one session running across viewer restarts without granting a new viewer
access to the Wayland socket.

**Render.** Aquamarine advertises only formats the backend can allocate.
Start with Wayland shared-memory clients and a persistent full-output GL
framebuffer. Disable direct scanout, hardware cursors and unsupported
dma-buf import or export. Check native Wayland, Xwayland, the terminal,
panel, lock screen and effects individually. A GPU compositor can still
have clients that fall back to software. Report those separately.

**Read back.** Keep GL work on the rendering thread. Accumulate output
damage since the last captured frame, including both old and new bounds of
moving windows and the software cursor. Include shadows and blur expansion.
Clip and merge rectangles. If damage history is uncertain, redraw the whole
output. Read only the final composited pixels with `glReadPixels`, converting
GL origin, channel order and row padding once. Initialize the unused byte
to 255. Never transmit padding or uninitialized texture contents.

**Send.** Give a worker an immutable packed frame. Never wait on the
socket or the presenter in the compositor loop. Start with one outstanding
frame and one pending damage region. While waiting for an acknowledgement,
union new damage and skip intermediate readbacks. Keep dispatching Wayland
and input events. When credit returns, capture the latest pixels covering
that union. For example, if a pointer moves A → B → C during a stall,
the next update must erase A as well as draw C. Never discard a delta that
a later frame needs as its base.

**Present.** Validate the entire frame before updating the retained
`DXGI_FORMAT_B8G8R8A8_UNORM` texture with [UpdateSubresource](https://learn.microsoft.com/en-us/windows/win32/api/d3d11/nf-d3d11-id3d11devicecontext-updatesubresource).
Draw that texture into the current [flip-model swapchain](https://learn.microsoft.com/en-us/windows/win32/direct3ddxgi/for-best-performance--use-dxgi-flip-model)
buffer, scaling uniformly and clearing any bars. Present at vertical sync.
Acknowledge once the upload is consumed and presentation succeeds. This
measures acceptance by the presenter. Physical scanout occurs later.
A lost D3D device invalidates the retained image. Recreate it and require
a fresh full frame before displaying anything.

### Proposed stream contract

One full-duplex stream per session. Use explicit little-endian fields and
exact reads and writes. A 16-byte header carries version (u16), type (u16),
payload length in bytes (u32) and output generation (u64). Version 1 starts with Hello unless the viewer
requests timing before Hello. Reject unknown types, wrong directions, invalid
state transitions and oversized lengths before allocating. Close only
the display connection on malformed input or a truncated message.

| Message | Direction | Rule |
|---|---|---|
| Clock / ClockReply | Windows → Linux / Linux → Windows | Optional types 15 and 16 at generation zero before Hello. One empty request at a time, up to eight. Each reply carries guest monotonic nanoseconds (u64). |
| Hello / Ready | Windows → Linux / Linux → Windows | After the peer VM ID check, Hello uses generation 0. Ready confirms version, dimensions, refresh and limits at generation 1. |
| Frame | Linux → Windows | On calibrated connections only, prefix guest capture time (u64 nanoseconds). Then sequence and base sequence (u64 each), rectangle count (u32), rectangle list, then tightly packed pixel rows in list order. |
| Ack | Windows → Linux | Return the outstanding sequence in its generation exactly once. No speculative credit. |
| Resize / Configured | Windows → Linux / Linux → Windows | Request a size. Guest confirms the accepted size and increments generation after the previous frame drains. |
| Visibility / Refresh | Windows → Linux | Suspend capture when hidden. Refresh invalidates the base and requests a full image. |
| Focus / Key / Pointer / Button / Wheel | Windows → Linux | Process in stream order, only for the active output and focused seat. |
| Close | Either | End presentation, release input and invalidate frame history. EOF has the same effect. |

- Allow 320–8192 pixels wide and 200–8192 high at 1–240 Hz,
  with at most 8,294,400 pixels total. Each rectangle
  has four u32 fields for left, top, width and height in output pixels.
  Use top-left origin, nonempty, disjoint, in-bounds rectangles and opaque
  BGRX8 in SDR. Limit the count to 64. Fall back to a full frame when
  fragmentation exceeds the limit. An idle output sends no frames.
- Cap control payloads at 256 bytes and frame payloads at
  20 + 64 × 16 + 3840 × 2160 × 4 = **33,178,644 bytes**. Check all additions,
  products, bounds, exact byte counts and sequence increments before use.
  Bound queues and rates independently of message size. Coalesce motion
  and resize requests. On input queue exhaustion release the seat and
  disconnect. Never silently lose a key-up.
- Start each generation at sequence 1 with base 0 and a single full-screen
  rectangle. Deltas must name the last acknowledged sequence. For a lost
  base, discard the valid but unusable delta and send Refresh in place of
  Ack. Refresh names and retires that outstanding sequence. Resume with
  a full frame at the next sequence and base 0. Never patch a stale image.
  If the viewer loses its texture while idle, reconnect for a new base.
- Drain and acknowledge a valid in-flight frame normally before changing
  size. A Resize sent while the guest holds credit can cross exactly one
  frame. The viewer accepts and acknowledges it. Allow one resize
  transaction at a time. Suppress input from the request until the new
  full image arrives. Hide only while a frame is outstanding, so hiding
  never crosses a frame. If hidden, send Visibility
  first, discard any outstanding image with Refresh and defer capture
  until visible. Always resume with a full image. A five-second stall on
  a partial message or outstanding frame ends the connection. Idle
  sessions have no frame deadline. Keep control reads independent of
  blocked pixel writes.

### Measuring frame age

`measure` and the opt-in viewer environment variable `WADA_FRAME_AGE=1`
need matching guest and viewer builds. Ordinary connections keep the
original layout. For a calibrated stream only, add exactly eight bytes
to the frame payload limit above for the mandatory capture timestamp.
Estimate the clock offset from the midpoint of the
shortest of eight round trips. Half that round trip bounds initial offset
error assuming stable clocks. Reconnect for fresh calibration after sleep
or before a new trial. Drift can accumulate over long sessions.

Measure from the start of synthetic capture or receipt of screencopy
Ready (before packing, excluding compositor readback) to the return of
Windows Present. Report p50 and p95 per 120 presented frames. Discard
partial batches on mode changes. This excludes panel scanout and cannot
measure input-to-photon delay. The Linux bench ends at CPU reconstruction.
Guest times affect only the diagnostic output.

## Input, resize and disconnect

The viewer queries the monitor with the largest window overlap and
samples its current integer refresh rate twice per second. Use 60 Hz
if Windows reports an unspecified rate. Scale oversized client areas
proportionally into the pixel budget. Keep one frame in flight. The
requested refresh sets a pacing target, never a promise of delivered fps.
The [diskless baseline](https://github.com/dmarawan/wada/actions/runs/50504840864/job/155836611382)
already measured 64.61 ms median age for full 1080p frames versus
15.80 ms for damage updates. Watch full-frame throughput on real sessions.
Use matching guest and viewer builds for modes beyond the original cap.

Use Windows client-area physical pixels with per-monitor DPI awareness.
Debounce live resize, retain the last confirmed geometry while stretching
the old image, and switch input coordinates only when the new full frame
is visible. Ignore clicks in the bars. Subtract the content origin, divide
by the displayed content dimensions, then scale and clamp into the guest
pixel range. In a 1600×1000 window a 1280×720 output occupies 1600×900
with 50-pixel top and bottom bars. The center maps to (640, 360).

Forward input only while the Wada window has focus. Windows consumes
Super and task switching before ordinary window dispatch. The sole
exception to the ban on global input hooks is a Windows
[`WH_KEYBOARD_LL`](https://learn.microsoft.com/windows/win32/winmsg/lowlevelkeyboardproc)
hook on the viewer UI thread while the connected viewer has keyboard
focus. Check foreground, focus, visibility and session permission again
before reading each event. Suppress only left/right Super, Alt+Tab,
Alt+Esc and Ctrl+Esc and their matching releases. Other keys use normal
window messages. Pass injected events down the hook chain. Never log
keys or perform network I/O in the callback. Windows secure attention
and Alt+F4 stay local.

The title advertises **F12** to release the keyboard and minimize.
Unhook on escape, focus loss, disconnect and exit. The guest releases
held keys through the existing focus and disconnect paths. A hook
failure must never expand capture to another window.

Map physical key transitions, including extended scan codes, through
a tested Windows-to-evdev map. Let the guest keyboard layout and repeat
logic interpret them. Forward absolute motion, buttons and wheel events
to the virtual seat. Draw the cursor once in the guest and hide the host
cursor only over focused content. Reserve a visible host escape shortcut
to release capture. Keep Windows secure shortcuts local. Never inject
input into the host or into other guest seats.

On focus loss, minimize, host lock, generation change or disconnect,
release held keys and buttons, cancel capture and clear pending motion.
On redisplay or reconnect, require explicit focus before accepting input.
Treat a Windows session lock as a disconnect. Blank retained pixels and
discard queued frames on lock and disconnect. Lock the guest session on
disconnect and require a new VM ID check and a full frame
of the lock screen before resuming. If locking cannot be confirmed, keep
the viewer blank and require recovery at the guest console. A reconnect
must never replay pre-lock pixels. Require a working guest locker before
starting the interactive prototype.

A closed viewer leaves the compositor alive with capture suspended.
Close the display listener with the window. The guest launcher retries
with capped backoff while its session exists. Reopening the window
restarts the listener and shows the guest lock screen once connected.
On logout, VM restart or stop, discard all display state and resolve
the current enrollment and VM ID again before accepting a new session.
If the compositor exits, close the viewer and return to the console.
Only Wada's VM lifecycle may release disk locks or detach drives.

## Performance budget and review gates

| Changed area at 60 Hz | Bytes per frame | Pixel traffic before framing |
|---|---:|---:|
| 1280×720, full | 3,686,400 | 221 MB/s |
| 1920×1080, full | 8,294,400 | 498 MB/s |
| 1920×1080, 10% | 829,440 | 50 MB/s |

These are calculated bandwidth requirements. With one frame in
flight, a 60 Hz target leaves about 16.7 ms for rendering, readback,
transport, upload, presentation and acknowledgement together. A single
synchronous readback can stall the compositor. Measure the cost before
adding a second in-flight frame, asynchronous pixel buffers or a codec.

1. **Transport and viewer.** Use a synthetic color grid and moving square
   over a local stream, then a disposable Hyper-V guest. Check service
   permissions and throughput with GPU-P disabled. Verify that opening
   and reopening the viewer requires no pairing step.
   Verify corners, channels, stride, cursor trails, resize and recovery
   against a full-frame reference after every accepted delta.
2. **Failure tests.** Fragment and truncate messages at every field.
   Exercise bad lengths, coordinate overflow, unknown generations,
   duplicate acknowledgements, slow readers and viewer crashes mid-drag.
   Try a different VM before the first connection and on reconnect.
   Verify it receives no Hello or input. A second stream from the right
   VM must leave the first undisturbed. Assert bounded memory, no input
   while unfocused, no stuck keys and no stale frame after lock.
   Run a parallel NBD workload on a throwaway image and prove display
   failures cannot stop disk service or release locks. Check disk latency
   under video traffic as well.
3. **Guest port.** First prove surfaceless D3D12 with a test scene. Then
   boot the private compositor on a disposable guest with the pinned
   Omarchy stack. Verify the renderer, Lua startup, fractional DPI,
   common clients, lock and recovery. Reboot without display mode and
   verify the stock session and package files are unchanged.
4. **Owner hardware trial.** Compare VMConnect with llvmpipe and Wada
   display at matched sizes. Record idle, typing, window
   drags, terminal scrolling and full-screen video at 720p and 1080p.
   Report damage fraction, bytes/s, CPU and GPU load, presented fps,
   dropped updates and p50/p95 frame and input latency. Use local clocks
   for stage durations and a high-speed camera for input-to-photon delay.
   Do not subtract unsynchronized host and guest timestamps.

Start with 720p interactive use. Target zero idle pixel traffic, bounded
queues and p95 input-to-photon below 50 ms during typing and dragging.
Treat 1080p60 as an experiment. If readback dominates, test asynchronous
staging. If transport dominates, compare lossless rectangle compression
and hardware encoding for sustained motion, including conversion and
decode costs and text quality. Keep raw frames as the correctness oracle.
Record results in the [GPU-P notes](hyperv-gpu-p.md#results) before
choosing a default.
