# Wada display transport probe

This standalone program exercises the [display design](../../docs/design/wada-display.md)
with a synthetic grid and a moving white square. It has no input,
Hyprland, disk, VM management or enrollment commands. The two ends use
the same [protocol state machine](../wada-core/src/display.rs).

## Local checks

On Linux run the tests before measuring.

```sh
cargo test -p wada-core --lib display::
cargo test -p wada-display
cargo test --release -p wada-display full_size_reference -- --ignored
cargo run --release -p wada-display -- bench
```

The Unix stream tests compare every reconstructed frame byte for byte
against a separate full raster. They advance the animation by three
ticks per credit and exercise Refresh, hide/show and resize. The larger
test starts once at 1280×720 and once at 1920×1080.

The benchmark uses a separate paced run with the same sender and a CPU
receiver on an AF_UNIX socket pair. It includes the time to reconstruct
the image and return credit. On Windows, `cargo test -p wada-display`
uses a hidden window and the WARP software device to present and read
back the retained D3D11 texture before and after two damage rectangles.

## Hyper-V check on a disposable VM

CI builds a diskless Arch ISO in `display-image`. The `display-hyperv`
job boots it on a disposable Windows runner with a fresh VM ID. The
viewer’s `measure` option starts at 720p, requests 1080p over the same
connection and closes after both phases at both sizes. The host reports
bytes received through successful presentation, including the wait for
the first frame in each mode. The viewer scales the image to its window.

For an interactive check, use an isolated Windows Hyper-V test host and a throwaway Linux guest
with GPU-P off, for example a Linux live ISO in a diskless VM. Never
attach a physical drive or enroll a disk. Use the CI artifacts
`wada-display-Windows` and `wada-display-Linux`, or build with
`cargo build --release --locked -p wada-display` on each OS. Put the
sender in the guest's temporary filesystem.

1. On the host check the VM identity and hardware in Hyper-V Manager.
   In an administrator PowerShell window, register the dedicated service
   only for the test. Leave any existing service untouched.

   ```powershell
   $ErrorActionPreference = 'Stop'
   $vm = Get-VM -Name 'WadaDisplayTest'
   if ($vm.State -ne 'Running') { throw 'Start the disposable guest first' }
   if (Get-VMGpuPartitionAdapter -VMName $vm.Name) { throw 'Use a guest without GPU-P' }
   if (Get-VMHardDiskDrive -VM $vm) { throw 'Use a diskless test VM' }
   $vm.Id
   $services = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices'
   $key = Join-Path $services '57414441-facb-11e6-bd58-64006a7986d3'
   if (Test-Path -LiteralPath $key) { throw 'Service already exists' }
   $created = New-Item -Path $key
   Set-ItemProperty -LiteralPath $created.PSPath -Name ElementName -Value 'Wada display probe'
   ```

2. In a regular Windows terminal start the viewer with the exact VM ID
   printed above. Never use another VM's ID. If host policy denies the
   listener, record the error and stop. Keep the viewer unelevated.

   ```powershell
   $id = Read-Host "Disposable VM ID"
   .\wada-display.exe $id 720
   ```

3. In the guest make sure `hv_sock` is loaded. Run the sender as a
   regular user. It connects to CID 2, port `0x57414441`. Start the
   viewer first. The probe runs one connection per invocation.

   ```sh
   chmod +x ./wada-display
   ./wada-display send
   ```

4. Keep the window visible and unchanged until both measurements print.
   Check that the square leaves no trail. Resize the window and check
   the bars during live sizing. Minimize and restore to force Refresh.
   Close the viewer, then repeat with `1080` and a fresh sender.
   Closing the window tears down the stream and can report EOF on the
   sender. Record the actual mode, fps and MB/s for each phase.
5. After both processes exit, remove only the key created in step 1
   in that same administrator terminal. Discard the disposable VM.

   ```powershell
   if ($created -and (Get-ItemPropertyValue -LiteralPath $created.PSPath -Name ElementName) -eq 'Wada display probe') {
       Remove-Item -LiteralPath $created.PSPath
   }
   ```

Windows filters the peer VM ID before sending Hello. Any process in
that VM can connect first. Treat guest pixels as untrusted. The host
checks all lengths and geometry before uploading anything to the GPU.

## Interpreting results

Each mode starts with 120 full frames, then 120 damage updates, then
continues animating. The sender counts pixel bytes divided by elapsed
seconds and 1,000,000. This excludes headers and includes pacing and
waiting for receipts. The cap is 60 Hz. A low rate during damage updates
is expected. Acknowledge after Present on Windows. An AF_UNIX rate
cannot predict Hyper-V throughput.

## Wire details

The [stream contract](../../docs/design/wada-display.md#proposed-stream-contract)
defines the 16-byte little-endian header. Version 1 fixes the limits.
Payload layouts below use unsigned integers.

| Type | Payload |
|---|---|
| 1 Hello, 2 Ready, 5 Resize, 6 Configured | Width, height and Hz as three u32s. Confirm the exact requested mode. |
| 3 Frame | Sequence and base as u64s, u32 count, then left/top/width/height as four u32s per rectangle, then packed opaque BGRX pixels. |
| 4 Ack, 8 Refresh | Outstanding sequence as u64. |
| 7 Visibility | One byte, 0 or 1. |
| 9–13 | Reserved for input and rejected by this probe. |
| 14 Close | Empty. EOF also ends the stream. |

The viewer sends Resize before returning frame credit. The sender drains
that receipt before confirming a new generation. On minimize the viewer
sends Visibility(false) followed by Refresh for the outstanding frame.
Capture resumes with a full frame after Visibility(true).
