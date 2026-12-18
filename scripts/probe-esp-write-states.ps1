# T49 probe, informational only: which states of a Windows ESP volume let
# another process write the ESP through \\.\PhysicalDriveN, the way VMware
# does, and with which error the others fail. Prompted by a real run where
# the guest's first write to the ESP's boot sector failed with "The device is
# not ready" although VMware had locked and dismounted the volume.
# Every write puts back the bytes it read. Only touches the VHDX it creates.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$source = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class RawProbe {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle h, long distance, out long position, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(SafeFileHandle h, IntPtr buffer, uint count, out uint done, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, IntPtr buffer, uint count, out uint done, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr input, uint inputSize,
        IntPtr output, uint outputSize, out uint returned, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualFree(IntPtr address, UIntPtr size, uint type);

    public const uint Lock = 0x00090018, Dismount = 0x00090020, IsMounted = 0x00090028;
    public const uint Online = 0x0056C008, Offline = 0x0056C00C, IsOffline = 0x00560010;

    // Opens the volume for no data access, which neither mounts it nor needs
    // its lock, and asks whether it is offline.
    public static string Query(string volume) {
        SafeFileHandle h;
        try { h = Open(volume, 0); } catch (Win32Exception e) { return "open " + e.NativeErrorCode; }
        try { int e = Control(h, IsOffline); return e == 0 ? "offline" : "not offline (" + e + ")"; }
        finally { h.Dispose(); }
    }

    // Returns the handle, or throws with the Win32 error.
    public static SafeFileHandle Open(string path, uint access) {
        var h = CreateFileW(path, access, 3, IntPtr.Zero, 3, 0x20000000 | 0x80000000, IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception();
        return h;
    }

    // Reads one sector and writes the same bytes back. Returns "read N" or
    // "write N" for the failing step's Win32 error, or "0".
    public static string Rewrite(string disk, long offset) {
        SafeFileHandle h;
        try { h = Open(disk, 3221225472); } catch (Win32Exception e) { return "open " + e.NativeErrorCode; }
        IntPtr buffer = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 4);
        try {
            long position;
            uint done;
            if (!SetFilePointerEx(h, offset, out position, 0)) return "seek " + Marshal.GetLastWin32Error();
            if (!ReadFile(h, buffer, 512, out done, IntPtr.Zero)) return "read " + Marshal.GetLastWin32Error();
            if (!SetFilePointerEx(h, offset, out position, 0)) return "seek " + Marshal.GetLastWin32Error();
            if (!WriteFile(h, buffer, 512, out done, IntPtr.Zero)) return "write " + Marshal.GetLastWin32Error();
            return "0";
        } finally {
            VirtualFree(buffer, UIntPtr.Zero, 0x8000);
            h.Dispose();
        }
    }

    public static int Control(SafeFileHandle h, uint code) {
        uint returned;
        return DeviceIoControl(h, code, IntPtr.Zero, 0, IntPtr.Zero, 0, out returned, IntPtr.Zero)
            ? 0 : Marshal.GetLastWin32Error();
    }
}
'@
Add-Type -TypeDefinition $source

$work = Join-Path $env:RUNNER_TEMP 'wada-esp-probe'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$vhdx = Join-Path $work 'esp.vhdx'
if (Test-Path $vhdx) { throw "refusing to reuse $vhdx" }
$script = Join-Path $work 'create.txt'
Set-Content -Path $script -Encoding ascii -Value @"
create vdisk file="$vhdx" maximum=400 type=expandable
select vdisk file="$vhdx"
attach vdisk
convert gpt
select partition 1
delete partition override
create partition primary size=100
format fs=ntfs quick label=WADA-D
assign
create partition efi size=100
format fs=fat32 quick label=PROBE-ESP
"@
diskpart /s $script | Out-Host
if ($LASTEXITCODE -ne 0) { throw "diskpart create failed with $LASTEXITCODE" }

try {
    $disk = Get-Disk | Where-Object { $_.Location -eq $vhdx }
    if (@($disk).Count -ne 1 -or $disk.IsBoot -or $disk.IsSystem) { throw "could not find the VHDX alone" }
    $drive = "\\.\PhysicalDrive$($disk.Number)"
    $esp = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' }
    $volume = @($esp.AccessPaths | Where-Object { $_ -like '\\?\Volume*' })[0].TrimEnd('\')
    $boot = $esp.Offset
    $middle = $esp.Offset + [math]::Floor($esp.Size / 2 / 4096) * 4096
    "ESP at $boot, volume $volume"

    # Another process, like vmware-vmx, rewrites the ESP's boot sector and a
    # sector in its middle.
    function Probe([string]$state) {
        $r = Start-Job -ScriptBlock {
            param($src, $d, $a, $b)
            Add-Type -TypeDefinition $src
            "boot sector: $([RawProbe]::Rewrite($d, $a)), middle: $([RawProbe]::Rewrite($d, $b))"
        } -ArgumentList $source, $drive, $boot, $middle | Wait-Job | Receive-Job
        "{0,-58} {1}, volume {2}" -f $state, $r, [RawProbe]::Query($volume)
    }
    function Mounted {
        $h = [RawProbe]::Open($volume, 0)
        try { if ([RawProbe]::Control($h, [RawProbe]::IsMounted) -eq 0) { 'mounted' } else { 'not mounted' } } finally { $h.Dispose() }
    }

    Probe 'untouched'
    $null = Get-Volume -UniqueId "$volume\"
    Probe "after Get-Volume ($(Mounted))"

    $lock = [RawProbe]::Open($volume, 3221225472)
    "lock: $([RawProbe]::Control($lock, [RawProbe]::Lock)), dismount: $([RawProbe]::Control($lock, [RawProbe]::Dismount))"
    Probe 'locked and dismounted, lock held'
    $lock.Dispose()
    Probe 'lock released, nothing touched the volume'
    Start-Sleep -Seconds 15
    Probe 'lock released, 15 s later'
    $h = [RawProbe]::Open($volume, 2147483648); $h.Dispose()
    Probe "lock released, volume opened again ($(Mounted))"

    $lock = [RawProbe]::Open($volume, 3221225472)
    "lock: $([RawProbe]::Control($lock, [RawProbe]::Lock)), dismount: $([RawProbe]::Control($lock, [RawProbe]::Dismount)), offline: $([RawProbe]::Control($lock, [RawProbe]::Offline))"
    $lock.Dispose()
    Probe 'offline, lock released'
    try {
        $h = [RawProbe]::Open($volume, 3221225472)
        "opening the offline volume: 0, lock: $([RawProbe]::Control($h, [RawProbe]::Lock)), dismount: $([RawProbe]::Control($h, [RawProbe]::Dismount))"
        Probe 'offline, locked and dismounted again, lock held'
        "online: $([RawProbe]::Control($h, [RawProbe]::Online))"
        Probe 'brought online by the lock holder, lock still held'
        $h.Dispose()
    } catch {
        "opening the offline volume: $($_.Exception.Message)"
    }
    Probe "back online ($(Mounted))"
} finally {
    Set-Content -Path $script -Encoding ascii -Value "select vdisk file=`"$vhdx`"`ndetach vdisk"
    diskpart /s $script | Out-Host
}
