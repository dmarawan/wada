# T48: what Windows itself enforces on a disk shared with a Linux guest.
# Builds a throwaway VHDX laid out like a real dual-boot data disk: two NTFS
# data volumes with drive letters, a Linux ESP and an unformatted Linux
# partition. Then, through \\.\PhysicalDriveN, the way VMware opens a disk:
#   - a write inside a mounted NTFS volume must be refused (access denied);
#   - a write inside the Linux partition must succeed and read back;
#   - the ESP and Linux partitions' volumes, if Windows created any, are
#     recorded, and the ESP can be written once its volume is locked and
#     dismounted by the same process.
# Never run against a real disk: it only touches the VHDX it creates.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$source = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class RawDisk {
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

    const uint Read = 0x80000000, Write = 0x40000000, ShareRead = 1, ShareWrite = 2;
    const uint OpenExisting = 3, NoBuffering = 0x20000000, WriteThrough = 0x80000000;
    public const uint FsctlLockVolume = 0x00090018, FsctlDismountVolume = 0x00090020;

    public static SafeFileHandle Open(string path) {
        var h = CreateFileW(path, Read | Write, ShareRead | ShareWrite, IntPtr.Zero,
            OpenExisting, NoBuffering | WriteThrough, IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception();
        return h;
    }

    // Returns 0 or the Win32 error of the write.
    public static int WriteAt(SafeFileHandle h, long offset, byte[] data) {
        IntPtr buffer = VirtualAlloc(IntPtr.Zero, (UIntPtr)data.Length, 0x3000, 4);
        try {
            Marshal.Copy(data, 0, buffer, data.Length);
            long position;
            uint done;
            if (!SetFilePointerEx(h, offset, out position, 0)) return Marshal.GetLastWin32Error();
            if (!WriteFile(h, buffer, (uint)data.Length, out done, IntPtr.Zero)) return Marshal.GetLastWin32Error();
            return done == data.Length ? 0 : -1;
        } finally {
            VirtualFree(buffer, UIntPtr.Zero, 0x8000);
        }
    }

    public static byte[] ReadAt(SafeFileHandle h, long offset, int count) {
        IntPtr buffer = VirtualAlloc(IntPtr.Zero, (UIntPtr)count, 0x3000, 4);
        try {
            long position;
            uint done;
            if (!SetFilePointerEx(h, offset, out position, 0) ||
                !ReadFile(h, buffer, (uint)count, out done, IntPtr.Zero) || done != count)
                throw new Win32Exception();
            var data = new byte[count];
            Marshal.Copy(buffer, data, 0, count);
            return data;
        } finally {
            VirtualFree(buffer, UIntPtr.Zero, 0x8000);
        }
    }

    // Returns 0 or the Win32 error of the control code.
    public static int Control(SafeFileHandle h, uint code) {
        uint returned;
        return DeviceIoControl(h, code, IntPtr.Zero, 0, IntPtr.Zero, 0, out returned, IntPtr.Zero)
            ? 0 : Marshal.GetLastWin32Error();
    }
}
'@
Add-Type -TypeDefinition $source

$work = Join-Path $env:RUNNER_TEMP 'wada-disk-access'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$vhdx = Join-Path $work 'shared.vhdx'
if (Test-Path $vhdx) { throw "refusing to reuse $vhdx" }
$linux = '0fc63daf-8483-4772-8e79-3d69d8477de4'

function Invoke-Diskpart([string]$name, [string]$script) {
    $file = Join-Path $work "$name.txt"
    Set-Content -Path $file -Encoding ascii -Value $script
    diskpart /s $file | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "diskpart $name failed with $LASTEXITCODE" }
}

Invoke-Diskpart 'create' @"
create vdisk file="$vhdx" maximum=1024 type=expandable
select vdisk file="$vhdx"
attach vdisk
convert gpt
select partition 1
delete partition override
create partition primary size=300
format fs=ntfs quick label=WADA-D
assign
create partition primary size=200
format fs=ntfs quick label=WADA-E
assign
create partition efi size=100
format fs=fat32 quick label=LINUX-ESP
create partition primary size=200 id=$linux
"@

$failures = @()
$handle = $null
$lock = $null
try {
    $disk = Get-Disk | Where-Object { $_.Location -eq $vhdx }
    if (@($disk).Count -ne 1) { throw "could not find the attached VHDX" }
    $number = $disk.Number
    if ($disk.IsBoot -or $disk.IsSystem) { throw "disk $number is a boot or system disk" }
    $parts = Get-Partition -DiskNumber $number
    $parts | Format-Table PartitionNumber, GptType, Offset, Size, DriveLetter, IsHidden, AccessPaths -AutoSize | Out-Host
    $data = @($parts | Where-Object { $_.DriveLetter -and $_.GptType -eq '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' })
    $esp = @($parts | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' })
    $lin = @($parts | Where-Object { $_.GptType -eq "{$linux}" })
    if ($data.Count -ne 2 -or $esp.Count -ne 1 -or $lin.Count -ne 1) { throw "unexpected test layout" }

    function Middle($p) { $p.Offset + [math]::Floor($p.Size / 2 / 4096) * 4096 }
    $pattern = [byte[]]::new(4096)
    for ($i = 0; $i -lt $pattern.Length; $i++) { $pattern[$i] = [byte](($i * 7 + 3) % 251) }

    $handle = [RawDisk]::Open("\\.\PhysicalDrive$number")

    foreach ($p in $data) {
        $err = [RawDisk]::WriteAt($handle, (Middle $p), $pattern)
        "write inside mounted NTFS $($p.DriveLetter): error $err"
        if ($err -ne 5) { $failures += "a raw write inside mounted volume $($p.DriveLetter): got $err, expected 5 (access denied)" }
    }

    $at = Middle $lin[0]
    $err = [RawDisk]::WriteAt($handle, $at, $pattern)
    "write inside the Linux partition: error $err"
    if ($err -ne 0) {
        $failures += "a raw write inside the Linux partition failed with $err"
    } elseif (-not [System.Linq.Enumerable]::SequenceEqual([RawDisk]::ReadAt($handle, $at, 4096), $pattern)) {
        $failures += "the Linux partition did not read back what was written"
    }
    $volumes = @($lin[0].AccessPaths | Where-Object { $_ -like '\\?\Volume*' })
    "Linux partition volumes: $($volumes -join ', ')"

    $espVolume = @($esp[0].AccessPaths | Where-Object { $_ -like '\\?\Volume*' })
    "ESP volumes: $($espVolume -join ', ')"
    $at = Middle $esp[0]
    $before = [RawDisk]::WriteAt($handle, $at, $pattern)
    "write inside the ESP before locking: error $before"
    if ($espVolume.Count -eq 1) {
        $lock = [RawDisk]::Open($espVolume[0].TrimEnd('\'))
        $locked = [RawDisk]::Control($lock, [RawDisk]::FsctlLockVolume)
        $dismounted = [RawDisk]::Control($lock, [RawDisk]::FsctlDismountVolume)
        "ESP lock: error $locked, dismount: error $dismounted"
        if ($locked -ne 0 -or $dismounted -ne 0) { $failures += "could not lock and dismount the ESP volume" }
        # A second opener must be refused while the lock is held.
        try {
            $other = [RawDisk]::Open($espVolume[0].TrimEnd('\'))
            $other.Dispose()
            $failures += "a second process could open the locked ESP volume"
        } catch {
            "second open of the locked ESP volume refused: $($_.Exception.Message)"
        }
    } elseif ($before -ne 0) {
        $failures += "the ESP has no volume to lock, yet raw writes to it fail with $before"
    }
    $after = [RawDisk]::WriteAt($handle, $at, $pattern)
    "write inside the ESP after locking: error $after"
    if ($after -ne 0) { $failures += "the ESP stays unwritable after locking its volume: $after" }
    # VMware is another process: the dismount, not the lock owner, must be
    # what lets raw writes in.
    $other = Start-Job -ScriptBlock {
        param($src, $n, $offset)
        Add-Type -TypeDefinition $src
        $h = [RawDisk]::Open("\\.\PhysicalDrive$n")
        try { [RawDisk]::WriteAt($h, $offset, [byte[]]::new(4096)) } finally { $h.Dispose() }
    } -ArgumentList $source, $number, ($at + 4096) | Wait-Job | Receive-Job
    "write inside the locked ESP from another process: error $other"
    if ($other -ne 0) { $failures += "another process could not write the locked ESP: $other" }
    if ($lock) { $lock.Dispose(); $lock = $null }
    if ($handle) { $handle.Dispose(); $handle = $null }

    # Wada's own admission (T48) on the same disk, through Rust.
    $env:WADA_TEST_DISK_NUMBER = "$number"
    $env:WADA_TEST_DISK_GUID = $disk.Guid
    $env:WADA_TEST_DISK_BYTES = "$($disk.Size)"
    $env:WADA_TEST_ESP_GUID = $esp[0].Guid
    $env:WADA_TEST_LINUX_GUID = $lin[0].Guid
    $env:WADA_TEST_DATA_GUID = $data[0].Guid
    cargo test --locked -p wada-core --lib host::windows::shared_disk_tests -- --ignored --exact host::windows::shared_disk_tests::admits_the_throwaway_shared_disk --nocapture | Out-Host
    if ($LASTEXITCODE -ne 0) { $failures += "Wada's admission test failed" }

    # wada enroll and wada start (T49) on the same disk, with a stand-in for
    # vmrun that reports the VM running once, then stopped.
    $fake = Join-Path $work 'vmrun.cmd'
    Set-Content -LiteralPath $fake -Encoding ascii -Value @'
@echo off
echo %*>>"%~dp0vmrun.log"
if "%3"=="start" goto start
if "%3"=="list" goto list
exit /b 1
:start
echo %~4>"%~dp0vmx.txt"
exit /b 0
:list
if exist "%~dp0listed" goto none
echo.>"%~dp0listed"
echo Total running VMs: 1
type "%~dp0vmx.txt"
exit /b 0
:none
echo Total running VMs: 0
exit /b 0
'@
    $env:WADA_TEST_VMRUN = $fake
    $wada = Join-Path $PWD 'target\debug\wada.exe'
    $state = Join-Path $env:ProgramData 'Wada'
    & $wada enroll --yes --disk $number --memory 2G --cpus 1 | Out-Host
    if ($LASTEXITCODE -ne 0) { $failures += "wada enroll failed" }
    $record = @(Get-ChildItem -LiteralPath (Join-Path $state 'enrolled') -Filter '*.json' -ErrorAction SilentlyContinue)
    if ($record.Count -ne 1) {
        $failures += "wada enroll recorded $($record.Count) enrollments"
    } else {
        $id = $record[0].BaseName
        Get-Content -LiteralPath $record[0].FullName | Out-Host
        & $wada enroll --yes | Out-Host
        if ($LASTEXITCODE -eq 0) { $failures += "wada enroll enrolled the same disk twice" }

        # A volume Windows left offline takes reads but fails every write
        # with "The device is not ready", as on the first real run: wada
        # start must bring it back online.
        $espHandle = [RawDisk]::Open($espVolume[0].TrimEnd('\'))
        "ESP volume offline: error $([RawDisk]::Control($espHandle, 0x0056C00C))"
        $espHandle.Dispose()
        $out = 'y' | & $wada start 2>&1
        $out | Out-Host
        if ($LASTEXITCODE -ne 0) { $failures += "wada start failed" }
        if (-not ($out | Where-Object { "$_" -like '*Brought *back online*' })) { $failures += "wada start did not bring the offline ESP volume back online" }
        $espHandle = [RawDisk]::Open($espVolume[0].TrimEnd('\'))
        $offline = [RawDisk]::Control($espHandle, 0x00560010)
        $espHandle.Dispose()
        "ESP volume offline query after wada start: error $offline"
        if ($offline -eq 0) { $failures += "the ESP volume is still offline after wada start" }
        $calls = @(Get-Content -LiteralPath (Join-Path $work 'vmrun.log') -ErrorAction SilentlyContinue)
        "vmrun calls: $($calls -join ' | ')"
        if (-not ($calls | Where-Object { $_ -like '-T ws start *wada.vmx* gui' })) { $failures += "wada start did not start the VM" }
        if (@($calls | Where-Object { $_ -like '-T ws list*' }).Count -lt 2) { $failures += "wada start did not wait for the VM to stop" }

        # The shortcut's quick start: the plan just confirmed starts without
        # a question (no input to answer one), and a changed plan asks.
        Remove-Item -LiteralPath (Join-Path $work 'listed') -ErrorAction SilentlyContinue
        $out = '' | & $wada start --quick 2>&1
        $out | Out-Host
        if ($LASTEXITCODE -ne 0) { $failures += "wada start --quick failed on the confirmed plan" }
        if (-not ($out | Where-Object { "$_" -like '*plan you confirmed before*' })) { $failures += "wada start --quick asked about the confirmed plan" }
        $confirmed = Join-Path $state "enrolled\$id.confirmed"
        Set-Content -LiteralPath $confirmed -Value 'not this plan' -NoNewline
        Remove-Item -LiteralPath (Join-Path $work 'listed') -ErrorAction SilentlyContinue
        $out = 'n' | & $wada start --quick 2>&1
        $out | Out-Host
        if ($LASTEXITCODE -eq 0) { $failures += "wada start --quick started a plan nobody confirmed" }
        if ((Get-Content -LiteralPath $confirmed -Raw) -ne 'not this plan') { $failures += "a refused start changed the confirmed plan" }

        & $wada shortcut | Out-Host
        if ($LASTEXITCODE -ne 0) { $failures += "wada shortcut failed" }
        $lnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Linux (Wada).lnk'
        if (Test-Path -LiteralPath $lnk) {
            $bytes = [IO.File]::ReadAllBytes($lnk)
            if (($bytes[0x15] -band 0x20) -eq 0) { $failures += "the shortcut does not run as administrator" }
            $s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
            "Shortcut: $($s.TargetPath) $($s.Arguments)"
            if ($s.TargetPath -ne (Join-Path $state 'bin\wada.exe')) { $failures += "the shortcut does not run Wada's protected copy" }
            if ($s.Arguments -ne "start $id --quick") { $failures += "the shortcut's arguments are $($s.Arguments)" }
            Remove-Item -LiteralPath $lnk
        } else {
            $failures += "wada shortcut made no shortcut on the desktop"
        }

        $vm = Join-Path $state "vmware\$id"
        $descriptor = Get-Content -LiteralPath (Join-Path $vm 'disk.vmdk') -Raw -ErrorAction SilentlyContinue
        $descriptor | Out-Host
        if ($descriptor -notmatch [regex]::Escape("RW 204800 FLAT `"\\.\PhysicalDrive$number`"")) {
            $failures += "the descriptor does not map the ESP onto PhysicalDrive$number"
        }
        # Copies of diskpart's GPT metadata: 34 sectors before the first
        # usable LBA, 33 after the last.
        foreach ($pair in @(@('head.bin', 17408), @('tail.bin', 16896))) {
            $size = (Get-Item -LiteralPath (Join-Path $vm $pair[0]) -ErrorAction SilentlyContinue).Length
            if ($size -ne $pair[1]) { $failures += "$($pair[0]) is $size bytes, not $($pair[1])" }
        }
        if ($descriptor -notmatch 'RW 614400 ZERO') { $failures += "the first data partition is not an empty extent of its own" }
        $acl = Get-Acl -LiteralPath $vm
        "VM folder owner: $($acl.Owner), protected: $($acl.AreAccessRulesProtected)"
        $acl.Access | Format-Table IdentityReference, FileSystemRights, AccessControlType -AutoSize | Out-Host
        if ($acl.Owner -ne 'BUILTIN\Administrators' -or -not $acl.AreAccessRulesProtected) {
            $failures += "the VM folder is not owned by Administrators with a protected ACL"
        }
        $userWrites = $acl.Access | Where-Object {
            $_.IdentityReference -eq 'BUILTIN\Users' -and
            ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write)
        }
        if ($userWrites) { $failures += "users can write the VM folder" }
        # VMware may add its own files to the folder, as this user; Wada's
        # files stay read-only to everyone but SYSTEM and Administrators.
        foreach ($name in 'wada.vmx', 'disk.vmdk', 'head.bin', 'tail.bin') {
            $fileAcl = Get-Acl -LiteralPath (Join-Path $vm $name)
            $writers = $fileAcl.Access | Where-Object {
                $_.AccessControlType -eq 'Allow' -and
                $_.IdentityReference -notin 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators' -and
                ($_.FileSystemRights -band ([Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership))
            }
            if ($writers -or -not $fileAcl.AreAccessRulesProtected -or $fileAcl.Owner -ne 'BUILTIN\Administrators') {
                $failures += "$name can be changed by someone other than SYSTEM and Administrators"
                $fileAcl.Access | Format-Table IdentityReference, FileSystemRights -AutoSize | Out-Host
            }
        }

        & $wada enroll --remove $id | Out-Host
        if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $vm) -or (Test-Path -LiteralPath $record[0].FullName)) {
            $failures += "wada enroll --remove left the enrollment behind"
        }
    }
} finally {
    if ($lock) { $lock.Dispose() }
    if ($handle) { $handle.Dispose() }
    Invoke-Diskpart 'detach' "select vdisk file=`"$vhdx`"`ndetach vdisk"
}

if ($failures.Count) {
    $failures | ForEach-Object { Write-Error $_ -ErrorAction Continue }
    throw "$($failures.Count) disk access expectation(s) failed"
}
'Windows refused raw writes into its mounted volumes and allowed them into the Linux partitions'
