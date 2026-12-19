# wada enroll --hyperv and wada start on throwaway VHDX files.
# Mode A, first, on one laid out like
# a disk of Linux's own (an ESP, a Linux partition and a data partition
# without a drive letter), with a stand-in for
# Hyper-V, which CI does not have. Checks that Wada refuses a disk Windows
# uses, takes the disk offline only while the VM runs, gives it back when
# the VM stops or fails to start, and ends at the next start a session it
# did not see end. Mode B, then, on one shared with a lettered NTFS volume:
# Wada must serve Linux's partitions instead, booting the kernel its
# limine.conf names, copied to the boot disk with wada.nbd. Never run
# against a real disk: it only touches the VHDX files it creates.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$work = Join-Path $env:RUNNER_TEMP 'wada-hyperv'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$vhdx = Join-Path $work 'linux.vhdx'
$sharedVhdx = Join-Path $work 'shared.vhdx'
foreach ($v in $vhdx, $sharedVhdx) { if (Test-Path $v) { throw "refusing to reuse $v" } }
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
create partition efi size=100
format fs=fat32 quick label=LINUX-ESP
create partition primary size=300 id=$linux
create partition primary size=100
format fs=ntfs quick label=WADA-DATA
remove noerr
"@

# The stand-in logs each action, records whether the disk is offline when
# the VM would start, and fails a step when a marker file says so.
$fake = Join-Path $work 'hyperv.cmd'
Set-Content -LiteralPath $fake -Encoding ascii -Value @'
@echo off
echo %1>>"%~dp0hyperv.log"
if "%1"=="start" goto start
if "%1"=="configure" goto configure
if "%1"=="wait" goto wait
if "%1"=="state" if exist "%~dp0running" goto running
if "%1"=="state" goto off
if "%1"=="detach" goto off
exit /b 0
:start
powershell -NoProfile -NonInteractive -Command "(Get-Disk -Number %WADA_HV_DISK%).IsOffline" >>"%~dp0offline.log"
echo.%WADA_HV_NAME%^|%WADA_HV_MEMORY_BYTES%^|%WADA_HV_CPUS%^|%WADA_HV_NETWORK%^|%WADA_HV_BOOT%^|%WADA_HV_TRANSFER%>"%~dp0start.txt"
if exist "%~dp0fail-start" exit /b 1
exit /b 0
:configure
echo.%WADA_HV_DISK%^|%WADA_HV_SERVICE%^|%WADA_HV_BOOT%>"%~dp0configure.txt"
echo id=0d3a2b1c-0000-4000-8000-000000000001
exit /b 0
:wait
if exist "%~dp0fail-wait" exit /b 1
goto off
:running
echo.Running
exit /b 0
:off
echo.Off
exit /b 0
'@
$env:WADA_TEST_HYPERV = $fake
$wada = Join-Path $PWD 'target\debug\wada.exe'
$state = Join-Path $env:ProgramData 'Wada'
$failures = @()

function Get-Log([string]$name) {
    @(Get-Content -LiteralPath (Join-Path $work $name) -ErrorAction SilentlyContinue)
}
function Clear-Logs {
    foreach ($name in 'hyperv.log', 'offline.log', 'start.txt', 'configure.txt') {
        Remove-Item -LiteralPath (Join-Path $work $name) -ErrorAction SilentlyContinue
    }
}
function Test-Offline([int]$n) { (Get-Disk -Number $n).IsOffline }

try {
    $disk = Get-Disk | Where-Object { $_.Location -eq $vhdx }
    if (@($disk).Count -ne 1) { throw "could not find the attached VHDX" }
    $number = $disk.Number
    if ($disk.IsBoot -or $disk.IsSystem) { throw "disk $number is a boot or system disk" }
    $esp = @(Get-Partition -DiskNumber $number | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' })
    if ($esp.Count -ne 1) { throw "unexpected test layout" }
    Get-Partition -DiskNumber $number | Format-Table PartitionNumber, GptType, Size, DriveLetter, AccessPaths -AutoSize | Out-Host

    $data = @(Get-Partition -DiskNumber $number | Where-Object { $_.GptType -eq '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' })
    if ($data.Count -ne 1) { throw "unexpected test layout" }
    $used = @(Get-Volume | ForEach-Object { $_.DriveLetter })
    $free = [char[]](72..90) | Where-Object { $_ -notin $used } | Select-Object -Last 1
    function Test-Refused([string]$what, [int]$partition) {
        Invoke-Diskpart 'letter' "select disk $number`nselect partition $partition`nassign letter=$free"
        Get-Partition -DiskNumber $number -PartitionNumber $partition | Format-List DriveLetter, AccessPaths | Out-Host
        $out = & $wada enroll --hyperv --no-gpu --yes --disk $number 2>&1
        $code = $LASTEXITCODE
        $out | Out-Host
        Invoke-Diskpart 'unletter' "select disk $number`nselect partition $partition`nremove letter=$free"
        $refused = $code -ne 0 -and ($out | Where-Object { "$_" -like '*Disk Management*' }) -and ($out | Where-Object { "$_" -like '*no limine.conf*' })
        if ($code -eq 0) {
            $id = (Get-ChildItem -LiteralPath (Join-Path $state 'enrolled') -Filter '*.json')[0].BaseName
            & $wada enroll --remove $id | Out-Host
        }
        if (-not $refused) {
            $script:failures += "wada enroll --hyperv took a disk whose $what has a drive letter"
        }
    }
    # A disk with a volume Windows uses cannot be had whole, and this one
    # has no limine.conf for mode B either: refused before anything changes.
    Test-Refused 'data partition' $data[0].PartitionNumber

    & $wada enroll --hyperv --no-gpu --yes --disk $number --memory 2G --cpus 1 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "wada enroll --hyperv failed" }
    $record = @(Get-ChildItem -LiteralPath (Join-Path $state 'enrolled') -Filter '*.json')
    if ($record.Count -ne 1) { throw "wada enroll --hyperv recorded $($record.Count) enrollments" }
    $id = $record[0].BaseName
    $json = Get-Content -LiteralPath $record[0].FullName -Raw
    $json | Out-Host
    if (($json | ConvertFrom-Json).backend -ne 'hyperv') { $failures += "the enrollment is not for Hyper-V" }
    $offlineRecord = Join-Path $state "enrolled\$id.offline"

    # A whole session: offline while the VM runs, online after.
    Clear-Logs
    $out = 'y' | & $wada start 2>&1
    $out | Out-Host
    if ($LASTEXITCODE -ne 0) { $failures += "wada start failed" }
    "Hyper-V actions: $((Get-Log 'hyperv.log') -join ' ')"
    "VM settings: $(Get-Log 'start.txt')"
    if ((Get-Log 'hyperv.log') -notcontains 'start' -or (Get-Log 'hyperv.log') -notcontains 'wait') { $failures += "wada start did not start the VM and wait for it" }
    if ((Get-Log 'offline.log') -notcontains 'True') { $failures += "the disk was not offline when the VM started" }
    if ("$(Get-Log 'start.txt')" -notlike "Wada Linux $id|2147483648|1|default|*") { $failures += "the VM did not get the enrolled settings" }
    if (Test-Offline $number) { $failures += "the disk is still offline after the session" }
    if (Test-Path -LiteralPath $offlineRecord) { $failures += "the offline record outlived the session" }

    # Wada loses the VM: the disk stays offline, and the next start, which
    # finds the VM off, gives it back first.
    Clear-Logs
    New-Item -ItemType File -Path (Join-Path $work 'fail-wait') | Out-Null
    $out = '' | & $wada start --quick 2>&1
    $out | Out-Host
    Remove-Item -LiteralPath (Join-Path $work 'fail-wait')
    if ($LASTEXITCODE -eq 0) { $failures += "wada start succeeded although it lost the VM" }
    if (-not (Test-Offline $number)) { $failures += "the disk came back online while the VM's state was unknown" }
    if (-not (Test-Path -LiteralPath $offlineRecord)) { $failures += "no offline record for the unfinished session" }
    Clear-Logs
    $out = '' | & $wada start --quick 2>&1
    $out | Out-Host
    if ($LASTEXITCODE -ne 0) { $failures += "wada start did not end the unfinished session and start again" }
    if (-not ($out | Where-Object { "$_" -like '*earlier session ended without Wada*' })) { $failures += "wada start did not repair the unfinished session" }
    if (-not ($out | Where-Object { "$_" -like '*plan you confirmed before*' })) { $failures += "the repaired disk did not match the confirmed plan" }
    if (Test-Offline $number) { $failures += "the disk is still offline after the repaired session" }
    if (Test-Path -LiteralPath $offlineRecord) { $failures += "the offline record outlived the repaired session" }

    # Hyper-V refuses to start: the disk goes straight back online.
    Clear-Logs
    New-Item -ItemType File -Path (Join-Path $work 'fail-start') | Out-Null
    $out = '' | & $wada start --quick 2>&1
    $out | Out-Host
    Remove-Item -LiteralPath (Join-Path $work 'fail-start')
    if ($LASTEXITCODE -eq 0) { $failures += "wada start succeeded although Hyper-V did not start the VM" }
    if ((Get-Log 'hyperv.log') -notcontains 'detach') { $failures += "a failed start did not detach the disk" }
    if (Test-Offline $number) { $failures += "the disk stayed offline after a failed start" }
    if (Test-Path -LiteralPath $offlineRecord) { $failures += "the offline record outlived a failed start" }

    Clear-Logs
    & $wada enroll --remove $id | Out-Host
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $record[0].FullName) -or (Test-Path -LiteralPath (Join-Path $state "hyperv\$id"))) {
        $failures += "wada enroll --remove left the Hyper-V enrollment behind"
    }
    if ((Get-Log 'hyperv.log') -notcontains 'remove') { $failures += "wada enroll --remove did not remove the VM" }
    Invoke-Diskpart 'detach' "select vdisk file=`"$vhdx`"`ndetach vdisk"

    # Mode B. The ESP is written as a lettered data partition, then given
    # the ESP type: Windows gives an ESP no drive letter.
    $used = @(Get-Volume | ForEach-Object { $_.DriveLetter })
    $letters = @([char[]](72..90) | Where-Object { $_ -notin $used } | Select-Object -Last 2)
    Invoke-Diskpart 'create-shared' @"
create vdisk file="$sharedVhdx" maximum=1024 type=expandable
select vdisk file="$sharedVhdx"
attach vdisk
convert gpt
select partition 1
delete partition override
create partition primary size=200
format fs=ntfs quick label=WADA-D
assign letter=$($letters[0])
create partition primary size=100
format fs=fat32 quick label=LINUX-ESP
assign letter=$($letters[1])
create partition primary size=300 id=$linux
"@
    $espRoot = "$($letters[1]):\"
    $kernel = [Text.Encoding]::ASCII.GetBytes('WADA-TEST-KERNEL' * 4096)
    [IO.File]::WriteAllBytes((Join-Path $espRoot 'vmlinuz-linux'), $kernel)
    [IO.File]::WriteAllBytes((Join-Path $espRoot 'initramfs-linux.img'), [Text.Encoding]::ASCII.GetBytes('WADA-TEST-INITRD' * 8192))
    Set-Content -LiteralPath (Join-Path $espRoot 'limine.conf') -Encoding ascii -Value @'
timeout: 3
default_entry: 1
/Arch Linux
    protocol: linux
    path: boot():/vmlinuz-linux
    module_path: boot():/initramfs-linux.img
    cmdline: root=PARTUUID=0fc63daf rw quiet
'@
    $sharedDisk = Get-Disk | Where-Object { $_.Location -eq $sharedVhdx }
    $sn = $sharedDisk.Number
    $espPart = Get-Partition -DriveLetter $letters[1]
    Invoke-Diskpart 'esp-type' "select disk $sn`nselect partition $($espPart.PartitionNumber)`nremove letter=$($letters[1])`nset id=c12a7328-f81f-11d2-ba4b-00a0c93ec93b override"
    $dFile = "$($letters[0]):\windows-data.txt"
    Set-Content -LiteralPath $dFile -Value 'Windows owns this volume' -NoNewline
    Get-Partition -DiskNumber $sn | Format-Table PartitionNumber, GptType, Size, DriveLetter -AutoSize | Out-Host

    Clear-Logs
    $out = & $wada enroll --hyperv --no-gpu --yes --disk $sn --memory 2G --cpus 1 2>&1
    $out | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "wada enroll --hyperv failed on the shared disk" }
    $record = @(Get-ChildItem -LiteralPath (Join-Path $state 'enrolled') -Filter '*.json')
    $id = $record[0].BaseName
    $port = [Convert]::ToUInt32($id, 16)
    if (-not ($out | Where-Object { "$_" -like '*serves Linux*partitions*' })) { $failures += "wada enroll --hyperv did not choose mode B for a shared disk" }
    if (-not ($out | Where-Object { "$_" -like "*command line: root=PARTUUID=0fc63daf rw quiet wada.nbd=$port" })) { $failures += "wada enroll --hyperv did not read the native entry" }
    if (-not ((Get-Content -LiteralPath $record[0].FullName -Raw | ConvertFrom-Json).shared)) { $failures += "the enrollment is not marked shared" }

    # A second start must return before it even tries to configure the VM.
    Clear-Logs
    $running = New-Item -ItemType File -Path (Join-Path $work 'running')
    $out = '' | & $wada start --quick 2>&1
    if ($LASTEXITCODE -eq 0 -or -not ($out -match 'session is already running')) {
        $failures += "mode B did not explain that a session is running"
    }
    if (((Get-Log 'hyperv.log') -join ' ') -ne 'state') { $failures += "second start proceeded past the VM state check" }
    Remove-Item -LiteralPath $running.FullName

    Clear-Logs
    $out = 'y' | & $wada start 2>&1
    $out | Out-Host
    if ($LASTEXITCODE -ne 0) { $failures += "wada start failed in mode B" }
    "Hyper-V actions: $((Get-Log 'hyperv.log') -join ' ')"
    "VM disks: $(Get-Log 'configure.txt')"
    if (((Get-Log 'hyperv.log') -join ' ') -ne 'state check configure boot wait') { $failures += "mode B did not configure, boot and wait for the VM" }
    if ("$(Get-Log 'configure.txt')" -notlike "|$('{0:x8}' -f $port)-facb-11e6-bd58-64006a7986d3|*boot.vhdx") { $failures += "mode B passed a physical disk or the wrong socket service" }
    if (Test-Offline $sn) { $failures += "mode B took the shared disk offline" }
    $boot = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Join-Path $state "hyperv\$id\boot.vhdx")))
    if (-not $boot.Contains("cmdline: root=PARTUUID=0fc63daf rw quiet wada.nbd=$port")) { $failures += "the boot disk does not boot the native command line with wada.nbd" }
    if (-not $boot.Contains('WADA-TEST-KERNELWADA-TEST-KERNEL') -or -not $boot.Contains('WADA-TEST-INITRD')) { $failures += "the boot disk does not hold the native kernel and initramfs" }
    if ((Get-Content -LiteralPath $dFile -Raw) -ne 'Windows owns this volume') { $failures += "the Windows volume changed" }

    & $wada enroll --remove $id | Out-Host
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $record[0].FullName)) { $failures += "wada enroll --remove left the mode B enrollment behind" }
} finally {
    foreach ($d in @(Get-Disk | Where-Object { $_.Location -eq $vhdx -and $_.IsOffline })) {
        Set-Disk -Number $d.Number -IsOffline $false
    }
    foreach ($v in $vhdx, $sharedVhdx) {
        if ((Get-DiskImage -ImagePath $v -ErrorAction SilentlyContinue).Attached) {
            Invoke-Diskpart 'detach' "select vdisk file=`"$v`"`ndetach vdisk"
        }
    }
}

if ($failures.Count) {
    $failures | ForEach-Object { Write-Error $_ -ErrorAction Continue }
    throw "$($failures.Count) Hyper-V expectation(s) failed"
}
'Mode A took the disk offline only while the stand-in VM ran; mode B served the shared disk and booted its native kernel'
