# T49, first run with VMware: on your own Windows, before your real disk.
#
# Builds a throwaway 1 GiB VHDX laid out like your Linux disk (two Windows
# data partitions, an ESP and a Linux partition, all empty and unformatted),
# enrolls it with Wada and starts it in VMware Workstation. Nothing is on
# the ESP, so the VM should reach VMware's UEFI firmware and report that
# nothing boots. That is success: it shows VMware accepts Wada's VM and its
# raw-disk descriptor. Power the VM off in VMware to end the run; the
# script then removes the enrollment and the VHDX, also after a failure.
# (CI checks formatted, mounted volumes; formatting is left out here
# because diskpart's format can fail on some machines, and Wada never
# formats anything.)
#
# Run from an elevated PowerShell, next to wada.exe or with -Wada <path>.
# It only touches the VHDX it creates.
param([string]$Wada = (Join-Path $PSScriptRoot 'wada.exe'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path -LiteralPath $Wada)) { throw "wada.exe not found at $Wada; pass -Wada <path>" }
$work = Join-Path $env:TEMP 'wada-try-vmware'
$vhdx = Join-Path $work 'try.vhdx'
New-Item -ItemType Directory -Force -Path $work | Out-Null

function Invoke-Diskpart([string]$name, [string]$script) {
    $file = Join-Path $work "$name.txt"
    Set-Content -Path $file -Encoding ascii -Value $script
    diskpart /s $file | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "diskpart $name failed with $LASTEXITCODE" }
}

function Remove-Vhdx {
    if (Test-Path -LiteralPath $vhdx) {
        Dismount-DiskImage -ImagePath $vhdx -ErrorAction SilentlyContinue | Out-Null
        Remove-Item -LiteralPath $vhdx
    }
}

# Left over from an earlier run of this script: it is ours, remove it.
Remove-Vhdx

$id = $null
try {
    Invoke-Diskpart 'create' @"
create vdisk file="$vhdx" maximum=1024 type=expandable
select vdisk file="$vhdx"
attach vdisk
convert gpt
select partition 1
delete partition override
create partition primary size=300
create partition primary size=200
create partition efi size=100
create partition primary size=200 id=0fc63daf-8483-4772-8e79-3d69d8477de4
"@
    $disk = Get-Disk | Where-Object { $_.Location -eq $vhdx }
    if (@($disk).Count -ne 1) { throw "could not find the attached VHDX" }
    if ($disk.IsBoot -or $disk.IsSystem) { throw "disk $($disk.Number) is a boot or system disk" }
    "The throwaway disk is disk $($disk.Number). Enroll it (answer y):"
    & $Wada enroll --disk $disk.Number --memory 2G --cpus 2
    if ($LASTEXITCODE -ne 0) { throw "wada enroll failed" }
    $want = $disk.Guid.Trim('{}')
    foreach ($record in Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'Wada\enrolled') -Filter '*.json') {
        if ((Get-Content -LiteralPath $record.FullName -Raw | ConvertFrom-Json).disk_guid -eq $want) {
            $id = $record.BaseName
        }
    }
    if (-not $id) { throw "the enrollment is not for the throwaway disk" }
    "Start it (answer y). VMware opens; power the VM off there when you have seen its firmware:"
    & $Wada start $id
    if ($LASTEXITCODE -ne 0) { throw "wada start failed" }
    "Wada ran the VM and released the disk."
} finally {
    if ($id) {
        # Keep VMware's logs from the VM folder before it is removed.
        $logs = Join-Path $env:ProgramData "Wada\vmware\$id\*.log"
        Copy-Item -Path $logs -Destination $work -ErrorAction SilentlyContinue
        & $Wada enroll --remove $id | Out-Host
        "VMware's logs from this run are in $work"
    }
    Remove-Vhdx
}
