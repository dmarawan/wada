# Called only by windows_reads_fixed_vhdx with its newly created fixture.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = $env:WADA_TEST_VHDX
$mounted = Mount-DiskImage -ImagePath $path -StorageType VHDX -Access ReadOnly -PassThru
try {
    # Resolve the letter through this image only. Do not enumerate host disks.
    $disk = $mounted | Get-Disk
    if ($disk.PartitionStyle -ne 'GPT') { throw 'Expected GPT' }
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        $parts = @($disk | Get-Partition)
        if ($parts.Count -eq 1 -and $parts[0].DriveLetter -match '^[A-Z]$') {
            $file = "$($parts[0].DriveLetter):\WADA.BIN"
            if (Test-Path -LiteralPath $file -PathType Leaf) {
                $bytes = [IO.File]::ReadAllBytes($file)
                if ([Convert]::ToHexString($bytes) -cne $env:WADA_TEST_HEX) {
                    throw 'FAT32 payload differs'
                }
                Write-Host "Verified all $($bytes.Length) bytes through $file"
                return
            }
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'Windows did not expose WADA.BIN on a single partition with a drive letter'
} finally {
    Dismount-DiskImage -ImagePath $path | Out-Null
}
