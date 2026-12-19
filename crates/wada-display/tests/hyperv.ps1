# Only the GitHub-hosted Windows runner. This VM has a DVD, no hard
# disks, no network and no GPU partition. All guest state lives in RAM.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:WADA_DISPLAY_RUNNER -ne 'github-hosted') {
    throw 'This fixture requires a disposable GitHub-hosted runner.'
}
$name = "wada-display-$([guid]::NewGuid())"
$work = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP $name)
$iso = (Resolve-Path 'fixture/display.iso').Path
$viewer = (Resolve-Path 'viewer/wada-display.exe').Path
$services = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices'
$key = Join-Path $services '57414441-facb-11e6-bd58-64006a7986d3'
if (Test-Path -LiteralPath $key) { throw 'Display service GUID already in use' }
$vm = $registration = $process = $null
$log = Join-Path $work.FullName 'result.txt'
try {
    $vm = New-VM -Name $name -Path $work.FullName -Generation 2 -NoVHD -MemoryStartupBytes 1GB
    Set-VM -VM $vm -AutomaticCheckpointsEnabled $false -CheckpointType Disabled
    Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
    if (Get-VMHardDiskDrive -VM $vm) { throw 'Unexpected hard drive' }
    if (Get-VMGpuPartitionAdapter -VMName $name) { throw 'Unexpected GPU partition' }
    $dvd = Add-VMDvdDrive -VM $vm -Path $iso -Passthru
    Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice $dvd
    $registration = New-Item -Path $key
    Set-ItemProperty -LiteralPath $registration.PSPath -Name ElementName -Value $name
    $process = Start-Process -FilePath $viewer -ArgumentList "$($vm.Id) measure" -PassThru -NoNewWindow -RedirectStandardOutput $log
    Start-VM -VM $vm
    if (-not $process.WaitForExit(120000)) { throw "Viewer timed out, VM state $((Get-VM -Id $vm.Id).State)" }
    if ($process.ExitCode -ne 0) { throw "Viewer exited with $($process.ExitCode)" }
    if (-not (Select-String -Path $log -SimpleMatch 'Stalled display connection retired')) {
        throw "The viewer never timed out the partial reply"
    }
    foreach ($size in '1280x720','1920x1080') {
        if (@(Select-String -Path $log -SimpleMatch "$size frame age").Count -ne 2) {
            throw "Missing $size frame age measurements"
        }
        foreach ($phase in 'full','damage') {
            if (-not (Select-String -Path $log -SimpleMatch "$size ${phase}: 120 frames")) {
                throw "Missing $size $phase measurement"
            }
        }
    }
} finally {
    if (Test-Path $log) { Get-Content $log }
    if ($process -and -not $process.HasExited) { $process.Kill() }
    if ($registration) { Remove-Item -LiteralPath $registration.PSPath }
    if ($vm) {
        if ((Get-VM -Id $vm.Id).State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
        Remove-VM -VM $vm -Force
    }
}
