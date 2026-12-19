# Wada's Hyper-V actions. wada.exe runs this with Windows PowerShell
# as administrator and passes every value in WADA_HV_* environment
# variables, never in the script's text. See crates/wada-core/src/host/hyperv.rs
# and docs/design/windows-host-hyperv.md.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Hyper-V's own Default Switch, by id: its name is translated.
$DefaultSwitch = 'c08cb7b8-9b3c-408e-8e30-5e16a3aeb444'
$ServiceKeys = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices'

function Assert-HyperV {
    if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
        throw 'Hyper-V or its PowerShell module is off. Turn on "Hyper-V" in Windows Features (Windows Pro, Enterprise or Education), reboot, and try again.'
    }
    if ((Get-Service vmms -ErrorAction SilentlyContinue).Status -ne 'Running') {
        throw 'The Hyper-V Virtual Machine Management service (vmms) is not running.'
    }
}

# The VM of this enrollment, or $null. A VM with its name that Wada did not
# make is never touched.
function Find-WadaVm {
    $found = @(Get-VM | Where-Object { $_.Name -eq $env:WADA_HV_NAME })
    if ($found.Count -eq 0) { return $null }
    if ($found.Count -gt 1 -or $found[0].Notes -ne $env:WADA_HV_NOTES) {
        throw "Hyper-V has a VM named '$($env:WADA_HV_NAME)' that Wada did not make. Rename it, then try again."
    }
    $found[0]
}

function Get-PartitionableGpus {
    if (Get-Command Get-VMHostPartitionableGpu -ErrorAction SilentlyContinue) {
        Get-VMHostPartitionableGpu
    } elseif (Get-Command Get-VMPartitionableGpu -ErrorAction SilentlyContinue) {
        Get-VMPartitionableGpu
    }
}

function Get-Gpu {
    $gpus = @(Get-PartitionableGpus)
    if ($gpus.Count -eq 0) {
        throw 'Windows reports no GPU that Hyper-V can partition. The GPU driver must support GPU partitioning (WDDM 2.5 or later).'
    }
    $nvidia = @($gpus | Where-Object { $_.Name -match 'VEN_10DE' })
    if ($nvidia.Count) { $nvidia[0] } else { $gpus[0] }
}

# The driver-store folder of the GPU's driver. The guest needs these files,
# in the host's exact version, for its Direct3D 12 user-mode driver.
function Get-DriverFolder($gpu) {
    # \\?\PCI#VEN_10DE&DEV_1F91&...#4&...&0008#{064092b3-...} is the
    # device PCI\VEN_10DE&DEV_1F91&...\4&...&0008.
    $device = (($gpu.Name -replace '^\\\\\?\\', '') -replace '#\{[^}]*\}$', '') -replace '#', '\'
    $inf = (Get-CimInstance Win32_PnPSignedDriver |
            Where-Object { $_.DeviceID -eq $device } | Select-Object -First 1).InfName
    if ($inf) {
        $original = (Get-WindowsDriver -Online -Driver $inf -ErrorAction SilentlyContinue |
                Select-Object -First 1).OriginalFileName
        if ($original -and (Test-Path -LiteralPath (Split-Path -Parent $original))) {
            return Split-Path -Parent $original
        }
    }
    if ($gpu.Name -match 'VEN_10DE') {
        $folder = Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository" -Directory -Filter 'nv*.inf_amd64*' |
            Where-Object { Test-Path (Join-Path $_.FullName 'nvldumdx.dll') } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
        if ($folder) { return $folder }
    }
    throw "Could not find the driver-store folder of $($gpu.Name)."
}

# Creates the VM or brings its settings back to Wada's, and attaches its
# disks. The VM must be off.
function Set-WadaVm {
    $vm = Find-WadaVm
    $memory = [int64]$env:WADA_HV_MEMORY_BYTES
    if (-not $vm) {
        $vm = New-VM -Name $env:WADA_HV_NAME -Generation 2 -NoVHD -Path $env:WADA_HV_FOLDER -MemoryStartupBytes $memory
        Set-VM -VM $vm -Notes $env:WADA_HV_NOTES
    }
    if ($vm.State -ne 'Off') {
        throw "The VM is $($vm.State). Wada starts it only when it is off, and never resumes a saved state."
    }
    if (@(Get-VMSnapshot -VM $vm).Count) {
        throw 'The VM has checkpoints. Wada never starts one: a checkpoint applied to a changed disk corrupts it. Delete them in Hyper-V Manager.'
    }
    # A saved state resumed against a disk the native boot has changed
    # would corrupt it, so the VM is shut down, never saved.
    Set-VM -VM $vm -CheckpointType Disabled -AutomaticCheckpointsEnabled $false `
        -AutomaticStartAction Nothing -AutomaticStopAction ShutDown `
        -GuestControlledCacheTypes $true -LowMemoryMappedIoSpace 1GB -HighMemoryMappedIoSpace 32GB
    Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes $memory
    Set-VMProcessor -VM $vm -Count ([int]$env:WADA_HV_CPUS)

    Get-VMHardDiskDrive -VM $vm | Remove-VMHardDiskDrive
    Get-VMDvdDrive -VM $vm | Remove-VMDvdDrive
    $boot = $null
    if ($env:WADA_HV_BOOT) {
        $boot = Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 0 -Path $env:WADA_HV_BOOT -Passthru
    }
    $physical = $null
    if ($env:WADA_HV_DISK) {
        # Mode A: the whole disk, which Wada took offline.
        $disk = Get-Disk -Number ([int]$env:WADA_HV_DISK)
        if (-not $disk.IsOffline) { throw "Disk $($disk.Number) is online; Hyper-V can only have an offline disk." }
        if ([uint64]$disk.Size -ne [uint64]$env:WADA_HV_DISK_BYTES) {
            throw "Disk $($disk.Number) is not the disk Wada checked; nothing was started."
        }
        $physical = Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 1 -DiskNumber $disk.Number -Passthru
    } else {
        # Mode B: Wada serves the disk over a Hyper-V socket, which a Linux
        # guest reaches only once its service is registered. Hyper-V reads
        # the key's name without braces; a braced one leaves the guest's
        # connection to time out.
        Remove-Item -Path (Join-Path $ServiceKeys "{$($env:WADA_HV_SERVICE)}") -ErrorAction SilentlyContinue
        $key = Join-Path $ServiceKeys $env:WADA_HV_SERVICE
        New-Item -Path $key -Force | Out-Null
        Set-ItemProperty -Path $key -Name ElementName -Value "Wada disk for $($env:WADA_HV_NAME)"
        # One display service for every enrollment. The viewer still takes
        # connections only from the VM it was started for.
        if ($env:WADA_HV_DISPLAY) {
            $key = Join-Path $ServiceKeys $env:WADA_HV_DISPLAY
            New-Item -Path $key -Force | Out-Null
            Set-ItemProperty -Path $key -Name ElementName -Value 'Wada display'
        }
    }
    if ($env:WADA_HV_TRANSFER) {
        Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 2 -Path $env:WADA_HV_TRANSFER
    }
    $first = if ($boot) { $boot } else { $physical }
    if (-not $first) { throw 'The VM has no disk to boot.' }
    Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice $first

    $nics = @(Get-VMNetworkAdapter -VM $vm)
    if ($env:WADA_HV_NETWORK -eq 'default') {
        $switch = Get-VMSwitch | Where-Object { $_.Id -eq $DefaultSwitch }
        if (-not $switch) {
            throw 'Hyper-V has no Default Switch, so the VM would have no network. Enroll again with --network none.'
        }
        if ($nics.Count) {
            $nics | Connect-VMNetworkAdapter -VMSwitch $switch
        } else {
            Add-VMNetworkAdapter -VM $vm -SwitchName $switch.Name
        }
    } else {
        $nics | Remove-VMNetworkAdapter
    }

    if (Get-Command Get-VMGpuPartitionAdapter -ErrorAction SilentlyContinue) {
        Get-VMGpuPartitionAdapter -VM $vm | Remove-VMGpuPartitionAdapter
    }
    if ($env:WADA_HV_TRANSFER) {
        $gpu = Get-Gpu
        if ((Get-Command Add-VMGpuPartitionAdapter).Parameters.ContainsKey('InstancePath')) {
            Add-VMGpuPartitionAdapter -VM $vm -InstancePath $gpu.Name
        } else {
            Add-VMGpuPartitionAdapter -VM $vm
        }
        Set-VMGpuPartitionAdapter -VM $vm `
            -MinPartitionVRAM 1 -MaxPartitionVRAM $gpu.MaxPartitionVRAM -OptimalPartitionVRAM $gpu.OptimalPartitionVRAM `
            -MinPartitionEncode 1 -MaxPartitionEncode $gpu.MaxPartitionEncode -OptimalPartitionEncode $gpu.OptimalPartitionEncode `
            -MinPartitionDecode 1 -MaxPartitionDecode $gpu.MaxPartitionDecode -OptimalPartitionDecode $gpu.OptimalPartitionDecode `
            -MinPartitionCompute 1 -MaxPartitionCompute $gpu.MaxPartitionCompute -OptimalPartitionCompute $gpu.OptimalPartitionCompute
    }
    $vm
}

function Remove-PhysicalDisk($vm) {
    # VMConnect offers Start after shutdown. Leave nothing bootable until
    # Set-WadaVm has admitted the disks again for the next session.
    Get-VMHardDiskDrive -VM $vm | Remove-VMHardDiskDrive
}

switch ($env:WADA_HV_ACTION) {
    'check' {
        Assert-HyperV
        foreach ($gpu in @(Get-PartitionableGpus)) { "gpu=$($gpu.Name)" }
    }

    'transfer' {
        # The guest's copy of the host's GPU driver files: the
        # driver-store folder and WSL's GPU libraries on a FAT32 disk
        # labelled WADAGPU, laid out as /usr/lib/wsl. Rebuilt only when
        # those files change.
        Assert-HyperV
        $gpu = Get-Gpu
        $driver = Get-DriverFolder $gpu
        $libs = @("$env:SystemRoot\System32\lxss\lib", "$env:ProgramFiles\WSL\lib") |
            Where-Object { Test-Path -LiteralPath $_ }
        if ($libs.Count -eq 0) {
            throw 'Windows has no WSL GPU libraries (System32\lxss\lib or Program Files\WSL\lib). Install WSL once with: wsl --install --no-distribution'
        }
        $files = @(foreach ($dir in @($driver) + $libs) { Get-ChildItem -LiteralPath $dir -File -Recurse })
        $key = ($files | Sort-Object FullName | ForEach-Object {
                "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)"
            }) -join "`n"
        $path = $env:WADA_HV_TRANSFER
        $keyPath = "$path.key"
        if ((Test-Path -LiteralPath $path) -and (Test-Path -LiteralPath $keyPath) -and
            ([IO.File]::ReadAllText($keyPath) -eq $key)) {
            'The GPU transfer disk is up to date.'
            return
        }
        "Writing the GPU transfer disk from $driver"
        $new = "$path.new.vhdx"
        $mount = "$path.mnt"
        foreach ($old in $new, $keyPath) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
        $bytes = ($files | Measure-Object -Property Length -Sum).Sum
        # [int64]: with 1GB alone PowerShell picks Max(int, int), and a driver
        # store of a few GB overflows it.
        $size = [math]::Max([int64]1GB, [int64]([math]::Ceiling(($bytes * 1.1 + 256MB) / 256MB) * 256MB))
        New-VHD -Path $new -SizeBytes $size -Dynamic | Out-Null
        $disk = Mount-VHD -Path $new -Passthru | Get-Disk
        try {
            if ($disk.Location -ne $new) { throw "Mounted disk $($disk.Number) is not $new; stopping." }
            Initialize-Disk -Number $disk.Number -PartitionStyle GPT
            # No drive letter: with one, Explorer can grab the raw volume to offer
            # formatting it, and Format-Volume then fails with Invalid Parameter.
            $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter:$false
            try {
                Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel WADAGPU -Confirm:$false -ErrorAction Stop | Out-Null
            } catch {
                # diskpart formats through VDS, which has worked where the
                # storage WMI provider refused.
                "Format-Volume failed ($_); formatting with diskpart."
                $script = "$path.diskpart.txt"
                "select disk $($disk.Number)`nselect partition $($part.PartitionNumber)`nformat fs=fat32 quick label=WADAGPU" |
                    Set-Content -LiteralPath $script -Encoding ascii
                $out = diskpart /s $script
                $code = $LASTEXITCODE
                Remove-Item -LiteralPath $script -Force -ErrorAction SilentlyContinue
                if ($code) { throw "diskpart could not format the transfer disk:`n$($out -join "`n")" }
            }
            # A folder, not a drive letter: no Explorer window, no letter taken.
            New-Item -ItemType Directory -Force -Path $mount | Out-Null
            Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $mount
            try {
                $lib = Join-Path $mount 'lib'
                $drivers = Join-Path $mount 'drivers'
                New-Item -ItemType Directory -Force -Path $lib, $drivers | Out-Null
                foreach ($dir in $libs) { Copy-Item -Path (Join-Path $dir '*') -Destination $lib -Recurse -Force }
                $leaf = (Split-Path -Leaf $driver).ToLowerInvariant()
                Copy-Item -LiteralPath $driver -Destination (Join-Path $drivers $leaf) -Recurse -Force
                [IO.File]::WriteAllText((Join-Path $mount 'wada-host.txt'), "gpu=$($gpu.Name)`ndriver=$leaf`n")
            } finally {
                Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber -AccessPath $mount
            }
        } finally {
            Dismount-VHD -Path $new
            Remove-Item -LiteralPath $mount -Force -ErrorAction SilentlyContinue
        }
        Move-Item -LiteralPath $new -Destination $path -Force
        [IO.File]::WriteAllText($keyPath, $key)
    }

    'configure' {
        Assert-HyperV
        $vm = Set-WadaVm
        "id=$($vm.Id)"
    }

    'boot' {
        Assert-HyperV
        $vm = Find-WadaVm
        if (-not $vm) { throw 'The VM is gone from Hyper-V.' }
        Start-VM -VM $vm
        'Running'
    }

    'start' {
        Assert-HyperV
        $vm = Set-WadaVm
        Start-VM -VM $vm
        'Running'
    }

    'wait' {
        Assert-HyperV
        $warned = $false
        $failures = 0
        $off = $false
        do {
            Start-Sleep -Seconds 3
            try {
                $vm = Find-WadaVm
                $failures = 0
            } catch {
                # Not knowing is not the same as off: keep the disk.
                $failures += 1
                if ($failures -ge 20) { throw }
                continue
            }
            if (-not $vm) { throw 'The VM is gone from Hyper-V; Wada keeps the disk offline. Run wada start again.' }
            $state = "$($vm.State)"
            if ($state -eq 'Off') {
                $off = $true
            } elseif (($state -eq 'Saved' -or $state -eq 'Paused') -and -not $warned) {
                Write-Warning "The VM is $state, which keeps the disk in use. Shut Linux down from inside to end the session."
                $warned = $true
            }
        } until ($off)
        Remove-PhysicalDisk $vm
        'Off'
    }

    'state' {
        Assert-HyperV
        $vm = Find-WadaVm
        if ($vm) { "$($vm.State)" } else { 'Missing' }
    }

    'detach' {
        Assert-HyperV
        $vm = Find-WadaVm
        if ($vm) {
            if ("$($vm.State)" -ne 'Off') { throw "The VM is $($vm.State); shut Linux down first." }
            Remove-PhysicalDisk $vm
        }
        'Off'
    }

    'remove' {
        Assert-HyperV
        $vm = Find-WadaVm
        if ($vm) {
            if ("$($vm.State)" -ne 'Off') { throw "The VM is $($vm.State); shut Linux down first." }
            Remove-VM -VM $vm -Force
        }
        foreach ($name in $env:WADA_HV_SERVICE, "{$($env:WADA_HV_SERVICE)}") {
            Remove-Item -Path (Join-Path $ServiceKeys $name) -ErrorAction SilentlyContinue
        }
    }

    default { throw "unknown action '$($env:WADA_HV_ACTION)'" }
}
