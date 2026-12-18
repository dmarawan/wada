#Requires -RunAsAdministrator
<#
Wada research spike: how fast is a Linux VM that gets a share of this
PC's GPU through Hyper-V GPU partitioning (GPU-P)?

It builds a throwaway Hyper-V VM on new virtual disks in -Work. It never
touches a physical disk. Steps:

  1. .\spike-hyperv-gpu-p.ps1 -Iso <ubuntu-24.04-desktop-amd64.iso>
     Turns Hyper-V on if needed (asks first; needs a reboot, then run it
     again), creates the VM with a GPU partition, and a small transfer disk
     holding this PC's GPU driver files and the guest script.
  2. Install Ubuntu 24.04 in the VM's window. Then, in the VM's terminal:
       sudo mkdir -p /mnt/wada && sudo mount -L WADAGPU /mnt/wada
       sudo bash /mnt/wada/guest.sh install
     and reboot the VM.
  3. Connect with Remote Desktop to the address guest.sh printed, log in,
     and run in a terminal there:
       bash /mnt/wada/guest.sh bench
  4. -RefreshDrivers after a Windows GPU driver update (VM off).
     -Remove deletes the VM and everything in -Work. Hyper-V stays on.
#>
[CmdletBinding()]
param(
    [string]$Work = (Join-Path $env:SystemDrive 'WadaGpuSpike'),
    [string]$Iso,
    [ValidateRange(4, 64)][int]$MemoryGB = 8,
    [ValidateRange(2, 32)][int]$Cpus = 4,
    [ValidateRange(32, 512)][int]$DiskGB = 64,
    [switch]$RefreshDrivers,
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$Name = 'Wada GPU spike'
$Marker = 'wada-gpu-spike.txt'

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }

if ($Remove) {
    $vm = Get-VM -Name $Name -ErrorAction SilentlyContinue
    if ($vm) {
        if ($vm.State -ne 'Off') { Stop-VM -Name $Name -TurnOff -Force }
        Remove-VM -Name $Name -Force
        "Removed the VM."
    }
    if (Test-Path -LiteralPath $Work) {
        if (-not (Test-Path -LiteralPath (Join-Path $Work $Marker))) {
            throw "$Work was not made by this script (no $Marker); delete it yourself if you want it gone."
        }
        Get-ChildItem -LiteralPath $Work -Filter *.vhdx -Recurse | ForEach-Object {
            if ((Get-VHD -Path $_.FullName).Attached) { Dismount-VHD -Path $_.FullName }
        }
        Remove-Item -LiteralPath $Work -Recurse -Force
        "Removed $Work."
    }
    "Hyper-V stays on. To turn it off (reboot needed): Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All"
    return
}

Step 'Hyper-V'
$edition = (Get-CimInstance Win32_OperatingSystem).Caption
"Windows: $edition"
$feature = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction SilentlyContinue
if (-not $feature) {
    throw "This Windows has no Hyper-V. GPU partitioning needs Windows Pro, Enterprise or Education."
}
if ($feature.State -eq 'EnablePending') { "Hyper-V turns on at the next reboot. Reboot, then run this again."; return }
if ($feature.State -ne 'Enabled') {
    "Hyper-V is off. Turning it on needs a reboot. While it is on, VMware runs on top of it, somewhat slower."
    "Turn it off again later with: Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All"
    if ((Read-Host 'Turn Hyper-V on now? [y/N]') -notmatch '^(y|yes)$') { "Nothing changed."; return }
    Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart | Out-Null
    "Done. Reboot, then run this script again with the same arguments."
    return
}

Step 'Partitionable GPU'
$gpus = @(if (Get-Command Get-VMHostPartitionableGpu -ErrorAction SilentlyContinue) {
        Get-VMHostPartitionableGpu
    } else {
        Get-VMPartitionableGpu
    })
if ($gpus.Count -eq 0) {
    throw "Windows reports no GPU that can be partitioned. The GPU driver must support GPU-P (WDDM 2.5 or later)."
}
$gpu = @($gpus | Where-Object { $_.Name -match 'VEN_10DE' })[0]
if (-not $gpu) { $gpu = $gpus[0] }
"Using: $($gpu.Name)"

Step 'GPU driver files for the guest'
$controller = @(Get-CimInstance Win32_VideoController | Where-Object { $_.PNPDeviceID -match 'VEN_10DE' })[0]
if (-not $controller) { throw "No NVIDIA display adapter found." }
"Adapter: $($controller.Name), driver $($controller.DriverVersion)"
$driverDir = $null
$inf = (Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceID -eq $controller.PNPDeviceID } | Select-Object -First 1).InfName
if ($inf) {
    $original = (Get-WindowsDriver -Online -Driver $inf -ErrorAction SilentlyContinue | Select-Object -First 1).OriginalFileName
    if ($original) { $driverDir = Split-Path -Parent $original }
}
if (-not $driverDir -or -not (Test-Path -LiteralPath $driverDir)) {
    $driverDir = Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository" -Directory -Filter 'nv*.inf_amd64*' |
        Where-Object { Test-Path (Join-Path $_.FullName 'nvldumdx.dll') } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $driverDir) { throw "Could not find the NVIDIA driver's folder in the driver store." }
"Driver folder: $driverDir"
$libDirs = @("$env:SystemRoot\System32\lxss\lib", "$env:ProgramFiles\WSL\lib") | Where-Object { Test-Path -LiteralPath $_ }
if ($libDirs.Count -eq 0) { throw "No WSL GPU libraries (System32\lxss\lib or Program Files\WSL\lib). Install WSL once: wsl --install --no-distribution" }
"Libraries: $($libDirs -join ', ')"

$GuestScript = @'
#!/bin/bash
# Wada research spike, guest side, for Ubuntu 24.04 in a Hyper-V VM with
# a GPU partition. spike-hyperv-gpu-p.ps1 writes it onto the transfer disk.
#   sudo bash guest.sh install   GPU driver files, dxgkrnl, Remote Desktop
#   bash guest.sh bench          measurements, saved to ~/wada-gpu-results.txt
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
step() { printf '\n== %s\n' "$*"; }

install() {
    [ "$(id -u)" = 0 ] || { echo "Run it with sudo." >&2; exit 1; }
    local user=${SUDO_USER:-root}
    [ "$user" != root ] || { echo "Run it with sudo from your own account." >&2; exit 1; }
    . /etc/os-release
    case "$VERSION_ID" in 24.04 | 26.04) ;; *) echo "warning: written for Ubuntu 24.04; this is $PRETTY_NAME" ;; esac

    step "Packages"
    apt-get update
    apt-get install -y build-essential dkms "linux-headers-$(uname -r)" git curl pciutils \
        mesa-utils mesa-utils-extra vulkan-tools libgl1-mesa-dri mesa-vulkan-drivers \
        lxqt-core openbox xrdp xorgxrdp
    apt-get install -y glmark2-x11 || apt-get install -y glmark2 ||
        echo "warning: no glmark2 package; bench skips it"

    step "This PC's GPU driver files"
    rm -rf /usr/lib/wsl
    mkdir -p /usr/lib/wsl/lib /usr/lib/wsl/drivers
    cp -r "$here/lib/." /usr/lib/wsl/lib/
    cp -r "$here/drivers/." /usr/lib/wsl/drivers/
    local driver
    driver=$(find /usr/lib/wsl/drivers -mindepth 1 -maxdepth 1 -type d | head -n1)
    # NVIDIA's user-mode libraries come with the driver; the loader looks in lib.
    find "$driver" -maxdepth 1 -type f \( -name '*.so' -o -name '*.so.*' -o -name nvidia-smi \) \
        -exec ln -sf {} /usr/lib/wsl/lib/ \;
    cd /usr/lib/wsl/lib
    if [ -e libcuda.so.1.1 ]; then
        ln -sf libcuda.so.1.1 libcuda.so.1
        ln -sf libcuda.so.1.1 libcuda.so
    fi
    [ -e libd3d12core.so ] && ln -sf libd3d12core.so libD3D12Core.so
    [ -e libd3d12.so ] && ln -sf libd3d12.so libD3D12.so
    cd /
    chmod -R a+rX /usr/lib/wsl
    [ -e "$driver/nvidia-smi" ] && chmod a+x "$driver/nvidia-smi"
    echo /usr/lib/wsl/lib >/etc/ld.so.conf.d/ld.wsl.conf
    # Windows copies of what are symlinks on Linux make ldconfig complain; harmless.
    ldconfig 2>/dev/null || true

    step "dxgkrnl, the guest driver for the GPU partition (third-party DKMS module)"
    if [ -e /dev/dxg ]; then
        echo "/dev/dxg exists already."
    else
        local url=https://content.staralt.dev/dxgkrnl-dkms/main/install.sh
        echo "This builds github.com/staralt/dxgkrnl-dkms, an unsigned module (Secure Boot is off"
        echo "in this VM), with its script $url"
        curl -fsSL "$url" -o /root/install-dxgkrnl-dkms.sh
        sha256sum /root/install-dxgkrnl-dkms.sh
        echo "Read it first if you like: less /root/install-dxgkrnl-dkms.sh"
        read -r -p "Run it? [y/N] " answer
        case "$answer" in y | Y | yes) ;; *) echo "Stopped before dxgkrnl."; exit 1 ;; esac
        bash /root/install-dxgkrnl-dkms.sh 2>&1 | tee /root/dxgkrnl-install.log
    fi

    step "Remote Desktop session that renders with D3D12"
    local home
    home=$(getent passwd "$user" | cut -d: -f6)
    cat >"$home/.xsessionrc" <<'EOF'
export GALLIUM_DRIVER=d3d12
export MESA_LOADER_DRIVER_OVERRIDE=d3d12
export MESA_D3D12_DEFAULT_ADAPTER_NAME=NVIDIA
EOF
    echo 'exec startlxqt' >"$home/.xsession"
    chown "$user:" "$home/.xsessionrc" "$home/.xsession"
    adduser xrdp ssl-cert >/dev/null 2>&1 || true
    systemctl enable --now xrdp

    step "Done"
    echo "1. Reboot the VM: sudo reboot"
    echo "2. Log out of the VM's own window; xrdp cannot open a session already logged in there."
    echo "3. On Windows, open Remote Desktop (mstsc) to $(hostname -I | awk '{print $1}') and log in as $user."
    echo "4. In a terminal there:"
    echo "     sudo mkdir -p /mnt/wada && sudo mount -L WADAGPU /mnt/wada"
    echo "     bash /mnt/wada/guest.sh bench"
}

bench() {
    set +e
    local out=$HOME/wada-gpu-results.txt
    {
        step "Host"
        cat "$here/host.txt"
        step "Guest"
        . /etc/os-release
        echo "$PRETTY_NAME, kernel $(uname -r)"
        step "GPU device"
        ls -l /dev/dxg
        lsmod | grep -i dxg || echo "dxgkrnl is not loaded"
        step "nvidia-smi"
        /usr/lib/wsl/lib/nvidia-smi | head -n 20
        step "OpenGL through D3D12"
        GALLIUM_DRIVER=d3d12 glxinfo -B | grep -E 'renderer string|core profile version|^OpenGL version'
        step "Vulkan"
        vulkaninfo --summary | grep -E 'deviceName|driverName|apiVersion'
        if command -v glmark2 >/dev/null; then
            step "glmark2 off screen, D3D12: the GPU's rendering alone"
            GALLIUM_DRIVER=d3d12 glmark2 --off-screen | tail -n 3
            step "glmark2 on screen, D3D12: rendering plus getting it to your screen"
            GALLIUM_DRIVER=d3d12 glmark2 | tail -n 3
            step "glmark2 off screen, llvmpipe: the CPU doing the rendering, for comparison"
            LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe glmark2 --off-screen | tail -n 3
        fi
    } 2>&1 | tee "$out"
    echo "Saved to $out"
}

case "${1:-}" in
install) install ;;
bench) bench ;;
*)
    echo "usage: sudo bash guest.sh install | bash guest.sh bench" >&2
    exit 2
    ;;
esac
'@

function New-TransferDisk([string]$path) {
    New-VHD -Path $path -SizeBytes 8GB -Dynamic | Out-Null
    $disk = Mount-VHD -Path $path -Passthru | Get-Disk
    try {
        # Only ever the disk that is this new file.
        if ($disk.Location -ne $path) { throw "Mounted disk $($disk.Number) is not $path; stopping." }
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT
        $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
        Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel WADAGPU -Confirm:$false | Out-Null
        $root = "$((Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber).DriveLetter):\"
        $lib = Join-Path $root 'lib'
        $drivers = Join-Path $root 'drivers'
        New-Item -ItemType Directory -Force $lib, $drivers | Out-Null
        # Program Files\WSL\lib comes last: when both have a file, it is the newer.
        foreach ($dir in $libDirs) { Copy-Item -Path (Join-Path $dir '*') -Destination $lib -Recurse -Force }
        $leaf = (Split-Path -Leaf $driverDir).ToLowerInvariant()
        Copy-Item -LiteralPath $driverDir -Destination (Join-Path $drivers $leaf) -Recurse -Force
        [IO.File]::WriteAllText((Join-Path $root 'guest.sh'), $GuestScript.Replace("`r`n", "`n"))
        [IO.File]::WriteAllText((Join-Path $root 'host.txt'), "windows=$edition`ngpu=$($controller.Name)`ndriver=$($controller.DriverVersion)`ndriverdir=$leaf`n")
    } finally {
        Dismount-VHD -Path $path
    }
}

$transfer = Join-Path $Work 'transfer.vhdx'
$vm = Get-VM -Name $Name -ErrorAction SilentlyContinue

if ($RefreshDrivers) {
    if (-not $vm) { throw "There is no VM '$Name' yet." }
    if ($vm.State -ne 'Off') { throw "Shut the VM down first." }
    Step 'Rebuilding the transfer disk'
    Get-VMHardDiskDrive -VMName $Name | Where-Object { $_.Path -eq $transfer } | Remove-VMHardDiskDrive
    Remove-Item -LiteralPath $transfer -Force -ErrorAction SilentlyContinue
    New-TransferDisk $transfer
    Add-VMHardDiskDrive -VMName $Name -Path $transfer
    "Done. In the VM, mount it again and run: sudo bash /mnt/wada/guest.sh install"
    return
}

if ($vm) {
    "The VM '$Name' exists already. Open it with: vmconnect localhost '$Name'"
    "Use -RefreshDrivers after a driver update, or -Remove to start over."
    return
}
if (-not $Iso -or -not (Test-Path -LiteralPath $Iso)) {
    throw "Give the Ubuntu 24.04 ISO with -Iso (https://ubuntu.com/download/desktop)."
}
$Iso = (Resolve-Path -LiteralPath $Iso).Path

Step "Creating the VM in $Work"
if ((Test-Path -LiteralPath $Work) -and -not (Test-Path -LiteralPath (Join-Path $Work $Marker))) {
    throw "$Work exists and was not made by this script; pick another -Work."
}
New-Item -ItemType Directory -Force $Work | Out-Null
Set-Content -LiteralPath (Join-Path $Work $Marker) -Value 'Made by Wada''s Hyper-V GPU spike. -Remove deletes this folder.'
New-TransferDisk $transfer
$os = Join-Path $Work 'ubuntu.vhdx'
New-VHD -Path $os -SizeBytes ([int64]$DiskGB * 1GB) -Dynamic | Out-Null
$switch = Get-VMSwitch -Name 'Default Switch' -ErrorAction SilentlyContinue
$newVm = @{ Name = $Name; Generation = 2; MemoryStartupBytes = [int64]$MemoryGB * 1GB; VHDPath = $os; Path = $Work }
if ($switch) { $newVm.SwitchName = $switch.Name } else { Write-Warning "No 'Default Switch': the VM has no network." }
New-VM @newVm | Out-Null
Set-VMMemory -VMName $Name -DynamicMemoryEnabled $false
Set-VMProcessor -VMName $Name -Count $Cpus
Set-VM -Name $Name -CheckpointType Disabled -AutomaticCheckpointsEnabled $false -AutomaticStopAction TurnOff `
    -GuestControlledCacheTypes $true -LowMemoryMappedIoSpace 1GB -HighMemoryMappedIoSpace 32GB
Set-VMFirmware -VMName $Name -EnableSecureBoot Off
try {
    Set-VMVideo -VMName $Name -HorizontalResolution 1920 -VerticalResolution 1080 -ResolutionType Single
} catch {
    Write-Warning "Could not set the VM window to 1920x1080: $_"
}
Add-VMHardDiskDrive -VMName $Name -Path $transfer
$dvd = Add-VMDvdDrive -VMName $Name -Path $Iso -Passthru
Set-VMFirmware -VMName $Name -FirstBootDevice $dvd

Step 'GPU partition'
if ((Get-Command Add-VMGpuPartitionAdapter).Parameters.ContainsKey('InstancePath')) {
    Add-VMGpuPartitionAdapter -VMName $Name -InstancePath $gpu.Name
} else {
    Add-VMGpuPartitionAdapter -VMName $Name
}
Set-VMGpuPartitionAdapter -VMName $Name `
    -MinPartitionVRAM 1 -MaxPartitionVRAM $gpu.MaxPartitionVRAM -OptimalPartitionVRAM $gpu.OptimalPartitionVRAM `
    -MinPartitionEncode 1 -MaxPartitionEncode $gpu.MaxPartitionEncode -OptimalPartitionEncode $gpu.OptimalPartitionEncode `
    -MinPartitionDecode 1 -MaxPartitionDecode $gpu.MaxPartitionDecode -OptimalPartitionDecode $gpu.OptimalPartitionDecode `
    -MinPartitionCompute 1 -MaxPartitionCompute $gpu.MaxPartitionCompute -OptimalPartitionCompute $gpu.OptimalPartitionCompute
Get-VMGpuPartitionAdapter -VMName $Name | Format-List InstancePath, MaxPartitionVRAM, MaxPartitionCompute

Step 'Next'
"1. Open the VM:  vmconnect localhost '$Name'  and start it. Install Ubuntu 24.04 (keep the 64 GB disk; the 8 GB WADAGPU disk is the transfer disk, leave it alone)."
"2. After the install, eject the ISO:  Set-VMDvdDrive -VMName '$Name' -Path `$null"
"3. In the VM's terminal:"
"     sudo mkdir -p /mnt/wada && sudo mount -L WADAGPU /mnt/wada"
"     sudo bash /mnt/wada/guest.sh install"
"4. Reboot the VM, connect with Remote Desktop to the address guest.sh printed, and run:  bash /mnt/wada/guest.sh bench"
