# Disposable GitHub-hosted Windows runners only. Extract files without
# mounting an ISO, installing any guest utilities or changing trust policy.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:WADA_PREPARE_RUNNER -ne 'github-hosted') {
    throw 'This changes a disposable Windows runner. Do not run on your own machine.'
}
$iso = Join-Path $env:RUNNER_TEMP 'virtio-win.iso'
$media = Join-Path $env:RUNNER_TEMP 'virtio-win media'
$url = 'https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso'
curl.exe --fail --silent --show-error --location --retry 3 -o $iso $url
if ($LASTEXITCODE) { throw 'virtio-win download failed' }
7z.exe x "-o$media" -y -bso0 $iso
if ($LASTEXITCODE) { throw 'virtio-win extraction failed' }

$service = 'HKLM:\SYSTEM\CurrentControlSet\Services\viostor'
$power = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
$boot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
$log = 'Wada.Prepare.v1'
function Snapshot {
    $state = [ordered]@{
        Service = Test-Path $service
        Journal = (Get-Item HKLM:\SOFTWARE).GetValueNames() -contains $log
        Packages = @(Get-WindowsDriver -Online | Sort-Object Driver | ForEach-Object {
            @($_.Driver, $_.OriginalFileName, $_.Version.ToString()) -join '|'
        })
    }
    foreach ($name in 'HibernateEnabled','HibernateEnabledDefault','HiberFileType','HiberFileSizePercent','HiberbootEnabled') {
        $key = if ($name -eq 'HiberbootEnabled') { Get-Item $boot } else { Get-Item $power }
        $state[$name] = $key.GetValue($name, 'missing')
    }
    return $state
}
function Assert-Restored($before) {
    $current = Snapshot
    if (($current | ConvertTo-Json -Compress) -cne ($before | ConvertTo-Json -Compress)) {
        Compare-Object $before.Packages $current.Packages
        throw 'Driver Store, boot service, log or power settings differ'
    }
}

$before = Snapshot
if ($before.Service -or $before.Journal) { throw 'Expected a fresh runner' }
$wada = '.\target\debug\wada.exe'
& $wada prepare --virtio-win $media
if ($LASTEXITCODE) { throw 'Dry run failed' }
Assert-Restored $before
try {
    & $wada prepare --virtio-win $media --apply --yes
    if ($LASTEXITCODE) { throw 'Apply failed' }
    $applied = Snapshot
    $added = @($applied.Packages | Where-Object { $_ -notin $before.Packages })
    # T45: the display guest tools are staged too when the media has them,
    # and the stable virtio-win media does.
    $expected = 'viostor', 'netkvm', 'vioser', 'qxldod'
    $missing = @($expected | Where-Object { $name = $_; !($added -match "\\$name\.inf\|") })
    if ($added.Count -ne $expected.Count -or $missing.Count) {
        throw "Expected $($expected -join ', ') in the Driver Store. Added $added"
    }
    if ($applied.HiberbootEnabled -ne 0 -or $applied.HibernateEnabled -ne 0 -or !$applied.Journal) {
        throw 'Power state or undo log missing'
    }
    $svc = Get-ItemProperty $service
    $override = (Get-Item "$service\StartOverride").GetValue('0')
    if ($svc.Start -ne 0 -or $svc.Type -ne 1 -or $svc.Group -ne 'SCSI miniport' -or $override -ne 0) {
        throw 'viostor is not configured to start at boot'
    }
    $binary = $svc.ImagePath -replace '^\\SystemRoot', $env:SystemRoot
    if (!(Test-Path -LiteralPath $binary)) { throw 'Boot driver binary missing' }
    Write-Host "Staged $added and verified boot configuration"
} finally {
    if ((Get-Item HKLM:\SOFTWARE).GetValueNames() -contains $log) {
        & $wada prepare --undo --yes
        if ($LASTEXITCODE) { throw 'Undo failed' }
    }
    Assert-Restored $before
    Write-Host 'Verified complete published driver inventory and touched registry state after undo'
}
