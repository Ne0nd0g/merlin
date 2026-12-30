# Owned Windows file-transfer acceptance fixtures. All paths stay below this script's run directory.
param(
    [ValidateSet('prepare', 'inspect', 'arm', 'held', 'release', 'cancel-won')]
    [string]$Action,
    [ValidateSet('overwrite', 'cancel', 'hardlink')]
    [string]$Name = 'cancel'
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$files = @{ overwrite = 'overwrite-destination.bin'; cancel = 'cancel-destination.bin'; hardlink = 'hardlink-destination.bin' }
$path = Join-Path $root $files[$Name]
$alias = Join-Path $root 'hardlink-alias.bin'
$control = Join-Path $root 'control'
$hold = Join-Path $control 'merlinAgent-parent.exe-commit-before.hold'
$held = Join-Path $control 'merlinAgent-parent.exe-commit-before.held'
$cancelMark = Join-Path $control 'cancel-event-offset.txt'
$events = Join-Path (Join-Path $root 'events') 'merlinAgent-parent.exe-events.jsonl'
function State {
    $item = Get-Item -LiteralPath $path -ErrorAction Stop
    $acl = Get-Acl -LiteralPath $path
    $dacl = $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    $partials = @(Get-ChildItem -LiteralPath $root -Force -Filter '.merlin-transfer-*.partial' -ErrorAction Stop).Count
    $backups = @(Get-ChildItem -LiteralPath $root -Force -Filter '.merlin-transfer-original-*.backup' -ErrorAction Stop).Count
    $aliasHash = ''
    if (Test-Path -LiteralPath $alias) { $aliasHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $alias).Hash.ToLowerInvariant() }
    [pscustomobject]@{bytes = [int64]$item.Length; sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant(); dacl = $dacl; partials = $partials; backups = $backups; alias_sha256 = $aliasHash} | ConvertTo-Json -Compress
}
switch ($Action) {
    'prepare' {
        if (Test-Path -LiteralPath $path) { throw 'fixture destination already exists' }
        [System.IO.File]::WriteAllBytes($path, [byte[]](@(0xa5) * 32))
        $acl = Get-Acl -LiteralPath $path
        $acl.SetAccessRuleProtection($true, $true)
        Set-Acl -LiteralPath $path -AclObject $acl
        if ($Name -eq 'hardlink') {
            New-Item -ItemType HardLink -Path $alias -Target $path -ErrorAction Stop | Out-Null
        }
        State
    }
    'inspect' { State }
    'arm' {
        New-Item -ItemType Directory -Force -Path $control | Out-Null
        if (Test-Path -LiteralPath $hold) { throw 'commit barrier is already armed' }
        $lineCount = if (Test-Path -LiteralPath $events) { @(Get-Content -LiteralPath $events).Count } else { 0 }
        Set-Content -LiteralPath $cancelMark -Value $lineCount -NoNewline
        [System.IO.File]::WriteAllBytes($hold, [byte[]]@())
        Write-Output 'armed'
    }
    'held' { Write-Output (Test-Path -LiteralPath $held) }
    'release' {
        Remove-Item -LiteralPath $hold -ErrorAction SilentlyContinue
        Write-Output 'released'
    }
    'cancel-won' {
        if (-not (Test-Path -LiteralPath $events)) { Write-Output 'pending'; break }
        $offset = [int](Get-Content -LiteralPath $cancelMark -Raw)
        $cancels = @(Get-Content -LiteralPath $events | Select-Object -Skip $offset | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'cancel' })
        if ($cancels.Count -eq 0) { Write-Output 'pending' }
        elseif ($cancels[0].a -eq 1) { Write-Output 'won' }
        else { Write-Output 'lost' }
    }
}
