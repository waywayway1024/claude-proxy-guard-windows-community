param([switch]$LibraryOnly)

function Test-GuardDnsEvidence {
    param($Snapshot, $Context, [DateTimeOffset]$Now)

    $unverified = @{ Verified = $false; Route = '' }
    if ($null -eq $Snapshot -or $Snapshot.Version -ne 1 -or
        $Snapshot.MihomoPid -ne $Context.MihomoPid -or $Snapshot.MihomoStart -cne $Context.MihomoStart -or
        $Snapshot.ConfigHash -cne $Context.ConfigHash -or $Snapshot.BootTime -cne $Context.BootTime) {
        return $unverified
    }

    $observed = [DateTimeOffset]::MinValue
    if (![DateTimeOffset]::TryParseExact([string]$Snapshot.ObservedUtc, 'o',
            [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$observed) -or
        $observed -gt $Now -or ($Now - $observed).TotalSeconds -gt 30) {
        return $unverified
    }

    # Empty traces provide no positive evidence. Unattributed traffic only counts
    # when the collector identifies it as related to the protected session.
    if ($Snapshot.TraceHealthy -isnot [bool] -or !$Snapshot.TraceHealthy -or
        $Snapshot.BootstrapVerified -isnot [bool] -or !$Snapshot.BootstrapVerified -or
        $Snapshot.DestinationVerified -isnot [bool] -or !$Snapshot.DestinationVerified -or
        $null -eq $Snapshot.BypassCount -or $Snapshot.BypassCount -ne 0 -or
        $null -eq $Snapshot.UnattributedRelatedCount -or $Snapshot.UnattributedRelatedCount -ne 0 -or
        $Snapshot.Route -isnot [string] -or !$Snapshot.Route.Trim()) {
        return $unverified
    }

    return @{ Verified = $true; Route = $Snapshot.Route }
}

if ($LibraryOnly) { return }

$unverified = @{ Verified = $false; Route = '' }
try {
    $ErrorActionPreference = 'Stop'
    # The deployment puts this script and the collector-written state below
    # Program Files. Callers cannot override the evidence path at runtime.
    $directory = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
    if ($PSScriptRoot -ine $directory) { return $unverified }
    $path = Join-Path $directory 'State\dns-evidence.json'
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { return $unverified }

    $snapshot = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    $listeners = @(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 17897 -State Listen)
    if ($listeners.Count -ne 1) { return $unverified }
    $owner = Get-Process -Id $listeners[0].OwningProcess
    if ($owner.ProcessName -cne 'verge-mihomo') { return $unverified }
    $config = Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml'
    $context = @{
        MihomoPid = $owner.Id
        MihomoStart = $owner.StartTime.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)
        ConfigHash = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
        BootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    Test-GuardDnsEvidence $snapshot $context ([DateTimeOffset]::UtcNow)
} catch {
    return $unverified
}
