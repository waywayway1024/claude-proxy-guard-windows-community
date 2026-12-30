$ErrorActionPreference = 'Stop'
$skill = Join-Path $PSScriptRoot '..\skill'
. (Join-Path $skill 'Start-ClaudeGuardStrictBroker.ps1')
. (Join-Path $skill 'ClaudeGuardEvidence.ps1')
Import-Module (Join-Path $skill 'ClaudeGuardStrict.psm1') -Force

$sample = @{
    ProxyPublicIPv4 = '192.0.2.11'; ProxyPublicIPv6 = ''; HostIPv6State = 'Disabled'; ProxyIPv6State = 'Disabled'
    ASN = 'AS64500'; Country = 'US'; ClashMode = 'isolated'; ClashNode = 'fixture'; ProxyEndpoint = '127.0.0.1:27897'
    DnsRoute = 'fixture'; DnsVerified = $true; ProxyVerified = $true; MihomoConfigHash = 'A' * 64
}
# An otherwise valid sample must still be fresh after the final local check.
$round = @{
    Worker = [PowerShell]::Create(); Pending = $null; Cancellation = [Threading.CancellationTokenSource]::new()
}
try {
    $null = $round.Worker.AddScript({ param($Value) $Value }).AddArgument($sample)
    $accepted = Wait-GuardMonitoringResult $round {}
    if ($accepted.ASN -ne $sample.ASN -or $round.Pending) { throw 'Normal result was not consumed.' }
    $late = @{ Finished = $false }
    try {
        $null = Wait-GuardMonitoringResult $round {
            if ($round.Pending -and $round.Pending.IsCompleted) {
                $late.Finished = $true
                Start-Sleep -Milliseconds 600
            }
        } -TimeoutMs 500
        throw 'Accepted stale observation.'
    } catch {
        if ($_.Exception.Message -notlike 'Guard monitoring deadline exceeded*' -or
            !$late.Finished -or !$round.Cancellation.IsCancellationRequested) { throw }
    }
    'PASS: fresh result accepted, expired result rejected after local check.'
} finally {
    $round.Worker.Dispose()
    $round.Cancellation.Dispose()
}
$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('GuardResponsive-' + [guid]::NewGuid().ToString('N'))

foreach ($fault in 'Selection', 'DirectConnection', 'Deadline', 'AuditExpiry') {
    $directory = Join-Path $fixtureRoot $fault
    $null = New-Item -Path $directory -ItemType Directory
    $lease = [IO.MemoryStream]::new()
    $auditStarted = [Threading.ManualResetEventSlim]::new()
    $cursor = [hashtable]::Synchronized(@{})
    $audit = @{ Worker = [PowerShell]::Create(); Pending = $null }
    $observation = @{
        Worker = [PowerShell]::Create(); Pending = $null; Cancellation = [Threading.CancellationTokenSource]::new()
    }
    $result = @{ StopCalled = $false }
    try {
        $null = $audit.Worker.AddScript({
            param($Started, $Cursor, $Fault)
            if ($Fault -eq 'DirectConnection') {
                $Cursor.DirectConnection = @{ RecordId = 12; Fields = @{ DestAddress = '192.0.2.12'; DestPort = '443' } }
            }
            if ($Fault -eq 'AuditExpiry') {
                $Cursor.StrictAudit=$true
                $Cursor.Committed=@{ Timer=[Diagnostics.Stopwatch]::StartNew(); Deadline=[DateTimeOffset]::UtcNow.AddSeconds(-1) }
            }
            $Started.Set()
            if ($Fault -eq 'Selection') { Start-Sleep -Seconds 60 }
            else { Start-Sleep -Seconds 4 }
        }).AddArgument($auditStarted).AddArgument($cursor).AddArgument($fault)
        $null = $observation.Worker.AddScript({
            param($Cancellation, $Sample)
            $ErrorActionPreference = 'Stop'
            $null = $Cancellation.WaitHandle.WaitOne(10000)
            $Cancellation.ThrowIfCancellationRequested()
            $Sample
        }).AddArgument($observation.Cancellation.Token).AddArgument($sample)
        $checkSelection = {
            if ($fault -eq 'Selection' -and $auditStarted.IsSet) { throw 'Clash no longer selects the approved node.' }
        }
        Confirm-ClaudeGuardStrictState -StateDirectory $directory -Observe { $sample } -AcceptNewBaseline
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $errorPattern = if ($fault -eq 'Selection') { '*no longer selects the approved node*' }
            elseif ($fault -eq 'Deadline') { '*Guard monitoring deadline exceeded*' }
            elseif ($fault -eq 'AuditExpiry') { '*Critical audit unavailable or stale*' }
            else { '*permitted Claude to connect outside loopback*' }
        try {
            Invoke-ClaudeGuardStrictSession -StateDirectory $directory -Observe {
                param([switch]$Monitoring)
                if (!$Monitoring) { return $sample }
                $budget = if ($fault -eq 'Deadline') { 500 } else { 45000 }
                Wait-GuardMonitoringResult $observation { Invoke-GuardMonitorTick $checkSelection $audit $cursor {} } -TimeoutMs $budget
            } -AcquireProxyLease { $lease } -StartClaude {} -TestRunning { $true } -StopForwarding {
                param($marker)
                if ($lease.CanRead -or !$marker.LeaseReleasedUtc) { throw 'Cutoff before revocation marker' }
                $result.Cut=$true
            } -StopClaude {
                if (!$result.Cut) { throw 'Process cleanup raced proxy cutoff' }
                if ($lease.CanRead -or !$audit.Pending -or $audit.Pending.IsCompleted) {
                    throw 'Stopping required a revoked lease and a still-blocked audit.'
                }
                $result.StopCalled = $true
            }
            throw 'The session did not lock.'
        } catch {
            if ($_.Exception.Message -notlike $errorPattern) { throw }
        }
        $status = (Get-Content -LiteralPath (Join-Path $directory 'strict-state.json') -Raw | ConvertFrom-Json).Status
        if ($status -cne 'LOCKDOWN' -or !$result.StopCalled -or $timer.Elapsed.TotalSeconds -gt 2) {
            throw "The $fault fixture did not revoke, stop and lock within two seconds."
        }
        '{0}: revoked, stopped, and locked in {1:F2}s while the audit was pending.' -f $fault,$timer.Elapsed.TotalSeconds
        if (!$observation.Cancellation.IsCancellationRequested -or !$observation.Pending.AsyncWaitHandle.WaitOne(2000)) {
            throw 'The observation did not stop at its cancellation checkpoint.'
        }
        try {
            $null = $observation.Worker.EndInvoke($observation.Pending)
            throw 'A cancelled observation returned a successful sample.'
        } catch {
            if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw }
        }
        Receive-GuardAudit $audit {} -Wait
        if ($fault -eq 'Selection' -and $timer.Elapsed.TotalSeconds -lt 60) {
            throw 'The simulated Security audit did not remain blocked for 60 seconds.'
        }
    } finally {
        $observation.Cancellation.Cancel()
        $observation.Worker.Dispose()
        $observation.Cancellation.Dispose()
        $audit.Worker.Dispose()
        $lease.Dispose()
        $auditStarted.Dispose()
        foreach ($name in 'strict-state.json','strict-events.jsonl','strict-session.lock') {
            [IO.File]::Delete((Join-Path $directory $name))
        }
        [IO.Directory]::Delete($directory)
    }
}
[IO.Directory]::Delete($fixtureRoot)
