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
foreach ($directConnection in $false,$true) {
    $directory = Join-Path ([IO.Path]::GetTempPath()) ('GuardCleanup-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -Path $directory -ItemType Directory
    $lease = [IO.MemoryStream]::new()
    $stateFile = Join-Path $directory 'strict-state.json'
    $audit = @{ Checked = $false; Stop = $false }
    $isolation=@{Lease=[IO.MemoryStream]::new()}
    $script:GuardStats=New-GuardSummary '' 0
    try {
        $isolation.Process=Start-Process "$PSHOME\powershell.exe" -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 30' -WindowStyle Hidden -PassThru
        Confirm-ClaudeGuardStrictState -StateDirectory $directory -Observe { $sample } -AcceptNewBaseline
        try {
            Invoke-ClaudeGuardStrictSession -StateDirectory $directory -Observe { $sample } -AcquireProxyLease { $lease } -StartClaude {} -TestRunning { $false } -StopForwarding {
                param($marker)
                if ($lease.CanRead -or !$marker.LeaseReleasedUtc) { throw 'Wrong cutoff order' }
                Stop-GuardForwarding $isolation $marker $script:GuardStats
                if (!$marker.ProxyStoppedUtc -or !$script:GuardStats.ProxyStopped -or !$isolation.Process.HasExited -or $isolation.Lease.CanRead) { throw 'Proxy still active' }
                $audit.Cut=$true
            } -BeforeProcessStop {
                if (!$audit.Cut -or $audit.Stop) { throw 'Early block order' }
                $audit.Attempted=$true
                throw 'Simulated early block failure'
            } -StopClaude {
                $audit.Stop = $true
            } -VerifyNormalExit {
                $status = (Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json).Status
                if ($lease.CanRead -or !$audit.Cut -or $status -cne 'Monitoring') { throw 'The final audit must run after revocation and before Ready.' }
                $audit.Checked = $true
                if ($directConnection) {
                    Assert-GuardConnectionAudit @{
                        DirectConnection = @{ RecordId = 12; Fields = @{ DestAddress = '192.0.2.12'; DestPort = '443' } }
                    }
                }
            }
            if ($directConnection) { throw 'The final audit did not lock the session.' }
        } catch {
            if (!$directConnection -or $_.Exception.Message -notlike '*permitted Claude to connect outside loopback*') { throw }
        }
        $expected = if ($directConnection) { 'LOCKDOWN' } else { 'Ready' }
        $status = (Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json).Status
        if (!$audit.Checked -or [bool]$audit.Attempted -ne $directConnection -or $audit.Stop -ne $directConnection -or $status -cne $expected) {
            throw "Unexpected session result after final audit: $status."
        }
    } finally {
        $lease.Dispose()
        $isolation.Lease.Dispose()
        if ($isolation.Process) {
            if (!$isolation.Process.HasExited) { $isolation.Process.Kill(); $isolation.Process.WaitForExit() }
            $isolation.Process.Dispose()
        }
        foreach ($name in 'strict-state.json','strict-events.jsonl','strict-session.lock') {
            [IO.File]::Delete((Join-Path $directory $name))
        }
        [IO.Directory]::Delete($directory)
    }
}

function New-TestBroker([int]$DelayMilliseconds) {
    $broker = [pscustomobject]@{
        HasExited = $false; ExitCode = 0; Delay = $DelayMilliseconds; Timer = [Diagnostics.Stopwatch]::StartNew()
    }
    $broker | Add-Member ScriptMethod WaitForExit {
        param($Timeout)
        Start-Sleep -Milliseconds $Timeout
        $this.HasExited = $this.Timer.ElapsedMilliseconds -ge $this.Delay
        $this.HasExited
    }
    $broker
}
$app = [pscustomobject]@{ HasExited = $true; ExitCode = 0 }
$slow = New-TestBroker 21000
$output = Wait-GuardApplication $app $slow ([IO.StringReader]::new('STATUS: finishing audit')) -Trial 6>&1
if (!$slow.HasExited -or ($output -notlike '*finishing audit*').Count -eq $output.Count) {
    throw 'A normal audit lasting beyond the old 20-second timeout did not report progress and complete.'
}

$stillRunning = New-TestBroker 21000
try {
    Wait-GuardApplication $app $stillRunning ([IO.StringReader]::new('DENIED: fixture failure')) -Trial | Out-Null
    throw 'A broker denial was not surfaced.'
} catch {
    if ($_.Exception.Message -notlike '*fixture failure*' -or $stillRunning.HasExited) { throw }
}

function Get-GuardSecurityBoundary { $script:latest }
$timestamp = Get-Date
$cursor = @{ RecordId = 12; LatestTime = $timestamp }
$script:latest = @{ RecordId = 12; TimeCreated = $timestamp }
if (!(Test-GuardAuditAtEnd $cursor)) { throw 'An already verified event log endpoint was not recognized.' }
$script:latest.TimeCreated = $timestamp.AddSeconds(1)
if (Test-GuardAuditAtEnd $cursor) { throw 'A different event with the same record ID was skipped.' }
$script:latest = @{ RecordId = 13; TimeCreated = $timestamp }
if (Test-GuardAuditAtEnd $cursor) { throw 'A newer Security event was skipped.' }
'PASS: final audit ordering, late normal exit, prompt denial, and duplicate audit detection.'
