$ErrorActionPreference = 'Stop'
$skill = Join-Path (Split-Path -Parent $PSScriptRoot) 'skill'
. (Join-Path $skill 'ClaudeGuardEvidence.ps1')
Import-Module (Join-Path $skill 'ClaudeGuardStrict.psm1') -Force

$package = 'AnthropicPBC.Claude_fixture_x64__fixture'
$app = '\device\harddiskvolume1\WindowsApps\' + $package + '\app\claude.exe'
$now = Get-Date
$fields = @{ Application = $app; ProcessID = '321'; Direction = '%%14593'; DestAddress = '192.0.2.10'; DestPort = '443' }
$related = @{ '321' = @{ Path = 'C:\tools\sample.exe'; Created = $now.AddSeconds(-1) } }
if ((Get-GuardConnectionFinding 5156 $fields $package @{} $now) -ne 'ClaudeDirectConnection') { throw 'Direct connection was missed.' }
if (Get-GuardConnectionFinding 5157 $fields $package @{} $now) { throw 'A blocked attempt was treated as a direct connection.' }
$fields.DestAddress = '::ffff:127.0.0.1'
if (Get-GuardConnectionFinding 5156 $fields $package @{} $now) { throw 'Loopback was treated as a direct connection.' }
$fields.DestAddress = '192.0.2.10'
$fields.Application = '\device\harddiskvolume1\tools\sample.exe'
if ((Get-GuardConnectionFinding 5156 $fields $package $related $now) -ne 'RelatedProcessConnection') { throw 'External process was not attributed.' }
if (Get-GuardConnectionFinding 5156 $fields $package $related $now.AddSeconds(-2)) { throw 'An earlier process with a reused PID was attributed.' }

# Fixture for Windows Security events, with no network or firewall changes.
$script:auditUnavailable = $true
function Get-GuardSecurityBoundary {
    param($LogName, $MaxEvents, [switch]$Oldest, $FilterXPath)
    if ($script:auditUnavailable) { throw 'Fixture Security log unavailable.' }
    if (!$FilterXPath) { return @{ RecordId = $(if ($Oldest) { 1 } else { 2 }) } }
    $event = [pscustomobject]@{ Id = 5156; RecordId = 2; TimeCreated = Get-Date }
    $event | Add-Member ScriptMethod ToXml {
        '<Event><EventData><Data Name="Application">' + $app + '</Data>' +
        '<Data Name="ProcessID">321</Data><Data Name="Direction">%%14593</Data>' +
        '<Data Name="DestAddress">192.0.2.10</Data><Data Name="DestPort">443</Data></EventData></Event>'
    }
    $event
}

function New-GuardEventReader($Query) {
    $reader = [pscustomobject]@{ Event = (Get-GuardSecurityBoundary -FilterXPath $Query) }
    $reader.Event | Add-Member ScriptMethod Dispose {}
    $reader | Add-Member ScriptMethod Dispose {}
    $reader | Add-Member ScriptMethod ReadEvent { $this.Event; $this.Event = $null }
    $reader
}

$dir = Join-Path ([IO.Path]::GetTempPath()) ('ClaudeGuardAudit-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $dir -ItemType Directory
try {
    $warnings = [Collections.Generic.List[string]]::new()
    $cursor = @{ RecordId = 1; Started = $now.AddSeconds(-2) }
    $audit = @{ Directory = $dir; Session = 'fixture'; Cursor = $cursor; Package = $package; ReportWarning = { param($message) $warnings.Add($message) } }
    Save-GuardConnectionAudit @audit -Enforce
    Save-GuardConnectionAudit @audit -Enforce
    if ($warnings.Count -ne 1 -or $cursor.DirectConnection) { throw 'Unverifiable audit must warn once without locking.' }

    $sample = {
        @{
            ProxyPublicIPv4 = '192.0.2.11'; ProxyPublicIPv6 = ''; HostIPv6State = 'Disabled'; ProxyIPv6State = 'Disabled'
            ASN = 'AS64500'; Country = 'US'; ClashMode = 'isolated'; ClashNode = 'fixture'; ProxyEndpoint = '127.0.0.1:27897'
            DnsRoute = 'fixture'; DnsVerified = $true; ProxyVerified = $true; MihomoConfigHash = 'A' * 64
        }
    }
    $script:revoked = $false
    $script:stopped = $false
    $lease = [IO.MemoryStream]::new()
    Confirm-ClaudeGuardStrictState -StateDirectory $dir -Observe $sample -AcceptNewBaseline
    try {
        Invoke-ClaudeGuardStrictSession -StateDirectory $dir -Observe {
            param([switch]$Monitoring)
            if ($Monitoring) {
                $script:auditUnavailable = $false
                Save-GuardConnectionAudit @audit -Enforce
            }
            & $sample
        } -AcquireProxyLease { $lease } -StartClaude {} -TestRunning { $true } -StopClaude {
            $script:revoked = !$lease.CanRead
            $script:stopped = $true
        }
        throw 'The observed direct connection did not end the session.'
    } catch {
        if ($_.Exception.Message -notlike '*permitted Claude to connect outside loopback*') { throw }
    }
    $status = (Get-Content -LiteralPath (Join-Path $dir 'strict-state.json') -Raw | ConvertFrom-Json).Status
    if (!$script:revoked -or !$script:stopped -or $status -ne 'LOCKDOWN') { throw 'Direct connection did not revoke before stop and lock.' }
    'PASS: audit gaps warn, related processes are attributed, and a confirmed direct connection revokes the existing lease and locks.'
} finally {
    $evidence = Join-Path $dir 'Evidence'
    $log = Join-Path $evidence 'session-evidence.jsonl'
    [IO.File]::Delete($log)
    if ([IO.Directory]::Exists($evidence)) { [IO.Directory]::Delete($evidence) }
    foreach ($name in 'strict-state.json','strict-events.jsonl','strict-session.lock') { [IO.File]::Delete((Join-Path $dir $name)) }
    [IO.Directory]::Delete($dir)
}
