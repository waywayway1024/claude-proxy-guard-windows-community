$ErrorActionPreference = 'Stop'
$skill = Join-Path $PSScriptRoot '..\skill'
. (Join-Path $skill 'Start-ClaudeGuardStrictBroker.ps1')
. (Join-Path $skill 'ClaudeGuardEvidence.ps1')
Import-Module (Join-Path $skill 'ClaudeGuardIsolated04.psm1') -Force
Import-Module (Join-Path $skill 'ClaudeGuardStrict.psm1') -Force

$dir = Join-Path ([IO.Path]::GetTempPath()) ('GuardEdges-' + [guid]::NewGuid().ToString('N'))
$root = Join-Path $dir 'claude-code'
$spare = $root + '-spare'
$exe = Join-Path $spare 'claude.exe'
try {
    $null = [IO.Directory]::CreateDirectory($spare)
    [IO.File]::WriteAllText($exe, 'fixture')
    Assert-GuardCodePaths $root @($exe)
    try { Assert-GuardCodePaths $root @(); throw 'Spare update missed' }
    catch { if ($_.Exception.Message -notlike 'Claude Code installation changed*') { throw } }
    $fields = @{ Application = '\Device\HarddiskVolume2\Claude-Data\AnthropicPBC.Claude_fixture\claude-code-spare\claude.exe'
        Direction = '%%14593'; DestAddress = '192.0.2.10' }
    if ((Get-GuardConnectionFinding 5156 $fields fixture @{} (Get-Date)) -ne 'ClaudeDirectConnection') { throw 'Spare connection missed' }

    & {
        $script:count = 0
        function Get-Process { if (++$script:count -le 2) { [pscustomobject]@{ Path = $exe } } }
        Wait-GuardCodeExit @($exe)
        if ($script:count -ne 3) { throw 'Exit grace missed' }
        function Get-Process { [pscustomobject]@{ Path = $exe } }
        try { Wait-GuardCodeExit @($exe); throw 'Lingering child accepted' }
        catch { if ($_.Exception.Message -notlike 'Claude Code was still running*') { throw } }
    }
    & {
        function Get-GuardSecurityBoundary { param([switch]$Oldest,$FilterXPath)
            @{ RecordId = $(if ($Oldest) { 1 } else { 10001 }); TimeCreated = (Get-Date).AddSeconds(-30) }
        }
        function New-GuardEventReader {
            $r = [pscustomobject]@{ Empty = $true }
            $r | Add-Member ScriptMethod ReadEvent {}
            $r | Add-Member ScriptMethod Dispose {}
            $r
        }
        $cursor = @{ RecordId = 10001 }
        Save-GuardConnectionAudit -Directory $dir -Session fixture -Cursor $cursor -Package fixture
        if ($cursor.LastWarning -or !$cursor.LatestTime) { throw 'Idle log reported as backlog' }
    }
} finally {
    [IO.File]::Delete($exe)
    [IO.File]::Delete((Join-Path $dir 'Evidence\session-evidence.jsonl'))
    foreach ($folder in $spare,(Join-Path $dir 'Evidence'),$dir) {
        if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder) }
    }
}
& (Get-Module ClaudeGuardIsolated04) {
    function Get-Process { param($Id)
        if ($Id -eq 41) { throw 'unknown' }
        @{ Path = $(if ($Id -eq 42) { 'C:\Program Files\Google\Chrome\Application\chrome.exe' } else { 'C:\Test\ProbeCurl.exe' })
           StartTime = (Get-Date).AddSeconds(-10) }
    }
    $now = [DateTimeOffset]::UtcNow
    $live=@{'42'=@{Since=$now.AddSeconds(-2);Until=$now}}
    if (!(Find-IsolatedDnsProcess @{} $live '42' $now.AddSeconds(-1)) -or (Find-IsolatedDnsProcess @{} $live '42' $now)) { throw 'DNS identity outlived proxy' }
    if (!(Test-ExternalBrowserDns @('42') 8 $now)) { throw 'Browser not attributed' }
    if ((Test-ExternalBrowserDns @('41') 42 $now) -or (Test-ExternalBrowserDns @('42','43') 8 $now) -or
        (Test-ExternalBrowserDns @() 42 ($now.AddSeconds(-30)))) { throw 'Uncertain DNS identity exempted' }
}
& (Get-Module ClaudeGuardStrict) {
    $sample = @{ ExitCode = 35; Lines = @('peer=:-1 status=000','probe-details: CONNECT=200 TLS=0.000000s curl-error=schannel: failed to receive handshake, SSL/TLS connection failed') }
    if (!(Test-StrictTransportRetry $sample 27897) -or (Test-StrictTransportRetry $sample 17897)) { throw 'Isolated retry condition failed' }
    $sample.ExitCode = 60
    if (Test-StrictTransportRetry $sample 27897) { throw 'Certificate failure retried' }
}
'PASS: spare paths, direct connection, exit grace/timeout, idle audit, browser attribution and TLS retry boundaries.'
