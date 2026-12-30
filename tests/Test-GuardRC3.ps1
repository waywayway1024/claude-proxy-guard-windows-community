$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root\skill\ClaudeGuardStrict.psm1" -Force
. "$root\skill\ClaudeGuardEvidence.ps1"
& (Get-Module ClaudeGuardStrict) {
    foreach ($late in $true,$false) {
        $child=[pscustomobject]@{HasExited=$false;Late=$late;Disposed=$false}
        $child|Add-Member ScriptMethod Kill {$this.HasExited=$this.Late; throw 'fixture access denied'}
        $child|Add-Member ScriptMethod WaitForExit {return $true}
        $child|Add-Member ScriptMethod Dispose {$this.Disposed=$true}
        $denied=$false
        try {Close-StrictProbeChildren @{fixture=@{Process=$child;Inspected=$true}} 27897 $null}
        catch {if ($_.Exception.Message -notmatch 'fixture access denied') {throw}; $denied=$true}
        if ($denied -eq $late -or !$child.Disposed) {throw 'Incorrect Kill race handling'}
    }
}
'PASS natural exit vs unconfirmed kill failure'
. "$root\skill\Start-ClaudeGuardStrictBroker.ps1"
$stateDir=Join-Path ([IO.Path]::GetTempPath()) ('GuardStart-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($stateDir)
try {
    $marker="$stateDir\strict-session.lock"
    [IO.File]::WriteAllText("$stateDir\strict-state.json",'{"Version":1,"Status":"Ready"}')
    $busy=[IO.File]::Open($marker,'CreateNew','ReadWrite','None')
    try {
        Get-GuardStartupState $stateDir
        throw 'Ready ignored active lock'
    } catch {if ($_.Exception.Message -notmatch '上一轮保护仍在收尾') {throw}}
    finally {$busy.Dispose()}
    if ((Get-GuardStartupState $stateDir).Status -ne 'Ready') {throw 'Idle denied'}
    [IO.File]::WriteAllBytes($marker,[byte[]]@(0))
    if ((Get-GuardStartupState $stateDir).Status -ne 'LOCKDOWN') {throw 'Fallback marker ignored'}
    if ((Get-Content "$stateDir\strict-state.json" -Raw|ConvertFrom-Json).Status -ne 'Ready') {throw 'Preflight changed state'}
} finally {
    [IO.File]::Delete($marker)
    [IO.File]::Delete("$stateDir\strict-state.json")
    [IO.Directory]::Delete($stateDir)
}
'PASS controller and migration read-only lock preflight'
$stats=New-GuardSummary '' 0
Update-GuardSummary $stats ObservationCleanupFailed @{Error='Conflicting BGP origin ASN evidence.'}
if ($stats.OriginConflict -ne 1 -or $stats.ProbeIssues.Conflict -ne 1 -or (Get-GuardReportLevel $stats Completed) -ne '危险') {throw 'BGP conflict hidden'}
$path=Join-Path ([IO.Path]::GetTempPath()) ('GuardRC3-'+[guid]::NewGuid().ToString('N')+'.jsonl')
try {
    foreach ($port in 443,$null) {
        $lines=@(
            @{Type='SessionStarted'}
            @{Type='IsolatedProxyStarted';Data=@{Ingress='192.0.2.10';IngressPort=$port}}
            @{Type='ObservationCleanupFailed';Data=@{Error='Conflicting BGP origin ASN evidence.'}}
            foreach ($i in 1,2,3,3,4) {
                $image=if ($i -eq 1) {'\ProbeCurl.exe'} else {'\MihomoStrict.exe'}
                $destPort=if ($i -eq 3) {444} else {443}
                $dest=if ($i -eq 4) {'::ffff:127.0.0.1'} else {'192.0.2.10'}
                @{Type='WfpConnection';Data=@{RecordId=$i;EventId=5156;Fields=@{Application=$image;DestAddress=$dest;DestPort=$destPort;Protocol=6;Direction='%%14593'}}}
            }
        )
        [IO.File]::WriteAllLines($path,[string[]]@($lines | ForEach-Object {$_.Session='fixture';$_|ConvertTo-Json -Depth 6 -Compress}))
        $result=& "$root\Measure-GuardEvidence.ps1" -Session fixture -Path $path
        if ($result.OriginConflict -ne 1 -or $result.Duplicate -ne 1) {throw 'Replay lost conflict or duplicate'}
        if ($port) {
            if ($result.Unexpected -ne 2 -or $result.IngressUnverified) {throw 'New WFP scope'}
        } elseif ($result.Unexpected -ne 1 -or $result.IngressUnverified -ne 2) {throw 'Legacy unknown ingress counted as conflict'}
    }
} finally {[IO.File]::Delete($path)}
'PASS BGP conflict and WFP replay, including duplicates and legacy ingress'
