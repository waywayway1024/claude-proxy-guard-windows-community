# Offline only. All state, event and lease objects are disposable fixtures.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module "$root\skill\ClaudeGuardStrict.psm1" -Force
. "$root\skill\ClaudeGuardEvidence.ps1"
& (Get-Module ClaudeGuardStrict) {
    $cts=[Threading.CancellationTokenSource]::new()
    function Invoke-FakeCurl {
        $cts.Cancel()
        Set-Variable LASTEXITCODE 7 -Scope 1
        'peer=192.0.2.3:80 status=000'
    }
    try {
        Invoke-StrictProxyHttps Invoke-FakeCurl 'https://fixture.invalid' @() 27897 10 'exit-IP/country' -Cancellation $cts.Token
        throw 'Missing conflict'
    } catch {if ($_.Exception.Message -notlike 'Unexpected proxy peer*') {throw}}
    finally {$cts.Dispose()}
    try {throw 'original failure'} catch {$primary=$_}
    try {
        Close-StrictProbeChildren @{fake=@{Process=$null}} 27897 $primary
        throw 'Missing primary'
    } catch {if ($_.Exception.Message -ne 'original failure' -or !$_.Exception.Data['CleanupFailure']) {throw}}
}
$stats=New-GuardSummary '' 0
Update-GuardSummary $stats ObservationCleanupFailed @{Error='Unexpected proxy peer in ASN retry.'}
if ($stats.ProbeIssues.Conflict -ne 1 -or (Get-GuardReportLevel $stats Completed) -ne '危险') {throw 'Conflict downgrade'}
'PASS primary failure and conflict precedence'
$null=New-GuardProxyAudit
foreach ($pair in @(@('由于目标计算机积极拒绝','Refused'),@('远程主机强迫关闭','Reset'),@('unexpected EOF','Eof'),@('连接超时','Timeout'))) {
    if ([ClaudeGuardProxyAudit]::ClassifyFailure($pair[0]) -ne $pair[1]) {throw 'Failure label'}
}
$at=[datetime]::UtcNow
$born=[datetime]::Parse('2026-12-01T00:00:00Z').ToUniversalTime()
foreach ($t in $null,$born,$born) {
    Add-GuardIdentityExample $stats @{Examples=@{'Descendant/Path'=@{PID=7;ErrorCode=87;Cim=$true;Created=$t}}} $at
}
foreach ($i in 1,2) {Compare-GuardExitTime $stats @{ProcessID=7;CreateTime=$born.AddTicks(9).ToString('o')} $at}
if ($stats.NearbyExits -ne 1 -or $stats.TimeOnlyExits -or $stats.ExitCandidates['7'].Count -ne 2) {throw 'Duplicate exit or CIM precision'}
foreach ($cim in $false,$true) {
    $boundary=New-GuardSummary '' 0
    Add-GuardIdentityExample $boundary @{Examples=@{'Descendant/Path'=@{PID=7;ErrorCode=87;Cim=$cim;Created=$born}}} $at
    $delta=if ($cim) {10} else {1}
    Compare-GuardExitTime $boundary @{ProcessID=7;CreateTime=$born.AddTicks($delta).ToString('o')} $at
    if ($boundary.NearbyExits) {throw 'Birth precision widened'}
}
'PASS PID deduplication, microsecond precision and failure labels'
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardRC2-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($dir)
$sample=@{
    ProxyPublicIPv4='192.0.2.10';HostIPv6State='Disabled';ProxyIPv6State='Disabled';ProxyPublicIPv6=''
    ASN='AS64501';Country='US';ClashMode='isolated';ClashNode='fixture';ProxyEndpoint='127.0.0.1:27897'
    DnsRoute='fixture';MihomoConfigHash='A'*64;DnsVerified=$true;ProxyVerified=$true
}
try {
    Confirm-ClaudeGuardStrictState $dir {$sample} -AcceptNewBaseline
    $seen=@{}
    $params=@{
        StateDirectory=$dir;Observe={throw 'synthetic preflight failure'};AcquireProxyLease={throw 'unexpected lease'}
        StartClaude={};StopClaude={};TestRunning={$false}
        RecordEvidence={param($kind,$data) if ($kind -eq 'Lockdown') {$seen.Result=$data}}
    }
    # Hold the state file only after the preflight marker has been committed.
    $params.Observe={
        $seen.Reader=[IO.File]::Open("$dir\strict-state.json",'Open','Read','Read')
        throw 'synthetic preflight failure'
    }
    $blocked=[IO.File]::Open("$dir\strict-events.jsonl",'Open','Read','None')
    try {
        Invoke-ClaudeGuardStrictSession @params
        throw 'Unexpected success'
    } catch {if ($_.Exception.Message -ne 'synthetic preflight failure') {throw}}
    finally {if($seen.Reader){$seen.Reader.Dispose()};$blocked.Dispose()}
    $params.Observe={throw 'synthetic preflight failure'}
    if (!$seen.Result.StateError -or !$seen.Result.EventError -or $seen.Result.MarkerError) {throw 'Lockdown callback incomplete'}
    try {Invoke-ClaudeGuardStrictSession @params;throw 'Stale Ready accepted'}
    catch {if ($_.Exception.Message -notmatch 'LOCKDOWN') {throw}}
    Confirm-ClaudeGuardStrictState $dir {$sample}
    $handle=[IO.File]::Open("$dir\strict-session.lock",'Open','ReadWrite','None')
    try {
        try {Invoke-ClaudeGuardStrictSession @params -SessionLock $handle}
        catch {if ($_.Exception.Message -ne 'synthetic preflight failure') {throw}}
        if (!$handle.CanWrite -or $handle.Length) {throw 'Borrowed lock prematurely closed'}
        try {$other=[IO.File]::OpenRead($handle.Name);$other.Dispose();throw 'Session lock overlap'}
        catch [IO.IOException] {}
    } finally {$handle.Dispose()}
    'PASS state and event write failures, persistent denial and lock ownership'
    $script:GuardStats=New-GuardSummary '' 0
    [IO.File]::WriteAllText("$dir\Evidence",'fixture')
    try {
        Write-GuardEvidence $dir fixture ObservationCleanupFailed @{Error='Unexpected proxy peer'} -WarningAction SilentlyContinue
        Write-GuardEvidence $dir fixture Lockdown $seen.Result -WarningAction SilentlyContinue
        if (!$GuardStats.Locked -or !$GuardStats.Unexpected -or !$GuardStats.Gaps['审计写入失败']) {throw 'Evidence outage downgraded severity'}
    } finally {[IO.File]::Delete("$dir\Evidence")}
    $lines=@(
        '{"Type":"SessionStarted"}'
        '{"Type":"ExitVerified","Data":{"Verified":true,"ProbeStages":{"ExitMs":12}}}'
        '{"Type":"ObservationCancelled"}'
        '{"Type":"ProxyRoute","Data":{"Result":"DialFailed","FailureKind":"Eof","Chain":"unknown"}}'
        '{"Type":"CodeUpdateReview","Data":{"Kind":"fixture"}}'
        '{"Time":"2026-12-01T00:00:03Z","Type":"RelatedProcessAuditGap","Data":{"Examples":{"Descendant/Path":{"PID":7,"ErrorCode":87}}}}'
        '{"Type":"ProcessExited","Data":{"PID":7,"EventUtc":"2026-12-01T00:00:02Z"}}'
    )
    [IO.File]::WriteAllLines("$dir\test.jsonl",[string[]]($lines -replace '^\{','{"Session":"fixture",'))
    $m=& "$root\Measure-GuardEvidence.ps1" -Path "$dir\test.jsonl" -Session fixture
    if ($m.StageTotals.ExitMs.SumMs -ne 12 -or !$m.ProbeCancelled -or $m.DialReasons.Eof -ne 1 -or $m.Unexpected -ne 1 -or $m.UpdateKind -ne 'fixture' -or $m.TimeOnlyExits -ne 1) {throw 'Offline diagnostic mismatch'}
    'PASS rc.2 offline replay fields'
} finally {
    foreach ($name in 'strict-state.json','strict-session.lock','strict-events.jsonl','test.jsonl') {[IO.File]::Delete("$dir\$name")}
    [IO.Directory]::Delete($dir)
}
