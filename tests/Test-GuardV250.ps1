param([ValidateRange(1,100000)][int]$Events=513)
$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\skill\ClaudeGuardEvidence.ps1"
$script:GuardStats = New-GuardSummary 'fixture' 1
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardTest-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $dir
try {
    $cursor=@{}
    $messages=[Collections.Generic.List[string]]::new()
    $report={param($text) $messages.Add($text)}
    foreach ($i in 1..3) {
        Update-GuardSummary $GuardStats RelatedProcessAuditGap @{Reasons=@('KnownChild/Path')}
        Send-GuardAuditNotices $cursor @('critical') $report
        Send-GuardAuditNotices $cursor @('critical','other') $report
        Send-GuardAuditNotices $cursor @() $report
    }
    if ($messages.Count -ne 6 -or $messages[1] -ne 'other' -or $GuardStats.IdentityBatches -ne 3) {throw 'Alert regression'}
    function Get-GuardPreviewOwners {}
    function Get-GuardProcessRows {
        @{ProcessId=1;ParentProcessId=0;CreationDate=[datetime]::Today;ExecutablePath='C:\test\claude.exe'}
        @{ProcessId=2;ParentProcessId=1;CreationDate=[datetime]::Today.AddDays(-1);ExecutablePath=$null}
        @{ProcessId=3;ParentProcessId=1;CreationDate=[datetime]::Now;ExecutablePath=$null;IdentityError=5}
    }
    $found=Get-GuardRelatedProcesses 'C:\test' $cursor
    if ($found.Count -or $cursor.IdentityDetails['Descendant/Path'].PID -ne 3) {throw 'Identity attribution'}
    Update-GuardSummary $GuardStats ExitVerified @{Verified=$true;ExitProbeRetry=@('ok');DurationMs=50}
    Update-GuardSummary $GuardStats ProxyRoute @{Result='DialFailed'}
    Update-GuardSummary $GuardStats Lockdown @{Lease='Released';Error='exit-IP/country curl exit 35 CONNECT=200 local-TCP=0.01s TLS=0s first-byte=5s total=5s curl exit 28'}
    Save-GuardSessionIndex $dir 'fixture' $GuardStats 'Failed'
    $idx=Get-Content -LiteralPath (Get-ChildItem "$dir\Reports\*.json").FullName -Raw -Encoding UTF8|ConvertFrom-Json
    if ($idx.RetrySuccess -ne 1 -or $idx.DialFailed -ne 1 -or $idx.Level -ne '危险' -or $idx.ProbeCodes.Count -ne 2 -or $idx.Attempts.Count -ne 1) {throw 'Index contents'}
    'PASS alert recovery, identity, failure stages and JSON index'
    $log=Join-Path $dir 'batch.jsonl'
    $pending=[Collections.Generic.List[object]]::new()
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $commits=0
    for ($i=0;$i -lt $Events;$i++) {
        $pending.Add(@{Session='fixture';Type='ProcessStarted';Time=[DateTimeOffset]::UtcNow.ToString('o');Data=@{
            Image='C:\test\claude-code\fixture\claude.exe';PID=$i;ParentPID=1;Created='2026-12-22T00:00:00Z';EventUtc='2026-12-22T00:00:00Z';ExitCode=$null
        }})
        if ($pending.Count -eq 256 -or $i+1 -eq $Events) {Submit-GuardProcessBatch $log $pending; $commits++}
    }
    $timer.Stop()
    $count=0
    foreach ($line in [IO.File]::ReadLines($log)) {
        if (($line|ConvertFrom-Json).Data.PID -ne $count) { throw 'Out of order' }
        $count++
    }
    if (!$GuardStats.SeenCode -or $count -ne $Events -or $commits -ne [math]::Ceiling($Events/256)) {throw 'Lost events'}
    "PASS $count rows $commits commits writeMs=$($timer.ElapsedMilliseconds)"
    $pending.Add(@{Type='ProcessExited'})
    [IO.File]::AppendAllText($log,'broken')
    $rejected=$false
    try {Submit-GuardProcessBatch $log $pending} catch {$rejected=$true}
    if (!$rejected -or $pending.Count -ne 1) {throw 'Uncommitted batch lost'}
    'PASS rejected torn tail'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}