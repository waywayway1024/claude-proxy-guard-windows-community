# In-memory only. Intercept the JSONL batch before persistence.
$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\skill\ClaudeGuardEvidence.ps1"
$t=[datetime]::Parse('2026-12-28T05:08:00Z').ToUniversalTime()
$birth=$t.AddSeconds(-1).ToString('o')
function Test-Span($Case,$Expected) {
    $stats=New-GuardSummary '' 0
    $sample=@{PID=77;ParentPID=25;Api='OpenProcess';ErrorCode=87;SnapshotUtc=$t.ToString('o')
        LookupFailedUtc=$t.AddMilliseconds(30).ToString('o');ObservedUtc=$t.AddSeconds(1).ToString('o')}
    $exit=$t.AddMilliseconds(15)
    $p='25'
    $start=$birth
    switch($Case){
        WrongParent {$p='26'}
        WrongBirth {$start=$t.AddSeconds(-2).ToString('o')}
        Invalid {$sample.LookupFailedUtc='invalid'}
        Inverted {$sample.LookupFailedUtc=$t.AddTicks(-1).ToString('o')}
        Premature {$exit=$t.AddTicks(-1)}
        AfterLookup {$exit=$t.AddMilliseconds(31)}
        Legacy {$sample.Remove('LookupFailedUtc');$exit=$t.AddMilliseconds(31)}
        LateBirth {$start=$t.AddTicks(1).ToString('o')}
        OtherApi {$sample.Api='Other'}
        Known {$sample.Created=$birth}
        AtLookup {$exit=$t.AddMilliseconds(30)}
        AtSnapshot {$exit=$t}
    }
    Update-GuardSummary $stats RelatedProcessAuditGap @{Samples=@($sample);Reasons=@('Descendant/Path')}
    if($Case -ne 'MissingStart'){Add-GuardSnapshotStart $stats '77' $p $start}
    if($Case -eq 'Reuse'){Add-GuardSnapshotStart $stats '77' '99' $t.ToString('o')}
    $created=if($Case -eq 'LateBirth'){$start}else{$birth}
    foreach($i in 1,2){Compare-GuardExitTime $stats @{ProcessID='77';CreateTime=$created} $exit}
    if($stats.SnapshotMatches -ne $Expected -or $stats.SnapshotMultiple -or !$stats.Gaps.Count -or
       $stats.CandidateCount -ne 1 -or $stats.NearbyExits -ne 1){throw "span failed: $Case"}
    if($Case -eq 'Valid'){
        Add-GuardSnapshotStart $stats '77' '25' $t.AddTicks(-1).ToString('o')
        Compare-GuardExitTime $stats @{ProcessID='77';CreateTime=$t.AddTicks(-1).ToString('o')} $exit.AddTicks(1)
        if($stats.SnapshotMultiple -ne 1 -or $stats.AmbiguousExits -ne 1 -or !$stats.Gaps.Count){throw 'multiple'}
    }
}
foreach($case in 'Valid','Legacy','AtLookup','AtSnapshot'){Test-Span $case 1}
foreach($case in 'WrongParent','WrongBirth','Invalid','Inverted','Premature','AfterLookup','LateBirth','OtherApi','Known','MissingStart','Reuse'){Test-Span $case 0}
function Write-GuardLines($Log,$Text){$script:captured=$Text}
$rows=[Collections.Generic.List[object]]::new()
$special="C:\目录\quoted""<'>&\"+[char]13+[char]10+[char]9+'file.exe'
$rows.Add(@{Time=$birth;Session='demo';Type='ProcessStarted';Data=@{PID='77';Created=$birth;Image=$special;ExitCode=$null}})
$rows.Add(@{Time=$birth;Session='demo';Type='ProcessExited';Data=@{PID='77';Created=$birth;Image='';ExitCode='0'}})
Submit-GuardProcessBatch 'mock' $rows
$records=@($captured.Split([char]10)|Where-Object {$_.Trim()}|ForEach-Object {ConvertFrom-Json -InputObject $_})
if($rows.Count -or $records.Count -ne 2 -or $records[0].Data.Image -cne $special -or
    $null -ne $records[0].Data.ExitCode -or $records[1].Data.ExitCode -isnot [string] -or
    $records[1].Data.ExitCode -cne '0' -or $records[1].Data.Image -cne ''){throw 'JSONL round trip'}
'PASS B08 snapshot correlation, ambiguous PID reuse, fail-closed gaps, JSONL fidelity'