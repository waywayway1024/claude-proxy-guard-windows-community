$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\skill'
. "$source\Start-ClaudeGuardStrictBroker.ps1"
. "$source\ClaudeGuardEvidence.ps1"
Import-Module "$source\ClaudeGuardStrict.psm1" -Force
$temp=Join-Path ([IO.Path]::GetTempPath()) ('GuardRecovery-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($temp)
$super='supervisor-'+[guid]::NewGuid().ToString('N')+'.log'
$statePath=Join-Path $temp 'strict-state.json'
$log=Join-Path $temp 'Evidence\session-evidence.jsonl'
try {
    [IO.File]::WriteAllText($statePath,'{"Version":1,"Status":"Monitoring","Baseline":{"ClashNode":"fixture"}}')
    [IO.File]::WriteAllText("$temp\$super",'2026-12-12T10:30:00.0000000Z supervision lost; verify lockdown')
    $handle=[IO.File]::Open("$temp\strict-session.lock",'CreateNew','ReadWrite','None')
    try {
        $blocked=$false
        try {Resolve-GuardInterruptedSession $temp $temp} catch {$blocked=$_.Exception.GetBaseException() -is [IO.IOException]}
        if(!$blocked -or (Get-Content $statePath -Raw|ConvertFrom-Json).Status -ne 'Monitoring'){throw 'Active session changed'}
    } finally {$handle.Dispose()}
    $record=& {
        function Get-Process {param($Name,$ErrorAction)}
        Resolve-GuardInterruptedSession $temp $temp
    }
    if ($record.Status -cne 'LOCKDOWN' -or $record.Baseline.ClashNode -cne 'fixture' -or
        (Get-Content $statePath -Raw|ConvertFrom-Json).Status -cne 'LOCKDOWN' -or
        (Get-Content "$temp\strict-events.jsonl" -Raw|ConvertFrom-Json).Type -ne 'InterruptedSession'){throw 'Recovery bypassed lock'}
    Import-GuardSupervisorLog $temp fixture
    $entries=@(Get-Content $log|ForEach-Object { $_|ConvertFrom-Json })
    if ($entries.Count -ne 1 -or $entries[0].Type -ne 'SupervisorInterrupted' -or !$entries[0].Data.LostUtc -or
        !(Test-Path "$temp\SupervisorArchive\$super")){throw 'Supervisor log not consumed exactly once'}
    'PASS active lock, interrupted recovery, baseline preservation, evidence and archive'
} finally {
    foreach($p in $statePath,$log,"$temp\$super","$temp\SupervisorArchive\$super","$temp\strict-events.jsonl","$temp\strict-session.lock"){[IO.File]::Delete($p)}
    foreach($p in "$temp\SupervisorArchive","$temp\Evidence",$temp){if([IO.Directory]::Exists($p)){[IO.Directory]::Delete($p)}}
}

$start=Get-Date
$roots=@([pscustomobject]@{Id=110001; StartTime=$start})
function New-TreeRow([int]$Number,[int]$Parent,[int]$Age){
    [pscustomobject]@{ProcessId=$Number;ParentProcessId=$Parent;CreationDate=$start.AddSeconds($Age)}
}
$snapshot=@(
    New-TreeRow 110001 5 0
    New-TreeRow 110002 110001 1
    New-TreeRow 110003 110002 2
    New-TreeRow 110004 110001 -1
    New-TreeRow 110005 9 1
)
$result=@(Get-GuardDescendantSnapshot $snapshot $roots)
if(($result.ProcessId -join ',') -cne '110002,110003'){throw 'Unexpected tree'}
$roots[0].StartTime=$start.AddSeconds(-10)
if(@(Get-GuardDescendantSnapshot $snapshot $roots).Count){throw 'Reused root matched'}
$child=Start-Process "$PSHOME\powershell.exe" -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 45'
try {
    $row=[pscustomobject]@{ProcessId=$child.Id;CreationDate=$child.StartTime.AddSeconds(-10)}
    Stop-GuardDescendant $row
    if($child.HasExited){throw 'Wrong identity terminated'}
    $row.CreationDate=$child.StartTime
    Stop-GuardDescendant $row
    if(!$child.WaitForExit(2000)){throw 'Verified child did not stop'}
} finally {if(!$child.HasExited){$child.Kill()};$child.Dispose()}
'PASS descendant selection, unrelated processes, PID reuse and disposable child termination'