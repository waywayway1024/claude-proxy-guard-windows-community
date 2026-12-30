$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$path=Join-Path ([IO.Path]::GetTempPath()) ('GuardReplay-'+[guid]::NewGuid().ToString('N')+'.jsonl')
function Measure-Fixture { & "$root\Measure-GuardEvidence.ps1" -Path $path -Session fixture }
function Add-Fixture($Text) { [IO.File]::AppendAllText($path,$Text+[Environment]::NewLine) }
function New-FixtureEvent($Id,$Port=27897) {
    '{"Session":"fixture","Type":"WfpConnection","Data":{"RecordId":'+$Id+',"EventId":5156,"Time":"2026-01-01T00:00:00Z","Fields":{"Direction":"%%14593","Protocol":"6","DestAddress":"127.0.0.1","Application":"\\AnthropicPBC.Claude_fixture\\app\\claude.exe","ProcessID":1,"SourceAddress":"127.0.0.1","SourcePort":"1234","DestPort":'+$Port+'}}}'
}
try {
    $rows=[Text.StringBuilder]::new()
    $null=$rows.AppendLine('{"Session":"fixture","Type":"SessionStarted"}')
    for ($i=1;$i -le 14507;$i++) { $null=$rows.AppendLine((New-FixtureEvent $i)) }
    for ($i=1;$i -le 42;$i++) { $null=$rows.AppendLine((New-FixtureEvent $i)) }
    $null=$rows.AppendLine('{"Session":"fixture","Type":"AuditCoverage","Data":{"FromRecordId":0,"ToRecordId":14507,"MatchedEvents":14507}}')
    [IO.File]::WriteAllText($path,$rows.ToString())
    $m=Measure-Fixture
    if ($m.Unique -ne 14507 -or $m.Duplicate -ne 42 -or $m.Raw -ne 14549 -or $m.Conflicts -or $m.CountDelta -or $m.DesktopProxy -ne 14507){throw 'Replay totals'}
    'PASS replay 14549 => 14507 unique + 42 duplicates'
    if ($null -ne $m.AfterRelease) { throw 'Missing cutoff incorrectly classified as zero' }
    [IO.File]::WriteAllText($path,'')
    Add-Fixture ((New-FixtureEvent 1).Replace('"Time":"2026-01-01T00:00:00Z",',''))
    Add-Fixture (New-FixtureEvent 2)
    Add-Fixture '{"Session":"fixture","Type":"ProxyRoute","Data":{"Result":"DialFailed","Source":"127.0.0.1:1234"}}'
    Add-Fixture '{"Session":"fixture","Type":"ProxyRoute","Data":{"Result":"Forwarded","ObservedUtc":"bad"}}'
    Add-Fixture '{"Session":"fixture","Type":"Lockdown","Data":{"LeaseReleasedUtc":"2026-01-01T00:00:00Z"}}'
    $m=Measure-Fixture
    if ($m.AfterRelease.MissingTimes -ne 2 -or $m.UnknownOrigin -ne 1 -or $m.AfterRelease.LocalAllowed -ne 1) {throw 'Missing timestamps misclassified'}
    'PASS missing and invalid timestamps stay unknown'
    [IO.File]::WriteAllText($path,'')
    Add-Fixture (New-FixtureEvent 1)
    Add-Fixture '{"Session":"fixture","Type":"ProxyRoute","Data":{"Result":"Forwarded","Source":"127.0.0.1:1234","ObservedUtc":"2026-01-01T00:00:01Z"}}'
    Add-Fixture '{"Session":"fixture","Type":"Lockdown","Data":{"LeaseReleasedUtc":"2025-12-31T16:00:00-08:00"}}'
    $m=Measure-Fixture
    if ($m.AfterRelease.LocalAllowed -ne 1 -or $m.AfterRelease.Forwarded -ne 1 -or $m.AfterRelease.PossibleDesktop -ne 1) { throw 'Late release marker' }
    [IO.File]::WriteAllText($path,'')
    Add-Fixture ((New-FixtureEvent 1).Replace('5156','5157').Replace('127.0.0.1','2001:db8::1'))
    Add-Fixture ((New-FixtureEvent 2).Replace('5156','5157').Replace('127.0.0.1','::ffff:127.0.0.1'))
    Add-Fixture ((New-FixtureEvent 3).Replace('127.0.0.1','invalid'))
    $m=Measure-Fixture
    if ($m.NonLoopbackBlocked -ne 1 -or $m.NonLoopbackAllowed -or $m.DesktopProxy -or !$m.CoverageErrors) { throw 'Blocked or malformed destination misclassified' }
    [IO.File]::WriteAllText($path,'')
    Add-Fixture (New-FixtureEvent 1)
    Add-Fixture (New-FixtureEvent 1 8001)
    Add-Fixture '{"Session":"fixture","Type":"AuditCoverage","Data":{"FromRecordId":0,"ToRecordId":2,"MatchedEvents":2}}'
    Add-Fixture '{"Session":"fixture","Type":"ProxyRoute","Data":{"Result":"DialFailed","Source":"127.0.0.1:1234","ObservedUtc":"2026-01-01T00:00:05Z"}}'
    Add-Fixture '{"Session":"fixture","Type":"ProxyRoute","Data":{"Result":"DialFailed","Source":"127.0.0.1:1234","ObservedUtc":"2026-01-01T00:05:00Z"}}'
    Add-Fixture '{"Session":"fixture","Type":"ExitVerified","Data":{"ASN":"AS123","AsnSources":{"Team Cymru":"AS123","RIPEstat":"AS123","RouteViews":"AS456"}}}'
    Add-Fixture '{"Session":"fixture","Batch":"unfinished","Type":"RelatedProcessConnection","Data":{"Role":"PreviewListener"}}'
    [IO.File]::AppendAllText($path,'{"Session":"fixture"')
    $m=Measure-Fixture
    if ($m.Conflicts -ne 1 -or $m.CountDelta -ne -1 -or $m.UncommittedBatches -ne 1 -or !$m.CoverageErrors -or $m.AsnConflict -ne 1 -or $m.PossibleDesktop -ne 1 -or $m.UnknownOrigin -ne 1 -or $m.PreviewListener -ne 1 -or $m.ExternalDescendant) {throw 'Incomplete evidence went undetected'}
    'PASS missing record, conflicting record, torn/uncommitted batch, conflicting ASN, stale port and preview attribution'
    $cursor=@{}
    $null=& "$root\Read-GuardEvidence.ps1" -Path $path -Cursor $cursor -Raw
    Add-Fixture ',"Type":"SessionEnded"}'
    $tail=@(& "$root\Read-GuardEvidence.ps1" -Path $path -Cursor $cursor)
    if ($tail.Count -ne 1 -or $tail[0].Type -ne 'SessionEnded') {throw 'Partial line dropped or replayed twice'}
    'PASS incremental resume after split record'
    $worker=[PowerShell]::Create()
    try {
        $null=$worker.AddScript({
            param($file)
            Start-Sleep -Milliseconds 180
            [IO.File]::WriteAllText($file,'{"Session":"fixture","Type":"NewGeneration"}'+[Environment]::NewLine)
        }).AddArgument($path)
        Add-Fixture '{"Session":"fixture","Type":"BeforeRotation"}'
        [IO.File]::Move($path,$path+'.1')
        $pending=$worker.BeginInvoke()
        $result=@(& "$root\Read-GuardEvidence.ps1" -Path $path -Cursor $cursor)
        $null=$worker.EndInvoke($pending)
        if (($result.Type -join ',') -ne 'BeforeRotation,NewGeneration') {throw 'Rotation lost a record'}
        'PASS non-following reader survives missing active name and reads both generations once'
    } finally { $worker.Dispose() }
} finally { [IO.File]::Delete($path); [IO.File]::Delete($path+'.1') }
