# Synthetic Security records only. Does not open the Windows Security log.
param([switch]$RealTime)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
. "$root\skill\Start-ClaudeGuardStrictBroker.ps1"
. "$root\skill\ClaudeGuardEvidence.ps1"
& {
    $probe=@{Reads=0;Closed=0;Disposed=0}
    function New-GuardEventReader($Query,[switch]$Reverse) {
        $probe.Reverse=[bool]$Reverse
        $probe.Query=$Query
        $reader=[pscustomobject]@{BatchSize=0}
        $reader|Add-Member ScriptMethod ReadEvent {
            if ($this.BatchSize -ne 1) { throw 'batch size' }
            $probe.Reads++
            if ($probe.Fail) { throw 'unavailable' }
            if ($probe.Empty) { return }
            $item=[pscustomobject]@{RecordId=99;TimeCreated=[datetime]::Now}
            $item|Add-Member ScriptMethod Dispose { $probe.Disposed++ }
            $item
        }
        $reader|Add-Member ScriptMethod Dispose { $probe.Closed++ }
        $reader
    }
    if ((Get-GuardSecurityBoundary).RecordId -ne 99 -or !$probe.Reverse) { throw 'latest' }
    $null=Get-GuardSecurityBoundary -Oldest -FilterXPath 'fixture'
    if ($probe.Reverse -or $probe.Query -ne 'fixture') { throw 'oldest' }
    foreach ($mode in 'Empty','Fail') {
        $probe[$mode]=$true
        $failed=$false
        try { $null=Get-GuardSecurityBoundary } catch { $failed=$true }
        if (!$failed) { throw 'Missing record accepted' }
    }
    if ($probe.Reads -ne 4 -or $probe.Closed -ne 4 -or $probe.Disposed -ne 2) { throw 'Boundary resource leak' }
    'PASS: log direction, missing boundary, reader errors and disposal.'
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardBatch-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory("$dir\Evidence")
$log="$dir\Evidence\session-evidence.jsonl"
$status="$dir\audit-health-fixture.jsonl"
$warnings=[Collections.Generic.List[string]]::new()
$script:GuardStats=New-GuardSummary '192.0.2.1' 443
$now=Get-Date
$script:last=2
$script:oldest=1
$script:mode='OK'
function Test-GuardConnectionAuditPolicy { $script:mode -ne 'Policy' }
function Get-GuardSecurityBoundary {
    param($LogName,$MaxEvents,[switch]$Oldest,$FilterXPath)
    if ($FilterXPath -match 'EventRecordID=(\d+)') {
        return @{RecordId=[long]$Matches[1];TimeCreated=$(if ($script:mode -eq 'Regrown') {$now.AddSeconds(3)} else {$now})}
    }
    @{RecordId=$(if($Oldest){$script:oldest}else{$script:last});TimeCreated=$now}
}
function New-GuardEventReader($Query) {
    if ($Query -notmatch 'EventRecordID > (\d+) and EventRecordID <= (\d+)') { throw 'range' }
    $list=[Collections.Generic.Queue[object]]::new()
    if ($script:mode -eq 'Overwrite') { $script:oldest=4000 }
    foreach($i in 1,2) {
        if ([int]$Matches[1] -ge $script:last -or $script:mode -in 'Missing','Overwrite') {break}
        $item=[pscustomobject]@{Id=5156;TimeCreated=$now;RecordId=$script:last;Index=$i}
        if ($script:mode -eq 'ClearEvent') { $item.Id=1102 }
        $item|Add-Member ScriptMethod Dispose {}
        $item|Add-Member ScriptMethod ToXml {
            $port=if($script:mode -eq 'Conflict' -and $this.Index -eq 2){8001}else{27897}
            $address=if($script:mode -eq 'Direct'){'192.0.2.3'}else{'127.0.0.1'}
            '<Event><EventData><Data Name="Application">\Device\Volume\AnthropicPBC.Claude_fixture\app\claude.exe</Data><Data Name="Protocol">6</Data><Data Name="Direction">%%14593</Data><Data Name="DestAddress">'+$address+'</Data><Data Name="DestPort">'+$port+'</Data></EventData></Event>'
        }
        $list.Enqueue($item)
    }
    $reader=[pscustomobject]@{Events=$list}
    $reader|Add-Member ScriptMethod ReadEvent {if($this.Events.Count){$this.Events.Dequeue()}}
    $reader|Add-Member ScriptMethod Dispose {}
    $reader
}
function Assert-Rejected([scriptblock]$Call,$Pattern='Critical audit*') {
    try { & $Call; throw 'Expected rejection' }
    catch {if ($_.Exception.Message -notlike $Pattern){throw}}
}
function New-FixtureCursor { [hashtable]::Synchronized(@{RecordId=1L;StrictAudit=$true}) }
$cursor=New-FixtureCursor
function Invoke-FixtureAudit {
    Save-GuardConnectionAudit $dir fixture $cursor 'AnthropicPBC.Claude_fixture' -ReportWarning {param($msg) $warnings.Add($msg)}
}
try {
    Assert-Rejected {Assert-GuardAuditReady $cursor}
    Invoke-FixtureAudit
    Assert-GuardAuditReady $cursor
    if ($cursor.RecordId -ne 2 -or $GuardStats.Desktop -ne 1 -or $GuardStats.Duplicates -ne 1){throw 'Initial batch not committed exactly once'}
    if (!(Test-GuardAuditAtEnd $cursor) -or $cursor.Fatal) {throw 'Healthy strict endpoint rejected'}
    $previousCommit=$cursor.Committed
    $length=[IO.FileInfo]::new($log).Length
    Invoke-FixtureAudit
    if ($cursor.Failed -or $cursor.Fatal -or $cursor.Committed -ne $previousCommit -or [IO.FileInfo]::new($log).Length -ne $length) {throw 'Idle check rewrote evidence or renewed deadline'}
    'PASS idle check keeps original cursor and commit deadline'
    $script:last=3
    $block=[IO.File]::Open($log,'Open','Read','Read')
    try {
        Invoke-FixtureAudit
        Invoke-FixtureAudit
        Assert-Rejected {Assert-GuardAuditReady $cursor}
        if (!$cursor.Failed -or $cursor.RecordId -ne 2 -or $GuardStats.Desktop -ne 1 -or $warnings.Count -ne 1){throw 'Uncommitted or repeated warning'}
        $other=[IO.File]::Open($status,'Open','Read','None')
        try {
            Invoke-FixtureAudit
            if (!$GuardStats.Gaps['独立故障记录写入失败'] -or !$cursor.Failed){throw 'Both logs unavailable'}
        } finally { $other.Dispose() }
    } finally {$block.Dispose()}
    Invoke-FixtureAudit
    Assert-GuardAuditReady $cursor
    if ($GuardStats.Desktop -ne 2 -or $GuardStats.Recoveries -ne 1 -or $cursor.RecordId -ne 3 -or $GuardStats.Gaps['关键连接审计未恢复']){throw 'Replay failed'}
    $records=@(& "$root\Read-GuardEvidence.ps1" -Path $log)
    if ($records.Count -ne 4 -or $records[-1].Type -ne 'AuditCoverage' -or $records[2].Batch -ne $records[3].Batch){throw 'Partial or duplicated commit'}
    'PASS sharing denial, suppressed repeat, both logs denied, replay, deduplication and recovery'
    $watch=[pscustomobject]@{}
    $watch|Add-Member ScriptMethod Check {}
    $audit=@{Worker=[PowerShell]::Create();Pending=$null}
    try {
        $null=$audit.Worker.AddScript({param($C) Start-Sleep -Milliseconds 150; $C.Failed=$false}).AddArgument($cursor)
        $cursor.Failed=$true
        $timer=[Diagnostics.Stopwatch]::StartNew()
        Wait-GuardAuditForRenewal $audit $cursor $watch {} {} $timer
        if ($cursor.Failed -or $timer.ElapsedMilliseconds -lt 140 -or $audit.Pending){throw 'PASS before recovery'}
        $cursor.Committed.Deadline=[DateTimeOffset]::UtcNow.AddSeconds(-1)
        Assert-Rejected {Wait-GuardAuditForRenewal $audit $cursor $watch {} {} $timer}
        Invoke-FixtureAudit
        Assert-Rejected {Assert-GuardAuditReady $cursor}
    } finally {$audit.Worker.Dispose()}
    'PASS fail-closed initial grant, renewal after recovery, expired audit cannot revive'
    foreach($case in 'Conflict','Policy','Direct','Missing','Gap'){
        $cursor=New-FixtureCursor
        $script:mode=$case
        if ($case -eq 'Direct') { $cursor.Started=$now.AddMinutes(5) }
        if ($case -eq 'Gap') {$script:oldest=3}
        if ($case -eq 'Missing') {$cursor.PendingRecords=@{'3'='expected'}}
        Invoke-FixtureAudit
        if($case -eq 'Direct'){ Assert-Rejected {Assert-GuardAuditReady $cursor} '*outside loopback*' }
        else { if (!$cursor.Fatal) {throw "No fatal flag for $case"};Assert-Rejected {Assert-GuardAuditReady $cursor} }
    }
    $cursor=New-FixtureCursor
    $script:oldest=1; $script:last=5000; $script:mode='Overwrite'
    Invoke-FixtureAudit
    if ($cursor.Fatal -ne 'RecordGap' -or $cursor.RecordId -ne 1 -or $cursor.Committed) {throw 'Evicted scan committed'}
    Assert-Rejected {Assert-GuardAuditReady $cursor}
    $script:last=3
    'PASS clock rollback, mid-scan eviction, identity conflict, disabled policy, direct connection and missing replay'
    foreach ($case in 'Regrown','ClearEvent') {
        $cursor=New-FixtureCursor
        $cursor.RecordId=500L; $cursor.LatestTime=$now
        $script:oldest=1; $script:last=1500; $script:mode=$case
        Invoke-FixtureAudit
        if ($cursor.Fatal -ne 'RecordGap' -or $cursor.RecordId -ne 500 -or $cursor.Committed) { throw "Undetected reset: $case" }
        Assert-Rejected {Assert-GuardAuditReady $cursor}
    }
    $script:last=3
    'PASS rapid regrowth with replaced anchor and Security clear event'
    $script:mode='OK'; $script:oldest=1
    & {
        function Write-GuardLines($Log,$Line) {
            if ($Line -notmatch 'AuditCoverage' -or $Line -notmatch 'WfpConnection') {throw 'Batch split'}
            if ($script:mode -eq 'DiskFull') {throw [IO.IOException]::new('disk full',-2147024784)}
            throw [UnauthorizedAccessException]::new()
        }
        foreach ($failureMode in 'DiskFull','AccessDenied') {
            $script:mode=$failureMode
            $cursor=New-FixtureCursor
            Invoke-FixtureAudit
            Assert-Rejected {Assert-GuardAuditReady $cursor}
            $expected=if ($failureMode -eq 'DiskFull') {'Commit/112'} else {'Commit/5'}
            if ($cursor.RecordId -ne 1 -or $cursor.Category -ne $expected) {throw "Unexpected category $($cursor.Category)"}
        }
    }
    'PASS simulated disk full and access denied with distinct diagnostics'
    $script:mode='OK'
    $cursor=New-FixtureCursor
    Invoke-FixtureAudit
    $cursor.Closing=$true
    $cursor.Committed.Deadline=[DateTimeOffset]::UtcNow.AddSeconds(-1)
    Invoke-FixtureAudit
    if ($cursor.Fatal) {throw 'Post-revocation cleanup treated as active lease'}
    Assert-Rejected {Assert-GuardAuditReady $cursor}
    'PASS long cleanup cannot reauthorize'

    $cursor=New-FixtureCursor
    if ($RealTime) {
        $cursor=New-FixtureCursor
        Invoke-FixtureAudit
        Assert-GuardAuditReady $cursor
        # A separate, disposable reader simulates an old monitoring tool.
        $blockingReader=Start-Job -ScriptBlock {
            param($path)
            $handle=[IO.File]::Open($path,'Open','Read','Read')
            try {'locked';Start-Sleep -Seconds 40}finally{$handle.Dispose()}
        } -ArgumentList $log
        try {
            $wait=[Diagnostics.Stopwatch]::StartNew()
            while (!$blockingReader.HasMoreData -or !(Receive-Job $blockingReader -Keep)) {
                if ($wait.Elapsed.TotalSeconds -gt 8) { throw 'Blocking reader failed to start' }
                Start-Sleep -Milliseconds 100
            }
            $script:last++
            $n=0
            do {
                Invoke-FixtureAudit
                if (!$cursor.Failed -or $cursor.RecordId -ne 3) {throw 'Lost exclusive lock or advanced cursor'}
                Assert-Rejected {Assert-GuardAuditReady $cursor}
                $n++
                Start-Sleep -Milliseconds 200
            } until (Test-GuardAuditExpired $cursor)
            Assert-Rejected {Assert-GuardConnectionAudit $cursor}
            $elapsed=$cursor.Committed.Timer.ElapsedMilliseconds
            if ($elapsed -lt 29900 -or $elapsed -gt 32000) { throw "Audit expiry at $elapsed" }
            "PASS separate blocking reader, no renewal over $n attempts, expiry at $elapsed ms"
        } finally { Stop-Job $blockingReader; Remove-Job $blockingReader }
        Invoke-FixtureAudit
        Assert-Rejected {Assert-GuardAuditReady $cursor}
    }
    $cursor=New-FixtureCursor
    [IO.File]::AppendAllText($log,'{"partial":')
    $before=[IO.FileInfo]::new($log).Length
    Invoke-FixtureAudit
    if ($cursor.Fatal -ne 'UncertainTail' -or [IO.FileInfo]::new($log).Length -ne $before){throw 'Torn tail overwritten'}
    'PASS torn tail preserved and rejected'
} finally {
    [IO.File]::Delete($log)
    [IO.File]::Delete($status)
    [IO.Directory]::Delete("$dir\Evidence")
    [IO.Directory]::Delete($dir)
}
