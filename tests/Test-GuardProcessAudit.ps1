# In-memory lifecycle events and read-only snapshot. No ETW session or WFP changes.
$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\skill\ClaudeGuardEvidence.ps1"
$pkg='AnthropicPBC.Claude_fixture'
$system='\Device\HarddiskVolume3\Windows\System32\RuntimeBroker.exe'
$app="\Device\HarddiskVolume3\WindowsApps\$pkg\app\claude.exe"
$time=[datetime]::UtcNow.AddMinutes(-1)
function Send-Boundary($Id,$Image,$Start=$true,$Stamp=$time,$ParentId=0,$PackageName=$pkg,$When=$time) {
    $fields=@{ ProcessID="$Id"; ImageName=$Image; ParentProcessID="$ParentId"; CreateTime=$Stamp.ToString('o'); PackageFullName=$PackageName }
    $null=Add-GuardProcessBoundary $history $Start $fields $When $pkg 888 $time.AddSeconds(10)
}
function Find-Boundary($Snapshot=@{}) {
    Get-GuardProcessFindings $history $Snapshot $time.AddSeconds(30) 0
}
$history=New-GuardProcessHistory
$history.ExistingRoots['901']=$time.AddMinutes(-1)
Send-Boundary 902 'C:\fixture\child.exe' $true $time 901 ''
Send-Boundary 901 'C:\fixture\unrelated.exe' $true $time 0 ''
Send-Boundary 903 'C:\fixture\other.exe' $true $time 901 ''
if ($history.Starts -ne 1 -or !$history.ById['902'] -or $history.ById['903']) {throw 'Preexisting parent reuse'}
$history=New-GuardProcessHistory
Send-Boundary 10 $app
Send-Boundary 20 'C:\private-dir\RuntimeBroker.exe' $true $time 10 ''
Send-Boundary 30 $system $true $time 0 ''
Send-Boundary 10 $app $false $time 0 $pkg $time.AddSeconds(11)
Send-Boundary 42116 $system
$items=@(Find-Boundary)
if ($history.Late -ne 1 -or $items.Count -ne 2 -or 'Tool' -notin $items.Category -or 'Windows' -notin $items.Category) {throw 'Classification or delayed exit'}
if (($items|ConvertTo-Json) -match 'private-dir|HarddiskVolume|System32') {throw 'Path in diagnostic'}
$stats=New-GuardSummary '' 0
foreach ($item in $items) { Update-GuardSummary $stats ProcessBoundary $item }
$report=(Format-GuardSummary $stats Completed fixture) -join ' '
if ($report -notmatch 'Windows 系统关联' -or $report -notmatch '外部工具' -or $report -notmatch '缺少退出事件') {throw $report}
$live=@{Ticks=$time.Ticks; Image=$system; Observed=$time.AddSeconds(20)}
function Assert-Finding($Expected) {
    $found=@(Find-Boundary @{'42116'=$live} | Where-Object PID -eq '42116')
    if ($found.Count -ne 1 -or $found[0].Reason -ne $Expected) { throw "Expected $Expected, got $($found.Reason)" }
}
Assert-Finding Alive
if (@(Get-GuardProcessFindings $history $null $time.AddSeconds(30) -1 | Where-Object Reason -eq Unverified).Count -ne 2) {throw 'Failed snapshot must remain unverified'}
if ((Get-GuardProcessCategory 'C:\private-dir\RuntimeBroker.exe' $pkg $pkg $false $false) -ne 'Unknown') {throw 'Untrusted lookalike'}
if ((Get-GuardProcessCategory 'C:\Guard\MihomoStrict.exe' $pkg '' $true $false) -ne 'Proxy') {throw 'Proxy identity'}
if ((Get-GuardProcessCategory 'C:\Claude-Data\AnthropicPBC.Claude_test\claude-code\1\claude.exe' $pkg '' $false $false) -ne 'Code') {throw 'Code identity'}
$live.Error=5
Assert-Finding Unverified
$live.Error=0
$live.Image=$app
Assert-Finding Unverified
$live.Ticks++
Assert-Finding Reused

$history=New-GuardProcessHistory
Send-Boundary 5 $app
Send-Boundary 5 $app $true $time.AddSeconds(2)
Send-Boundary 5 $app $false $time.AddSeconds(2)
Send-Boundary 7 $app $false
$items=@(Find-Boundary)
if ($history.Starts -ne $history.Stops -or $items.Count -ne 2 -or 'MissingStart' -notin $items.Reason -or 'Reused' -notin $items.Reason) {throw 'Equal totals hid mismatched instances'}
$stats=New-GuardSummary '' 0
Update-GuardSummary $stats ProcessAuditSummary @{Starts=2;Stops=2;Unresolved=2}
if (!$stats.Gaps.Count) { throw 'Missing report gap' }
Update-GuardSummary $stats ProcessAuditGap @{Reason='TraceFailed'}
if (!$stats.Gaps['进程采集失败']) { throw 'Trace failure not identified' }

Initialize-GuardProcessSnapshot
$snapshot=[GuardProcessSnapshot]::Read()
$self=$snapshot[[string]$PID]
if (!$self.Image -or $self.Ticks -ne (Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks) {throw 'Native process identity'}
$history=New-GuardProcessHistory
Send-Boundary $PID $self.Image $true ([datetime]::new($self.Ticks,[DateTimeKind]::Utc))
if ((Get-GuardProcessFindings $history $snapshot ([datetime]::UtcNow) 0).Reason -ne 'Alive') {throw 'Live process identity mismatch'}
'PASS: process identity, PID reuse, missing starts, delayed exits, access denied, redaction, live snapshot and report.'

& {
    $history=New-GuardProcessHistory
    $image="\Device\HarddiskVolume3\WindowsApps\$pkg\app\resources\cowork-svc.exe"
    Send-Boundary 21 $image $true $time 10
    $live=@{Ticks=$time.Ticks; Image=$image; Observed=$time.AddSeconds(20)}
    $snap=@{'21'=$live}
    if ((Find-Boundary $snap).CoworkServiceVerified) { throw 'Missing manager accepted' }
    function Test-GuardCoworkService($row) {
        if ($row.ParentPID -ne '10') { throw 'Wrong parent' }
        return $true
    }
    $item=Find-Boundary $snap
    if (!$item.CoworkServiceVerified) { throw 'Service association missed' }
    $stats=New-GuardSummary '' 0
    $stats.ReleaseConfirmed=$true
    Update-GuardSummary $stats ProcessBoundary $item
    Update-GuardSummary $stats ProcessAuditSummary @{Starts=1;Stops=0;Unresolved=1}
    if ((Get-GuardReportLevel $stats Completed) -ne '警告' -or
        (($stats.Boundaries.Keys -join '') -notmatch 'CoworkVMServiceStore')) { throw 'Service hid unresolved process' }
    Update-GuardSummary $stats ClaudeDirectConnection @{}
    if ((Get-GuardReportLevel $stats Completed) -ne '危险') { throw 'Service hid direct event' }
    function Test-GuardCoworkService { throw 'service unavailable' }
    $item=Find-Boundary $snap
    if ($item.CoworkServiceVerified -or $item.Reason -ne 'Alive') { throw 'Unavailable service accepted' }
    $live.Ticks++
    $item=Find-Boundary $snap
    if ($item.CoworkServiceVerified -or $item.Reason -ne 'Reused') { throw 'Reused service PID accepted' }
    'PASS: service identity diagnostics preserve process and network severity.'
}

# Use a fake trace reader and stop command. Session evidence stays in memory.
function Test-ProcessClosing([bool]$Released) {
    $buffer=[Collections.Generic.List[object]]::new()
    function Write-GuardEvidence($Directory,$Session,$Type,$Data) {
        $buffer.Add(@{Type=$Type; Data=$Data})
    }
    function New-GuardProcessReader($Path) {
        $mock=[pscustomobject]@{Items=@(Get-FixtureEvents); Index=0}
        $mock | Add-Member ScriptMethod ReadEvent { if ($this.Index -lt $this.Items.Count) { $this.Items[$this.Index++] } }
        $mock | Add-Member ScriptMethod Dispose {}
        $mock
    }
    function Get-FixtureEvents {
        foreach ($idValue in 1,2,3) {
            $event=[pscustomobject]@{Id=1;TimeCreated=$time;Number=$idValue}
            $event | Add-Member ScriptMethod ToXml {
                '<Event><EventData><Data Name="ProcessID">'+$this.Number+'</Data><Data Name="ParentProcessID">0</Data><Data Name="ImageName">'+$system+'</Data><Data Name="PackageFullName">'+$pkg+'</Data><Data Name="CreateTime">'+$time.ToString('o')+'</Data></EventData></Event>'
            }
            $event
            if ($idValue -eq 3) { continue }
            $exit=[pscustomobject]@{Id=2;TimeCreated=[datetime]::UtcNow;Number=$idValue}
            $exit | Add-Member ScriptMethod ToXml $event.ToXml.Script
            $exit
        }
    }
    $trace=@{Tool={ $global:LASTEXITCODE=0 };Name='fixture';Path=[IO.Path]::Combine([IO.Path]::GetTempPath(),[guid]::NewGuid().ToString('N')+'.etl')}
    $dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    try {
        Save-GuardProcessAudit $dir 'fixture' $trace $pkg 888 -AfterRelease:$Released
        $written = @(Get-Content -LiteralPath "$dir\Evidence\session-evidence.jsonl" -Encoding UTF8 | ConvertFrom-Json)
        if ($written.Count -ne 5 -or $written[0].Type -ne 'ProcessStarted') { throw 'Process batch missing' }
    } finally {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
    $summary=($buffer|Where-Object Type -eq ProcessAuditSummary).Data
    $details=($buffer|Where-Object Type -eq ProcessBoundary).Data
    if ($summary.Starts -ne 3 -or $summary.Stops -ne 2 -or $summary.Unresolved -ne 1 -or $details.PID -ne '3') {
        throw ('Unexpected close: ' + ($buffer | ConvertTo-Json -Depth 4 -Compress))
    }
    if ($Released) {
        if ($summary.SnapshotError -or $summary.LateExits -ne 2 -or $summary.ObservationMs -lt 950 -or $summary.ObservationMs -gt 2000) {throw 'Normal observation budget'}
    } elseif ($summary.LateExits -or $summary.ObservationMs -ge 500) {throw 'Extra wait during emergency'}
    "ObservedAfterRelease=$Released elapsed=$($summary.ObservationMs)ms"
}
Test-ProcessClosing $false
Test-ProcessClosing $true
'PASS: process closing, trace parser, normal observation and emergency skip.'
