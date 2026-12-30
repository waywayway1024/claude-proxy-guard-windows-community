$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\skill\ClaudeGuardEvidence.ps1"
Import-Module "$PSScriptRoot\..\skill\ClaudeGuardStrict.psm1" -Force
$bad=@()
$c=@{Closing=$true;StrictAudit=$true;Failed=$true}
try { Assert-GuardConnectionAudit $c; $bad+='closing' } catch {if($_ -notmatch 'Critical audit'){throw}}
$c=@{}
foreach($number in 3,4,4){
    Set-GuardIdentityGap $c @{ProcessId=$number;ParentProcessId=2;IdentityError=87;IdentityApi='OpenProcess'} Descendant
}
Set-GuardIdentityGap $c @{ProcessId=5;ParentProcessId=2;IdentityError=87;IdentityApi='OpenProcess'} KnownChild
if($c.IdentitySamples.Count -ne 3){$bad+='identity'}
if(!(Get-Command New-GuardProcessReader -ErrorAction SilentlyContinue)){$bad+='stream'}
if($bad){throw "Missing safeguards: $bad"}

. "$PSScriptRoot\..\skill\Start-ClaudeGuardStrictBroker.ps1"
$stats=New-GuardSummary '' 0
$d=@{Reasons=@($c.IdentityDetails.Keys); Examples=$c.IdentityDetails; Samples=$c.IdentitySamples}
$d=$d|ConvertTo-Json -Depth 8|ConvertFrom-Json
Update-GuardSummary $stats RelatedProcessAuditGap $d
if($stats.IdentityErrors.'87' -ne 3 -or $stats.IdentityApis.OpenProcess -ne 3 -or $stats.CandidateCount -ne 3 -or
    $null -ne $d.Samples[0].Created -or !$stats.Gaps.Count){throw 'Lost sample, unknown birth or API'}
foreach($number in 6..70){Set-GuardIdentityGap $c @{ProcessId=$number;IdentityError=87} Descendant}
if($c.IdentitySamples.Count -ne 64 -or $c.IdentityOmitted -ne 4){throw 'Sample bound'}
'PASS identity per role/PID, dedupe, JSON round trip, omitted counter'

$sample=@{
    ProxyPublicIPv4='192.0.2.10';HostIPv6State='Disabled';ProxyIPv6State='Disabled';ProxyPublicIPv6=''
    ASN='AS64501';Country='US';ClashMode='isolated';ClashNode='fixture';ProxyEndpoint='127.0.0.1:27897'
    DnsRoute='fixture';MihomoConfigHash='A'*64;DnsVerified=$true;ProxyVerified=$true
}
function Test-GuardAuditAtEnd { return $case -eq 'SameBoundary' }
function Save-GuardConnectionAudit($Cursor,[switch]$Enforce) {
    if (!$Enforce) {throw 'Not enforced'}
    $Cursor.Read=$true
    if ($case -eq 'Direct') { $Cursor.DirectConnection=@{Fields=@{DestAddress='192.0.2.9';DestPort=443};RecordId=17} }
    if ($case -in 'Failed','Marker') { $Cursor.Failed=$true }
    if ($case -eq 'Fatal') { $Cursor.Fatal='RecordGap' }
    Assert-GuardConnectionAudit $Cursor
}
foreach($case in 'Normal','SameBoundary','Direct','Failed','Fatal','Marker','CleanupFailed','NoCommit') {
    $dir=Join-Path ([IO.Path]::GetTempPath()) ('SelfAudit-'+[guid]::NewGuid().ToString('N'))
    $null=[IO.Directory]::CreateDirectory($dir)
    $lease=[IO.MemoryStream]::new()
    $blocked=$handle=$null
    try {
        Confirm-ClaudeGuardStrictState $dir {$sample} -AcceptNewBaseline
        $handle=[IO.File]::Open("$dir\strict-session.lock",'Open','ReadWrite','None')
        $pending=@{}
        $seen=@{}
        $record={param($kind,$data) if($kind -eq 'Lockdown'){$seen.Result=$data}}
        Invoke-ClaudeGuardStrictSession -SessionLock $handle -PendingAudit $pending -StateDirectory $dir -Observe {$sample} -AcquireProxyLease {$lease} -StartClaude {} -TestRunning {$false} -StopClaude {} -RecordEvidence $record
        $file="$dir\strict-state.json"
        if($lease.CanRead -or (Get-Content $file -Raw|ConvertFrom-Json).Status -ne 'Monitoring'){throw 'Premature Ready or live lease'}
        if($case -eq 'Marker'){$blocked=[IO.File]::Open($file,'Open','Read','Read')}
        $cursor=@{Closing=$true;StrictAudit=$true;Committed=($case -ne 'NoCommit')}
        $result=if($case -eq 'CleanupFailed'){'CleanupFailed'}else{'Completed'}
        $errorText=$null
        try {Complete-GuardBrokerAudit $dir $pending $handle @{Cursor=$cursor} $result $record}
        catch {$errorText=$_.Exception.Message}
        $status=(Get-Content $file -Raw|ConvertFrom-Json).Status
        if($case -in 'Normal','SameBoundary'){
            if($errorText -or $status -ne 'Ready' -or $seen.Result -or [bool]$cursor.Read -ne ($case -eq 'Normal')){throw "Unexpected $case $status $errorText"}
        }else{
            if(!$errorText -or !$seen.Result -or $seen.Result.Lease -ne 'Released'){throw "Missing denial $case $errorText"}
            if($case -eq 'Direct' -and $errorText -notlike '*permitted Claude*'){throw 'Wrong reason'}
            if($case -eq 'Marker'){
                if(!$seen.Result.StateError -or $handle.Length -ne 1){throw 'Missing fallback marker'}
            }elseif($status -ne 'LOCKDOWN'){throw "Lost lockdown $case"}
        }
        "PASS final audit $case"
    }finally{
        if($blocked){$blocked.Dispose()}
        if($handle){$handle.Dispose()}
        $lease.Dispose()
        foreach($name in 'strict-state.json','strict-events.jsonl','strict-session.lock'){[IO.File]::Delete("$dir\$name")}
        [IO.Directory]::Delete($dir)
    }
}

$at=$stats.ExitCandidates['3'][0].At
foreach ($delta in 11,2,2,1,0) { Compare-GuardExitTime $stats @{ProcessID=3} $at.AddSeconds(-$delta) }
if ($stats.AmbiguousExits -ne 1 -or $stats.TimeOnlyExits -ne 1 -or !$stats.Gaps.Count){throw 'Time-only ambiguity'}
'PASS repeated exit is not a second identity, ambiguous PID kept as gap'
Initialize-GuardProcessParser
$xml='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData><Data Name="ProcessID">17</Data><Data Name="ParentProcessID">5</Data><Data Name="CreateTime">2026-01-01T00:00:00.1234567Z</Data><Data Name="ImageName">a&amp;b</Data><Data Name="PackageFullName">pkg</Data><Data Name="ExitCode">0</Data><Data Name="CommandLine">excluded</Data></EventData></Event>'
$fields=[GuardProcessXml]::Parse($xml)
if($fields.Count -ne 6 -or $fields.ProcessID -ne '17' -or $fields.ImageName -ne 'a&b' -or $fields.CreateTime -notmatch '1234567Z' -or $fields.ContainsKey('CommandLine')){throw 'Field projection'}
$legacy=New-GuardSummary '' 0
$raw='{"Examples":{"Descendant/Path":{"Created":{},"PID":17,"ErrorCode":87},"KnownChild/Path":{"Created":{"bad":1},"PID":18,"ErrorCode":87}}}'
Add-GuardIdentityExample $legacy ($raw|ConvertFrom-Json) $at
foreach($number in 17,18){Compare-GuardExitTime $legacy @{ProcessID=$number} $at}
if($legacy.TimeOnlyExits -ne 1 -or !$legacy.ExitCandidates['18']){throw 'Ambiguous legacy birth object'}
'PASS XML projection, precision and legacy unknown timestamp'
function New-GuardProcessReader($Path) {
    $r=[pscustomobject]@{Index=0}
    $r|Add-Member ScriptMethod ReadEvent {
        $this.Index++
        if($case -eq 'Empty'){return}
        if($this.Index -gt 1){throw 'synthetic read failure'}
        $event=[pscustomobject]@{Id=1;TimeCreated=[datetime]::Now}
        $event|Add-Member ScriptMethod ToXml {if($case -eq 'Malformed'){return '<Event/>'};$xml}
        $event
    }
    $r|Add-Member ScriptMethod Dispose {$seen.Disposed=$true}
    $r
}
function Write-GuardEvidence($Directory,$Session,$Type,$Data){
    if($Type -eq 'ProcessAuditGap'){$seen.Gap=$Data.Reason}
    if($Type -eq 'ProcessAuditSummary'){$seen.Summary=$true}
}
foreach($case in 'Empty','Malformed','ReadError') {
    $seen=@{}
    $dir=Join-Path ([IO.Path]::GetTempPath()) ('SelfReader-'+[guid]::NewGuid().ToString('N'))
    try {
        Save-GuardProcessAudit $dir 'fixture' @{Tool={$global:LASTEXITCODE=0};Name='fixture';Path="$dir\test.etl"} 'pkg' 0
        if(!$seen.Disposed -or $seen.Summary -or $seen.Gap -ne 'TraceFailed'){throw "Reader failure $case"}
        "PASS process reader $case release and gap"
    }finally{
        [IO.Directory]::Delete("$dir\Evidence")
        [IO.Directory]::Delete($dir)
    }
}
