# Windows PowerShell 5.1. No live lease, package queries, proxy, or external requests.
$ErrorActionPreference='Stop'
$skill=Join-Path $PSScriptRoot '..\skill'
. "$skill\Start-ClaudeGuardStrictBroker.ps1"
. "$skill\ClaudeGuardEvidence.ps1"
Import-Module "$skill\ClaudeGuardStrict.psm1" -Force
& (Get-Module ClaudeGuardStrict) {
    $cts=[Threading.CancellationTokenSource]::new()
    $calls=@{Count=0}
    function Invoke-TestCurl {
        $calls.Count++
        $cts.Cancel()
        Set-Variable LASTEXITCODE 28 -Scope 1
        'peer=127.0.0.1:27897 status=000'
        'probe-details: CONNECT=200 local-TCP=0.001s TLS=0.01s first-byte=0.10s total=0.50s'
    }
    try {
        try {
            Invoke-StrictProxyHttps Invoke-TestCurl 'https://fixture.invalid' @() 27897 10 'exit-IP/country' -RetryTransient -Cancellation $cts.Token
            throw 'cancelled attempt accepted'
        } catch { if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw } }
        if ($calls.Count -ne 1) { throw 'retry after cancellation' }
        try {
            Get-StrictAsnReplies 'missing-fixture.exe' 27897 10 ([Net.IPAddress]::Loopback) fixture -Cancellation $cts.Token
            throw 'cancelled ASN collection accepted'
        } catch { if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw } }
        try {
            Invoke-StrictProxyHttps Invoke-TestCurl 'https://fixture.invalid' @() 27897 10 'fixture ASN retry' -Cancellation $cts.Token
            throw 'cancelled ASN retry accepted'
        } catch { if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw } }
        if ($calls.Count -ne 1) { throw 'ASN retry launched' }
        function Invoke-BadPeer {
            Set-Variable LASTEXITCODE 28 -Scope 1
            'peer=192.0.2.1:80 status=000'
        }
        try {
            Invoke-StrictProxyHttps Invoke-BadPeer 'https://fixture.invalid' @() 27897 10 'fixture ASN retry'
            throw 'invalid peer accepted'
        } catch { if ($_.Exception.Message -ne 'Unexpected proxy peer in ASN retry.') { throw } }
        foreach ($peer in 'peer=:-1 status=000','peer=192.0.2.1:80 status=000') {
            $pending=[Threading.CancellationTokenSource]::new()
            function Invoke-InterruptedCurl {
                $pending.Cancel()
                Set-Variable LASTEXITCODE 7 -Scope 1
                $peer
            }
            try {
                Invoke-StrictProxyHttps Invoke-InterruptedCurl 'https://fixture.invalid' @() 27897 10 'fixture ASN retry' -Cancellation $pending.Token
                throw 'accepted interrupted response'
            } catch {
                if ($peer -like 'peer=:-1*') {
                    if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw }
                } elseif ($_.Exception.Message -ne 'Unexpected proxy peer in ASN retry.') { throw }
            } finally { $pending.Dispose() }
        }
    } finally { $cts.Dispose() }
}
'PASS cancellation before ASN calls and transport retry, wrong peer remains fatal'

& {
    function Assert-GuardCodePublisher($Path) { if ($Path -ne $fixture) { throw 'unsigned' } }
    $fixture=Join-Path $PSScriptRoot 'Test-GuardV260.ps1'
    $other=Join-Path $PSScriptRoot 'Test-GuardV250.ps1'
    $signed=Get-GuardCodeUpdateReview @() @($fixture)
    $mixed=Get-GuardCodeUpdateReview @('old') @($fixture)
    $bad=Get-GuardCodeUpdateReview @() @($fixture,$other)
    $removed=Get-GuardCodeUpdateReview @('old') @()
    if ($signed.Kind -ne 'SignedAddition' -or $mixed.Kind -ne 'MixedChange' -or
        $bad.Kind -ne 'Unverified' -or $bad.Verified -ne 1 -or $removed.Kind -ne 'PathChange') {throw 'update class'}
    $stats=New-GuardSummary '' 0
    Update-GuardSummary $stats CodeUpdateReview $signed
    Update-GuardSummary $stats Lockdown @{Lease='Released';Error='Claude Code installation changed.'}
    Update-GuardSummary $stats ObservationCancelled @{}
    if (!$stats.Locked -or $stats.Checks -or !$stats.ProbeCancelled -or
        (Get-GuardReportLevel $stats Failed) -ne '危险') { throw 'Lockdown downgraded' }
}
'PASS signed, mixed, removed and unverified updates retain lockdown'

$s=New-GuardSummary '' 0
$born=[datetime]::UtcNow.AddMinutes(-1)
$gap=@{Reasons=@('Descendant/Path');Examples=@{'Descendant/Path'=@{PID=123;ErrorCode=87;Created=$born}}}
Update-GuardSummary $s RelatedProcessAuditGap $gap
$at=$s.ExitCandidates['123'][0].At
$row=@{ProcessID=123;CreateTime=$born.AddSeconds(-1).ToString('o')}
Compare-GuardExitTime $s $row $at
$row.CreateTime=$born.ToString('o')
Compare-GuardExitTime $s $row $at.AddSeconds(-11)
Compare-GuardExitTime $s $row $at.AddSeconds(1)
if ($s.NearbyExits) {throw 'stale, future or reused PID matched'}
Compare-GuardExitTime $s $row $at.AddSeconds(-2)
Compare-GuardExitTime $s $row $at.AddSeconds(-2)
if ($s.NearbyExits -ne 1 -or !$s.Gaps['关联程序归因不完整']) { throw 'correlation hid gap or counted twice' }
$cursor=@{}
Set-GuardIdentityGap $cursor @{ProcessId=123;CreationDate=[datetime]::MinValue;IdentityError=87} Descendant
if ($null -ne $cursor.IdentityDetails.'Descendant/Path'.Created) {throw 'missing date serialized as timestamp'}
$gap.Examples.'Descendant/Path'.Created=[datetime]::MinValue.AddHours(8)
Update-GuardSummary $s RelatedProcessAuditGap $gap
Compare-GuardExitTime $s @{ProcessID=999} $at
if ($s.NearbyExits -ne 1) {throw 'wrong PID correlated'}
Compare-GuardExitTime $s $row $at
if ($s.NearbyExits -ne 2 -or $s.IdentityBatches -ne 2) {throw 'missing creation date erased gap'}
$s.CandidateCount=2048
Update-GuardSummary $s RelatedProcessAuditGap $gap
if ($s.SkippedCandidates -ne 1 -or $s.ExitCandidates.Count) {throw 'uncapped diagnostic samples'}
'PASS exit correlation never removes gaps'

$null=New-GuardProxyAudit
if ([ClaudeGuardProxyAudit]::ClassifyFailure('read: i/o timeout') -ne 'Timeout' -or
    [ClaudeGuardProxyAudit]::ClassifyFailure('sensitive text') -ne 'Other') { throw 'classification' }
foreach($i in 0,1,2,3) {
    $entry=@{Target='private.invalid:443';Chain='strict-04';ObservedUtc=$at.AddSeconds($i).ToString('o')}
    $entry.Result=if ($i -lt 2) {'DialFailed'} else {'Forwarded'}
    if ($i -eq 2) { $entry.Target='other.invalid:443' }
    $entry.FailureKind='Refused'
    Update-GuardSummary $s ProxyRoute $entry
}
if ($s.DialFailed -ne 2 -or $s.LaterForwarded -ne 1 -or $s.MaxFollowupMs -ne 3000 -or $s.PendingDials.Count) { throw 'dial grouping' }
foreach ($n in 300,420,240) {
    Update-GuardSummary $s AuditCoverage @{FromRecordId=1;ToRecordId=1;Resources=@(@{Role='Broker';Handles=$n})}
    Update-GuardSummary $s ExitVerified @{Verified=$true;ProbeStages=@{ExitMs=$n;AsnMs=20;DnsCheckMs=0}}
}
if ($s.ResourcesByRole.Broker.MaxDrop -ne 180 -or $s.StageTotals.ExitMs.SumMs -ne 960 -or $s.StageTotals.DnsCheckMs.Count -ne 3) {throw 'stage or resource aggregation'}
$path=$null
$dir=Join-Path ([IO.Path]::GetTempPath()) ('Guard260-'+[guid]::NewGuid().ToString('N'))
try {
    Save-GuardSessionIndex $dir fixture $s Completed
    $path=(Get-ChildItem "$dir\Reports\*.json").FullName
    $raw=[IO.File]::ReadAllText($path)
    $index=$raw|ConvertFrom-Json
    $summary=(Format-GuardSummary $s Completed fixture) -join ' '
    if ($index.Gaps -notcontains '没有收到桌面端启动确认' -or $index.Gaps.Count -ne $s.Gaps.Count) {throw 'Report order dependency'}
    if ($raw -match 'private.invalid|ExitCandidates|PendingDials' -or $index.NearbyExits -ne 2 -or
        $index.DialReasons.Refused -ne 2 -or $summary -notmatch '平均 320 毫秒') { throw 'index/report regression' }
} finally {
    if ($path -and $path.StartsWith("$dir\Reports\")) { [IO.File]::Delete($path) }
    if ([IO.Directory]::Exists("$dir\Reports")) { [IO.Directory]::Delete("$dir\Reports") }
    if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir) }
}
'PASS dial aggregation, bounded summary fields, resource drops and stage timing'
