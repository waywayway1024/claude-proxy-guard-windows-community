# No network, production paths, elevation or real policy writes.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
. "$root\skill\ClaudeGuardEvidence.ps1"
. "$root\Guard-SessionReview.ps1"
Import-Module "$root\skill\ClaudeGuardStrict.psm1" -Force
Import-Module "$root\skill\ClaudeGuardIsolated04.psm1" -Force
function Assert-Case($Condition,$Label) { if (!$Condition) { throw "Failure: $Label" } }

& {
    $script:GuardStats=New-GuardSummary '' 0
    $calls=@{Count=0}
    function Write-GuardLines($Log,$Line) {
        $calls.Count++
        if (@($Line.Trim() -split '\r?\n').Count -ne 3) {throw 'Wrong proxy batch size'}
    }
    $audit=[pscustomobject]@{}
    $audit | Add-Member ScriptMethod Drain {param($missed)
        1..3|ForEach-Object { @{Result='Forwarded';Chain='strict-04'} }
    }
    $temp=Join-Path ([IO.Path]::GetTempPath()) ('RouteBatch-'+[guid]::NewGuid().ToString('N'))
    try {
        Save-GuardProxyAudit $temp fixture $audit
        if ($calls.Count -ne 1 -or $script:GuardStats.Forwarded -ne 3) {throw 'Proxy batch not reflected once'}
        function Write-GuardLines { throw 'fixture disk failure' }
        function Write-GuardEvidence($Directory,$Session,$Type,$Data) {
            $calls.Lost=$Data.UnrecordedLines
            Update-GuardSummary $script:GuardStats $Type $Data
        }
        Save-GuardProxyAudit $temp fixture $audit
        if ($calls.Lost -ne 3 -or $script:GuardStats.Gaps.Count -ne 1 -or $script:GuardStats.Forwarded -ne 3) {throw 'Lost proxy batch miscounted'}
        'PASS drained batch failure counted once'
    } finally {
        if ([IO.Directory]::Exists("$temp\Evidence")) {[IO.Directory]::Delete("$temp\Evidence")}
        if ([IO.Directory]::Exists($temp)) {[IO.Directory]::Delete($temp)}
        $script:GuardStats=$null
    }
}

Initialize-GuardProcessSnapshot
$appPath='C:\Program Files\WindowsApps\AnthropicPBC.Claude_A'
if ([GuardProcessSnapshot]::NeedsModule("$appPath\app\Claude.exe",$appPath) -or
    ![GuardProcessSnapshot]::NeedsModule('D:\WindowsApps\AnthropicPBC.Claude_A\app\Claude.exe',$appPath) -or
    ![GuardProcessSnapshot]::NeedsModule("$($appPath)B\app\Claude.exe",$appPath)) {throw 'Wrong MSIX module lookup boundary'}
'PASS standard path, cross-volume and matching-prefix MSIX identities'

& (Get-Module ClaudeGuardStrict) {
    $queue=[Collections.Generic.Queue[object]]::new()
    $limits=[Collections.Generic.List[string]]::new()
    function Invoke-GuardLocalFixture {
        $limits.Add($args[4])
        $row=$queue.Dequeue()
        Set-Variable LASTEXITCODE $row.Code -Scope 1
        if ($row.Delay) { Start-Sleep -Milliseconds $row.Delay }
        $row.Lines
    }
    $options=@{ProbePath='Invoke-GuardLocalFixture';Url='https://fixture.invalid/';Headers=@()
        ProxyPort=27897;TimeoutSeconds=10;Check='exit-IP/country';RetryTransient=$true}
    $peer='peer=127.0.0.1:27897 status=000'
    $tls='probe-details: CONNECT=200 local-TCP=0.001s TLS=6.648180s first-byte=0.000000s total=7.011551s'
    $wait='probe-details: CONNECT=200 local-TCP=0.001s TLS=0.000000s first-byte=7.006020s total=7.006028s'
    foreach ($case in @(
        @{Rows=@(@{Code=28;Lines=@($peer,$tls)},@{Code=28;Lines=@($peer,$wait)});Expected='phase=AfterTls attemptMs=7000 .*retry=Eligible.*phase=TunnelWithoutTlsConfirmation .*retry=LimitReached'},
        @{Rows=@(@{Code=28;Lines=@('peer=:-1 status=000',$wait)});Expected='retry=PeerUnavailable'},
        @{Rows=@(@{Code=28;Lines=@($peer,$peer,$wait)});Expected='retry=PeerCount'},
        @{Rows=@(@{Code=28;Lines=@('peer=127.0.0.1:17897 status=000',$wait)});Expected='retry=PeerOrStatusMismatch'},
        @{Rows=@(@{Code=28;Lines=@($peer,'probe-details: CONNECT=407 ')});Expected='retry=TunnelUnverified'},
        @{Rows=@(@{Code=60;Lines=@($peer,$wait)});Expected='retry=NonTransient'},
        @{Rows=@(@{Code=28;Delay=120;Lines=@($peer,$wait)});Timeout=0.05;Expected='remainingMs=0 .*retry=BudgetExhausted'}
    )) {
        $limits.Clear()
        foreach ($item in $case.Rows) { $queue.Enqueue($item) }
        if ($case.Timeout) { $options.TimeoutSeconds=$case.Timeout }
        try { $null=Invoke-StrictProxyHttps @options; throw 'Unexpected success' }
        catch { if ($_.Exception.Message -notmatch $case.Expected) { throw } }
        if ($queue.Count -or $limits.Count -ne $case.Rows.Count) { throw 'Wrong retry count' }
    }
}
'PASS shared deadline, TLS stages, peer, tunnel, certificate and retry refusal'

& {
    function Get-GuardProcessRows {
        @{ProcessId=11;ParentProcessId=0;CreationDate=[datetime]::Today;ExecutablePath='C:\fixture\claude.exe'}
        @{ProcessId=12;ParentProcessId=11;CreationDate=[datetime]::Now;ExecutablePath='C:\tool.exe'}
        @{ProcessId=13;ParentProcessId=11;CreationDate=[datetime]::Now;ExecutablePath=$null}
    }
    function Get-GuardPreviewOwners { throw 'simulated listener failure' }
    $cursor=@{}
    $found=Get-GuardRelatedProcesses 'C:\fixture' $cursor
    if (!$cursor.IdentityGap -or $found['13']) { throw 'Unreadable child was silently attributed' }
    if ($null -eq $cursor.PreviewError -or $found['12'].Role -ne 'Descendant') { throw 'Listener failure hid descendant' }
}

$stats=New-GuardSummary '192.0.2.1' 443
$stats.Acknowledged=$stats.ProcessSummary=$true
$stats.Desktop=$stats.Upstream=$stats.Batches=$stats.Forwarded=$stats.Checks=1
Update-GuardSummary $stats LeaseReleased @{}
function Check-Level($Level) {
    $text=(Format-GuardSummary $stats Completed fixture) -join ' '
    Assert-Case ($text.Contains("[$Level]")) $text
}
Check-Level '正常'
Update-GuardSummary $stats ProcessBoundary @{Category='Windows';Reason='Alive';Name='RuntimeBroker.exe';SystemBrokerVerified=$true}
Update-GuardSummary $stats ProcessAuditSummary @{Starts=3;Stops=2;Unresolved=1;MissingStarts=0;SnapshotError=0}
Update-GuardSummary $stats ProcessAuditGap @{Reason='Unpaired'}
Check-Level '提示'
$copy=New-GuardSummary '' 0
Update-GuardSummary $copy ProcessBoundary @{Category='Windows';Reason='Alive';Name='RuntimeBroker.exe';SystemBrokerVerified=$false}
Assert-Case ($copy.Gaps.Count -gt 0) 'unverified system broker'
Update-GuardSummary $stats ProcessBoundary @{Category='Tool';Reason='MissingExit'}
Check-Level '警告'
Update-GuardSummary $stats ClaudeDirectConnection @{}
Check-Level '危险'
$votes=@{'Team Cymru'='AS123';RIPEstat='AS123';RouteViews='curl exit 35, timeout 10s'}
$probe=@{ASN='AS123';AsnSources=$votes}
$r=Get-GuardOriginCheck $probe
Assert-Case ($r.Votes -eq 2 -and !$r.WouldReject -and $r.Failures.RouteViews -eq 'TLS') 'two replies'
Assert-Case ((Get-GuardProbeCategory 'curl exit 6, timeout 10s TLS=0') -eq 'DNS') 'DNS code'
Assert-Case ((Get-GuardProbeCategory 'curl exit 7, timeout 10s TLS=0') -eq 'Connect') 'connection code'
Assert-Case ((Get-GuardProbeCategory 'curl exit 28, timeout 10s TLS=0') -eq 'Timeout') 'deadline code'
$votes.RIPEstat='DNS error'
Assert-Case (Get-GuardOriginCheck $probe).WouldReject 'one reply'
$votes.RIPEstat='AS456'
Assert-Case (Get-GuardOriginCheck $probe).Conflict 'conflict'
$votes.RIPEstat='AS123'
'PASS report severity and shadow origin decisions'

$time=[datetimeoffset]::Parse('2026-01-01T01:00:00Z')
$pkg='AnthropicPBC.Claude_test'
$index=@{Open=@{};Current=@{};Tools=@{};Reported=@{'7'=1};Invalid=0}
function Boundary($id,$parentId,$path,$begin,$end) {
    $data=@{PID=$id;ParentPID=$parentId;Image=$path;Created=$time.AddSeconds($begin)}
    if ($null -eq $end) { Add-GuardToolLifetime $index ProcessStarted $data $pkg }
    else { $data.EventUtc=$time.AddSeconds($end); Add-GuardToolLifetime $index ProcessExited $data $pkg }
}
$app="\Device\HarddiskVolume1\$pkg\app\claude.exe"
$shell='\Device\HarddiskVolume1\bin\pwsh.exe'
$git='\Device\HarddiskVolume1\bin\git.exe'
Boundary 1 0 $app 0
Boundary 2 1 $shell 1
Boundary 3 2 $git 2
Boundary 4 0 $git 2
Boundary 2 1 $shell 1 3
Boundary 3 2 $git 2 6
Boundary 1 0 $app 0 7
Boundary 4 0 $git 2 7
$result=@{MaxDepth=0}
$fields=@{Direction='%%14593';ProcessID='3';Application=$git;DestAddress='2001:db8::1';Protocol=17;DestPort=53}
function Connection($sec,$id=5156,$record=8) { Add-GuardToolEvent $index $result $id $time.AddSeconds($sec) $fields $record }
Connection 4
Connection 5 5157
Connection 8
$fields.ProcessID='4'
Connection 4
$fields.ProcessID='3'
$fields.Application=$shell
Connection 4
$fields.Application=$git
$fields.Protocol=6
$fields.DestAddress='::ffff:127.0.0.1'
Connection 5
$fields.DestAddress='192.0.2.1'
Connection 5 5156 7
Assert-Case ($result.External -eq 2 -and $result.Extra -eq 1 -and $result.MaxDepth -eq 2 -and $result.Udp -eq 1 -and $result.Tcp -eq 1 -and $result.IPv6 -eq 1 -and $result.Local -eq 1 -and $result.Blocked -eq 1) 'descendant classification'
Boundary 1 0 $app 10
Boundary 3 1 $git 11
Boundary 3 1 $git 13
Connection 12
Assert-Case ($result.Unknown -eq 1 -and $result.External -eq 2) 'PID reuse'
'PASS multi-level tools, parent exit, unrelated program, IPv6, UDP, local, denied and reused PID'

& (Get-Module ClaudeGuardIsolated04) {
    $core=@{}; $tools=@{}
    $sample=@()
    foreach ($parts in '11,0,2026-01-01T00:00:00Z,AnthropicPBC.Claude_test','12,11,2026-01-01T00:00:01Z,x','13,12,2026-01-01T00:00:02Z,x','13,0,2026-01-01T00:00:04Z,x') {
        $event=[pscustomobject]@{Id=1;Values=$parts.Split(',')}
        $event | Add-Member ScriptMethod ToXml {
            '<Event><EventData><Data Name="ProcessID">{0}</Data><Data Name="ParentProcessID">{1}</Data><Data Name="CreateTime">{2}</Data><Data Name="PackageFullName">{3}</Data><Data Name="ImageName">C:\test\app.exe</Data></EventData></Event>' -f $this.Values
        }
        $sample+=$event
    }
    Update-IsolatedDnsProcesses $core $sample 'C:\WindowsApps\AnthropicPBC.Claude_test' $tools
    if (!(Find-IsolatedDnsProcess $tools @{} 13 '2026-01-01T00:00:03Z') -or
        (Find-IsolatedDnsProcess $tools @{} 13 '2026-01-01T00:00:05Z') -or $core.ContainsKey('13')) {throw 'DNS role separation'}
}
'PASS DNS ownership remains separate from enforced identities'

$tmp=Join-Path ([IO.Path]::GetTempPath()) ('GuardMigration-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($tmp)
try {
    $statePath=Join-Path $tmp 'strict-state.json'
    $baseline=@{ProxyPublicIPv4='192.0.2.10';HostIPv6State='Disabled';ProxyIPv6State='Disabled';ProxyPublicIPv6=''
        ASN='AS123';Country='US';ClashMode='isolated';ClashNode='fixture';ProxyEndpoint='127.0.0.1:27897';DnsRoute='pinned';MihomoConfigHash='A'*64}
    $sample=$baseline.Clone()
    $sample.ProxyPublicIPv4=$sample.SecondaryIPv4='192.0.2.11'
    $sample.AsnSources=$votes
    $sample.DnsVerified=$sample.ProxyVerified=$true
    & (Get-Module ClaudeGuardStrict) {param($dir,$b) Write-StrictState $dir LOCKDOWN $b} $tmp $baseline
    $hash=(Get-FileHash $statePath).Hash
    $options=@{StateDirectory=$tmp;ExpectedIPv4='192.0.2.10';NewIPv4='192.0.2.11';Observe={ $sample }}
    $dry=Confirm-GuardIPv4Migration @options
    Assert-Case (!$dry.Applied -and $hash -eq (Get-FileHash $statePath).Hash) 'migration preview'
    foreach ($entry in @(@('Country','CA'),@('ClashNode','other'),@('MihomoConfigHash',('B'*64)),@('DnsVerified',$false),@('SecondaryIPv4','192.0.2.12'),@('AsnSources',@{RIPEstat='AS123'}),@('AsnSources',@{RIPEstat='AS123';'Team Cymru'='AS123';RouteViews='AS44'}))) {
        $field=$entry[0]
        $original=$sample[$field]
        $sample[$field]=$entry[1]
        $denied=$false
        try { $null=Confirm-GuardIPv4Migration @options -Apply } catch { $denied=$true }
        Assert-Case ($denied -and $hash -eq (Get-FileHash $statePath).Hash) "rejected $field"
        $sample[$field]=$original
    }
    $saved=Confirm-GuardIPv4Migration @options -Apply
    $after=Get-Content $statePath -Raw|ConvertFrom-Json
    Assert-Case ($saved.Applied -and (Get-FileHash $saved.Backup).Hash -eq $hash -and $after.Status -eq 'Ready' -and $after.Baseline.ProxyPublicIPv4 -eq '192.0.2.11') 'verified backup and write'
    $denied=$false
    try {$null=Confirm-GuardIPv4Migration @options -Apply} catch {$denied=$true}
    Assert-Case $denied 'non-lockdown rejected'
    foreach ($status in 'Ready','LOCKDOWN') {
        & (Get-Module ClaudeGuardStrict) {param($dir,$b,$s) Write-StrictState $dir $s $b} $tmp $baseline $status
        $marker=Join-Path $tmp 'strict-session.lock'
        [IO.File]::WriteAllBytes($marker,[byte[]]@(0))
        $dry=Confirm-GuardIPv4Migration @options
        Assert-Case (!$dry.Applied -and (Get-Item $marker).Length -eq 1) 'preview retained marker'
        $sample.SecondaryIPv4='192.0.2.12'
        $denied=$false
        try {$null=Confirm-GuardIPv4Migration @options -Apply} catch {$denied=$true}
        Assert-Case ($denied -and (Get-Item $marker).Length -eq 1) 'failed migration retained marker'
        $sample.SecondaryIPv4=$sample.ProxyPublicIPv4
        $saved=Confirm-GuardIPv4Migration @options -Apply
        Assert-Case ($saved.Applied -and (Get-Item $marker).Length -eq 0) 'migration did not clear marker'
        Invoke-ClaudeGuardStrictSession -StateDirectory $tmp -Observe {$sample} -AcquireProxyLease {[IO.MemoryStream]::new()} -StartClaude {} -TestRunning {$false} -StopClaude {}
    }
} finally {
    foreach($item in (Get-ChildItem -LiteralPath $tmp -File)) { [IO.File]::Delete($item.FullName) }
    [IO.Directory]::Delete($tmp)
}
'PASS manual migration, dry run, rejection, backup, apply, stale invocation'

$cursor=@{ResourceTargets=@(@{Role='Broker';Id=$PID;Created=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks})}
$sample=Get-GuardResourceSample $cursor
Assert-Case ($sample.Handles -gt 0 -and $sample.Threads -gt 0 -and !(Get-GuardResourceSample $cursor)) 'sampler throttle'
$sample.At=$time
$last=$sample.Clone()
$last.At=$time.AddSeconds(60);$last.Handles+=3;$last.CpuMs+=30000
$trend=Get-GuardResourceTrend @($sample,$last)
Assert-Case ($trend.HandleDelta -eq 3 -and $trend.CpuOneCorePercent -eq 50) 'resource deltas'
$cursor.ResourceClock=$null
$cursor.ResourceTargets[0].Created=1
Assert-Case (Get-GuardResourceSample $cursor).Unavailable 'unrelated process'
'PASS resource sampler, PID identity and trends'

# Simulate a 24 h timeline. No wall-clock wait and no real sleep/wake.
$path=Join-Path ([IO.Path]::GetTempPath()) ('GuardTimeline-'+[guid]::NewGuid().ToString('N')+'.jsonl')
try {
    $buf=[Text.StringBuilder]::new()
    $null=$buf.AppendLine('{"Type":"SessionStarted","Session":"fixture","Time":"2026-01-01T00:00:00Z","Data":{"GuardVersion":"2.4.0"}}')
    for ($i=0;$i -le 1440;$i++) {
        $at=$time.AddMinutes($i).ToString('o')
        $point=@{Role='Supervisor';Handles=600+$i;Threads=10;PrivateBytes=10MB+1024*$i;CpuMs=300*$i}
        $batch=@{Session='fixture';Type='AuditCoverage';Time=$at;Data=@{FromRecordId=$i;ToRecordId=$i+1;Resources=@($point);MatchedEvents=0}}
        $null=$buf.AppendLine(($batch|ConvertTo-Json -Depth 6 -Compress))
    }
    $null=$buf.AppendLine('{"Type":"SessionEnded","Session":"fixture","Time":"2026-01-02T01:00:01Z","Data":{}}')
    [IO.File]::WriteAllText($path,$buf.ToString())
    $measured=& "$root\Measure-GuardEvidence.ps1" -Session fixture -Path $path
    $trend=$measured.Resources[0]
    Assert-Case ($trend.Samples -eq 1441 -and $trend.Seconds -eq 86400 -and $trend.HandleDelta -eq 1440 -and
        $trend.CpuOneCorePercent -eq 0.5 -and $measured.AuditIntervalsOverOrEqual30s -eq 1440 -and
        $measured.CoverageErrors -eq 0 -and $measured.GuardVersion -eq '2.4.0') '24-hour synthetic replay'
    Assert-Case ($null -eq $measured.AuditStageMaxima -and !$measured.ExitProbeFailures.Count) 'legacy diagnostics'
    [IO.File]::WriteAllLines($path,[string[]]@(
        '{"Session":"fixture","Type":"SessionStarted"}',
        '{"Session":"fixture","Type":"AuditCoverage","Data":{"RelatedMs":12,"ScanMs":9,"TailMs":4,"BeforeCommitMs":30}}',
        '{"Session":"fixture","Type":"Lockdown","Data":{"Error":"phase=AfterTls attemptMs=7000 remainingMs=2900 transport=Eligible retry=Eligible Retry: phase=TunnelWithoutTlsConfirmation attemptMs=2900 remainingMs=0 transport=PeerUnavailable retry=LimitReached"}}'
    ))
    $m=& "$root\Measure-GuardEvidence.ps1" -Session fixture -Path $path
    Assert-Case ($m.AuditStageMaxima.BeforeCommitMs -eq 30 -and $m.AuditStageMaxima.RelatedMs -eq 12 -and
        $m.ExitProbeFailures.Count -eq 2 -and $m.ExitProbeFailures[1].Retry -eq 'LimitReached') 'offline timeout details'
} finally { [IO.File]::Delete($path) }
'PASS synthetic 24-hour resource timeline (1441 samples); not a live endurance test'
