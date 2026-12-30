# Offline review. Never issue a lease or infer completeness from counts alone.
param(
    [Parameter(Mandatory)][string]$Session,
    [switch]$IncludeSecurity,
    [string]$Path="$env:ProgramFiles\ClaudeProxyGuardCommunity\Strict\State\Evidence\session-evidence.jsonl"
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot\Guard-SessionReview.ps1"
. "$PSScriptRoot\skill\ClaudeGuardEvidence.ps1"
$unknownIngress=0
$diag=New-GuardSummary '' 0
$tree=@{Current=@{}; Open=@{}; Tools=@{}; Reported=@{}; Invalid=0}
$resourceRows=[Collections.Generic.List[object]]::new()
$timing=@{Samples=0; RelatedMs=0; ScanMs=0; TailMs=0; BeforeCommitMs=0}
$probeFailures=[Collections.Generic.List[object]]::new()
$released=$null; $proxyStopped=$null; $unknownTimes=0
$allowed=[Collections.Generic.List[object]]::new()
$routes=[Collections.Generic.List[object]]::new()
$guardVersion=$null; $pauses=0; $clockBack=0; $maxDelay=0; $gapSeconds=0; $previousAt=$null; $unavailable=0; $toolDns=0
$seen=@{}
$batch=@{}
$duplicate=0; $conflicts=0; $raw=0; $expected=0; $last=$null; $gaps=0; $generation=0
$two=0; $one=0; $three=0; $unknown=0; $asnConflict=0
$started=$false; $ended=$false; $failedRoutes=0; $related=0; $preview=0; $unverified=0
$missingBoundary=0; $missingStart=0; $desktop=0; $code=0; $direct=0; $blockedExternal=0
$sources=@{}
$failures=[Collections.Generic.List[object]]::new()
$entryErrors=0
$batchWfp=@{}
$paths=@()
if (Test-Path -LiteralPath ($Path+'.1')) { $paths+=($Path+'.1') }
$paths+=$Path
foreach ($file in $paths) {
    $readerCursor=@{}
    & "$PSScriptRoot\Read-GuardEvidence.ps1" -Path $file -Raw -Cursor $readerCursor | ForEach-Object {
        if (!$_.Contains($Session)) { return }
        $event=$_ | ConvertFrom-Json -ErrorAction Stop
        if ($event.Session -cne $Session) { return }
        $d=$event.Data
        if ($event.Type -in 'ProxyRoute','ExitVerified','AuditCoverage','CodeUpdateReview','ObservationCancelled','ObservationCleanupFailed','Lockdown','ProcessAuditSummary') {
            Update-GuardSummary $diag $event.Type $d
        } elseif ($event.Type -eq 'RelatedProcessAuditGap') {
            $diag.IdentityBatches++
            foreach ($reason in $d.Reasons) { $diag.IdentityReasons[$reason]++ }
            if ($event.Time) { Add-GuardIdentityExample $diag $d ([datetimeoffset]$event.Time).UtcDateTime }
        } elseif ($event.Type -eq 'ProcessStarted' -and $diag.UnknownBirths.ContainsKey([string]$d.PID)) {
            $born=if ($d.Created -is [datetime]) { $d.Created.ToString('o') } else { $d.Created }
            Add-GuardSnapshotStart $diag ([string]$d.PID) $d.ParentPID $born
        } elseif ($event.Type -eq 'ProcessExited' -and $d.EventUtc -and ($diag.ExitCandidates.ContainsKey([string]$d.PID) -or $diag.UnknownBirths.ContainsKey([string]$d.PID))) {
            $born=if ($d.Created -is [datetime]) { $d.Created.ToString('o') } else { $d.Created }
            Compare-GuardExitTime $diag @{ProcessID=$d.PID;CreateTime=$born} ([datetimeoffset]$d.EventUtc).UtcDateTime
        }
        if ($event.Batch -and $event.Type -ne 'AuditCoverage') {
            $batch[$event.Batch]++
            if ($event.Type -eq 'WfpConnection') { $batchWfp[$event.Batch]++ }
        }
        switch ($event.Type) {
            'IsolatedProxyStarted' {
                $diag.Ingress=[string]$d.Ingress
                $diag.Port=[int]$d.IngressPort
            }
            'SessionStarted' {
                $guardVersion=$d.GuardVersion
                $started=$true; if ($event.Time) { $tree.Start=[datetimeoffset]$event.Time }; $tree.From=[long]$d.SecurityRecordId; $tree.Package=$d.Package
            }
            { $_ -in 'ProcessStarted','ProcessExited' } {
                if ($IncludeSecurity) { Add-GuardToolLifetime $tree $event.Type $d $tree.Package }
            }
            'SessionEnded' { $ended=$true; if ($event.Time) { $tree.End=[datetimeoffset]$event.Time }; $tree.To=[long]$d.SecurityRecordId }
            'AuditGap' { $generation++; $gaps++ }
            { $_ -in 'Lockdown','LeaseReleased' } {
                if ($d.LeaseReleasedUtc) { $released=[datetimeoffset]$d.LeaseReleasedUtc }
                if ($d.ProxyStoppedUtc) { $proxyStopped=[datetimeoffset]$d.ProxyStoppedUtc }
            }
            'Lockdown' {
                foreach ($match in [regex]::Matches([string]$d.Error,'phase=(\w+) attemptMs=(\d+) remainingMs=(\d+) transport=(\w+) retry=(\w+)')) {
                    $probeFailures.Add([pscustomobject]@{
                        Phase=$match.Groups[1].Value; AttemptMs=$match.Groups[2].Value
                        RemainingMs=$match.Groups[3].Value; Transport=$match.Groups[4].Value; Retry=$match.Groups[5].Value
                    })
                }
            }
            'AuditCoverage' {
                if ($null -ne $d.BeforeCommitMs) {
                    $timing.Samples++
                    foreach ($field in 'RelatedMs','ScanMs','TailMs','BeforeCommitMs') {
                        $timing[$field]=[Math]::Max([long]$timing[$field],[long]$d.$field)
                    }
                }
                if ($event.Time) {
                    $at=[datetimeoffset]$event.Time
                    if ($previousAt) {
                        $span=($at-$previousAt).TotalSeconds
                        $gapSeconds=[math]::Max([double]$gapSeconds,$span)
                        if ($span -ge 30) { $pauses++ }
                        if ($span -lt 0) { $clockBack++ }
                    }
                    $previousAt=$at
                    foreach ($row in $d.Resources) {
                        if ($row.Unavailable) { $unavailable++; continue }
                        $row | Add-Member -NotePropertyName At -NotePropertyValue $at
                        $resourceRows.Add($row)
                    }
                }
                if ($d.LagMs -gt $maxDelay) { $maxDelay=$d.LagMs }
                if ($null -ne $last -and $last -ne $d.FromRecordId) { $gaps++ }
                if ($d.ToRecordId -lt $d.FromRecordId) { $gaps++; $generation++ }
                if ($event.Batch) {
                    if ([int]$batch[$event.Batch] -ne $d.Entries -or $d.Batch -ne $event.Batch) { $gaps++ }
                    if ([int]$batchWfp[$event.Batch] -ne $d.MatchedEvents) { $entryErrors++ }
                    $batchWfp.Remove($event.Batch)
                    $batch.Remove($event.Batch)
                }
                $last=$d.ToRecordId
                $expected+=[long]$d.MatchedEvents
            }
            'WfpConnection' {
                $raw++
                if (!$d.RecordId) { $gaps++; break }
                $key="$generation/$($d.RecordId)"
                # Field order is not stable across Windows event replays.
                $fields=[ordered]@{}
                foreach($name in ($d.Fields.psobject.Properties.Name | Sort-Object)) { $fields[$name]=$d.Fields.$name }
                $value="$($d.EventId)/$($d.Time)/"+($fields|ConvertTo-Json -Compress)
                if ($seen.ContainsKey($key)) {
                    if ($seen[$key] -cne $value) { $conflicts++ } else { $duplicate++ }
                    break
                }
                $seen[$key]=$value
                if ($fields.Application -match '\\(?:MihomoStrict|ProbeCurl)\.exe$' -and $d.EventId -eq 5156 -and $fields.Direction -eq '%%14593') {
                    if ($fields.Application -match '\\MihomoStrict\.exe$' -and (!$diag.Ingress -or !$diag.Port)) {
                        $ip=$null
                        if ([ipaddress]::TryParse($fields.DestAddress,[ref]$ip) -and $ip.IsIPv4MappedToIPv6) { $ip=$ip.MapToIPv4() }
                        if (!$ip -or ![ipaddress]::IsLoopback($ip)) { $unknownIngress++ }
                    } else { Update-GuardSummary $diag WfpConnection $d }
                }
                $stamp=[DateTimeOffset]::MinValue
                $timed=[DateTimeOffset]::TryParse([string]$d.Time,[ref]$stamp)
                if ($timed -and $d.EventId -eq 5156 -and $fields.Direction -eq '%%14593' -and
                    $fields.DestAddress -eq '127.0.0.1' -and $fields.DestPort -eq 27897 -and $fields.Protocol -eq 6) {
                    $source="$($fields.SourceAddress):$($fields.SourcePort)"
                    $role=if ($fields.Application -match '\\ProbeCurl\.exe$') {'Probe'}
                        elseif ($fields.Application -match '\\claude-code(?:-spare)?\\') {'Code'}
                        elseif ($fields.Application -match '\\AnthropicPBC\.Claude_[^\\]+\\') {'Desktop'}
                        else {'Unknown'}
                    if (!$sources[$source]) { $sources[$source]=[Collections.Generic.List[object]]::new() }
                    $sources[$source].Add(@{Time=$stamp; Role=$role; PID=$fields.ProcessID})
                }
                if ($d.EventId -in 5156,5157 -and $fields.Direction -eq '%%14593' -and $fields.Application -match '\\AnthropicPBC\.Claude_[^\\]+\\') {
                    $address=$null
                    if (![ipaddress]::TryParse($fields.DestAddress,[ref]$address)) { $gaps++; break }
                    if ($address.IsIPv4MappedToIPv6){$address=$address.MapToIPv4()}
                    if ($d.EventId -eq 5156) {
                        if ($timed) { $allowed.Add(@{At=$stamp;Local=[ipaddress]::IsLoopback($address)}) }
                        else { $unknownTimes++ }
                    }
                    if ($d.EventId -eq 5157) {
                        if (![ipaddress]::IsLoopback($address)) { $blockedExternal++ }
                    }
                    elseif (![ipaddress]::IsLoopback($address)) { $direct++ }
                    elseif ($address.ToString() -eq '127.0.0.1' -and $fields.Protocol -eq 6 -and $fields.DestPort -eq 27897) {
                        if ($fields.Application -match '\\claude-code(?:-spare)?\\') { $code++ } else { $desktop++ }
                    }
                }
            }
            'ExitVerified' {
                $toolDns+=[int]$d.ToolDnsEvents
                $votes=0; $disagree=$false
                foreach ($name in 'Team Cymru','RIPEstat','RouteViews') {
                    $v=$d.AsnSources.$name
                    if ($v -match '^AS[0-9]+(,AS[0-9]+)*$') {
                        if ($v -eq $d.ASN){$votes++}else{$disagree=$true}
                    }
                }
                if ($disagree){$asnConflict++}
                elseif ($votes -eq 3){$three++}
                elseif ($votes -eq 2){$two++}
                elseif ($votes -eq 1){$one++}
                else{$unknown++}
            }
            'ProxyRoute' {
                if($d.Result -eq 'DialFailed'){$failedRoutes++; $failures.Add($d)}
                if($d.Result -eq 'Forwarded') {
                    $stamp=[DateTimeOffset]::MinValue
                    if ([DateTimeOffset]::TryParse([string]$d.ObservedUtc,[ref]$stamp)) { $routes.Add(@{At=$stamp;Source=[string]$d.Source}) }
                    else { $unknownTimes++ }
                }
            }
            'RelatedProcessConnection' {
                if ($d.RecordId) { $tree.Reported[[string]$d.RecordId]=$true }
                if ($d.Role -eq 'PreviewListener'){$preview++}
                elseif ($d.Role -eq 'Descendant'){$related++}
                else{$unverified++}
            }
            'ProcessAuditSummary' { $missingBoundary+=@($d.WithoutObservedExit | Where-Object {$_}).Count; $missingStart+=[int]$d.MissingStarts }
            {$_ -in 'AuditReadFailed','AuditPolicyUnverified','RelatedProcessAuditGap','ProcessAuditGap','ProxyAuditGap'} { $unverified++ }
        }
    }
    if ($readerCursor.Offset -lt [IO.FileInfo]::new($file).Length) { $gaps++ }
}
$dial=@{Code=0; Desktop=0; Probe=0; Unknown=0}
foreach ($failure in $failures) {
    $stamp=[DateTimeOffset]::MinValue
    if (!$failure.Source -or ![DateTimeOffset]::TryParse([string]$failure.ObservedUtc,[ref]$stamp)) { $dial.Unknown++; continue }
    $owners=@{}
    foreach ($candidate in $sources[$failure.Source]) {
        $age=($stamp-$candidate.Time).TotalSeconds
        if ($age -ge 0 -and $age -le 10) { $owners["$($candidate.PID)/$($candidate.Role)"]=$candidate.Role }
    }
    if ($owners.Count -eq 1) { $dial[@($owners.Values)[0]]++ } else { $dial.Unknown++ }
}
if (!$started -and !$ended -and !$raw) { throw 'Requested session not found.' }
$post=$null
if ($released) {
    $post=[ordered]@{LocalAllowed=0;ExternalAllowed=0;Forwarded=0;PossibleCode=0;PossibleDesktop=0;PossibleProbe=0;Unknown=0;MissingTimes=$unknownTimes}
    foreach ($entry in $allowed) {
        if ($entry.At -lt $released) { continue }
        if ($entry.Local) { $post.LocalAllowed++ } else { $post.ExternalAllowed++ }
    }
    foreach ($route in $routes) {
        if ($route.At -lt $released) { continue }
        $post.Forwarded++
        $owners=@{}
        foreach ($candidate in $sources[$route.Source]) {
            $age=($route.At-$candidate.Time).TotalSeconds
            if ($age -ge 0 -and $age -le 10) { $owners["$($candidate.PID)/$($candidate.Role)"]=$candidate.Role }
        }
        if ($owners.Count -eq 1 -and @($owners.Values)[0] -in 'Code','Desktop','Probe') { $post['Possible'+@($owners.Values)[0]]++ }
        else { $post.Unknown++ }
    }
}
[pscustomobject]@{
    StageTotals=$diag.StageTotals; ResourcesByRole=$diag.ResourcesByRole; ProcessCounts=$diag.ProcessCounts
    DialReasons=$diag.DialReasons; LaterForwarded=$diag.LaterForwarded; MaxFollowupMs=$diag.MaxFollowupMs; SkippedDials=$diag.SkippedDials
    IdentityApis=$diag.IdentityApis; IdentityOmitted=$diag.IdentityOmitted; IdentityErrors=$diag.IdentityErrors; IdentityReasons=$diag.IdentityReasons; IdentityBatches=$diag.IdentityBatches
    SnapshotMatches=$diag.SnapshotMatches; SnapshotMultiple=$diag.SnapshotMultiple
    AmbiguousExits=$diag.AmbiguousExits; NearbyExits=$diag.NearbyExits; TimeOnlyExits=$diag.TimeOnlyExits; CandidateCount=$diag.CandidateCount; SkippedCandidates=$diag.SkippedCandidates
    CodeUpdate=$diag.CodeUpdate; UpdateKind=$diag.UpdateKind; ProbeCancelled=$diag.ProbeCancelled
    ProbeIssues=$diag.ProbeIssues; Unexpected=$diag.Unexpected; IngressUnverified=$unknownIngress
    OriginConflict=$diag.OriginConflict
    UnexpectedScope='非预期代理链、收尾错误对端及可核实的代理和探测程序异常放行。缺少入口信息的代理外联另计 IngressUnverified。'
    LeaseReleasedUtc=$released; ProxyStoppedUtc=$proxyStopped; AfterRelease=$post
    GuardVersion=$guardVersion; AuditIntervalsOverOrEqual30s=$pauses; ClockRegressions=$clockBack
    Resources=@(Get-GuardResourceTrend $resourceRows)
    AuditStageMaxima=$(if ($timing.Samples) { [pscustomobject]$timing })
    ExitProbeFailures=$probeFailures.ToArray()
    UnavailableResources=$unavailable; MaxAuditLagMs=$maxDelay; MaxBatchIntervalSec=[math]::Round($gapSeconds,2)
    ToolDnsEvents=$toolDns; TwoSourceWouldReject=$one+$unknown+$asnConflict
    ToolReview=$(if ($IncludeSecurity) { Measure-GuardToolHistory $tree })
    SessionStarted=$started; SessionEnded=$ended; Raw=$raw; Unique=$seen.Count; Duplicate=$duplicate
    Conflicts=$conflicts; Expected=$expected; CountDelta=($seen.Count-$expected)
    CoverageErrors=$gaps; UncommittedBatches=$batch.Count; OtherWarnings=$unverified
    DesktopProxy=$desktop; CodeProxy=$code; NonLoopbackAllowed=$direct; NonLoopbackBlocked=$blockedExternal
    ExternalDescendant=$related; PreviewListener=$preview; MissingProcessExit=$missingBoundary; MissingProcessStart=$missingStart
    AsnThree=$three; AsnTwo=$two; AsnOne=$one; AsnUnknown=$unknown; AsnConflict=$asnConflict
    DialFailed=$failedRoutes; PossibleCode=$dial.Code; PossibleDesktop=$dial.Desktop
    PossibleProbe=$dial.Probe; UnknownOrigin=$dial.Unknown; BatchCountErrors=$entryErrors
    Scope='仅核对保存的记录。请同时核查退出报告和独立故障摘要，计数一致不能证明没有漏记。'
}
