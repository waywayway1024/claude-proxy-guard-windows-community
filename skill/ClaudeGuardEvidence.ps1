# Per-session counters survive rotation of the detailed evidence files.
function Get-GuardProbeCategory([string]$Message) {
    switch -Regex ($Message) {
        'Conflicting BGP|Trusted network evidence changed|Unexpected proxy peer' { return 'Conflict' }
        'curl exit 28\b' { return 'Timeout' }
        'curl exit (5|6)\b' { return 'DNS' }
        'curl exit 7\b|CONNECT=[45]\d\d' { return 'Connect' }
        'timed out|deadline' { return 'Timeout' }
        'schannel|TLS(?![=])|SSL|certificate|curl exit (35|60)\b' { return 'TLS' }
        'DNS|resolve host' { return 'DNS' }
        'connect failed|connection refused|failed to connect' { return 'Connect' }
        'timeout' { return 'Timeout' }
        default { return 'InvalidOrUnavailable' }
    }
}

function Get-GuardOriginCheck($Evidence) {
    $votes = 0
    $conflict = $false
    $failures = @{}
    foreach ($source in 'Team Cymru','RIPEstat','RouteViews') {
        $value = [string]$Evidence.AsnSources.$source
        if ($value -cmatch '^AS[1-9]\d*(,AS[1-9]\d*)*$') {
            if ($value -ceq $Evidence.ASN) { $votes++ } else { $conflict = $true }
        } else { $failures[$source] = Get-GuardProbeCategory $value }
    }
    @{ Votes=$votes; Conflict=$conflict; WouldReject=($votes -lt 2 -or $conflict); Failures=$failures }
}

function Get-GuardReportLevel($Stats, $Outcome) {
    if ($Stats.AfterLocal -or $Stats.AfterExternal -or $Stats.AfterForwarded) { return '危险' }
    if ($Stats.Direct -or $Stats.External -or $Stats.Unexpected -or $Stats.OriginConflict -or $Stats.Locked) { return '危险' }
    if ($Outcome -ne 'Completed' -or !$Stats.ReleaseConfirmed -or $Stats.OtherLocal -or $Stats.Gaps.Count) { return '警告' }
    if ($Stats.ResourceErrors -or $Stats.ToolDns -or $Stats.Notes.Count -or $Stats.Related -or $Stats.Preview -or $Stats.Blocked -or $Stats.Failures -or $Stats.SingleOrigin) { return '提示' }
    '正常'
}

# Called from the existing audit worker. No network access or additional monitoring thread.
function Get-GuardResourceSample($Cursor) {
    if (!$Cursor.ResourceTargets -or $Cursor.Closing) { return }
    if ($Cursor.ResourceClock -and $Cursor.ResourceClock.Elapsed.TotalSeconds -lt 60) { return }
    $Cursor.ResourceClock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($item in $Cursor.ResourceTargets) {
        $proc = $null
        try {
            $proc = [Diagnostics.Process]::GetProcessById($item.Id)
            if ($proc.StartTime.ToUniversalTime().Ticks -ne $item.Created) { throw 'Identity changed' }
            @{
                Role=$item.Role; Handles=$proc.HandleCount; Threads=$proc.Threads.Count
                PrivateBytes=$proc.PrivateMemorySize64; CpuMs=[long]$proc.TotalProcessorTime.TotalMilliseconds
            }
        } catch { @{Role=$item.Role; Unavailable=$true} }
        finally { if ($proc) { $proc.Dispose() } }
    }
}

function New-GuardSummary($Ingress, $Port) {
    [hashtable]::Synchronized(@{
        Start = [DateTimeOffset]::Now; Ingress = [string]$Ingress; Port = [int]$Port
        SnapshotMatches=0; SnapshotMultiple=0; SnapshotStarts=@{}; IdentityApis=@{}; IdentityOmitted=0; UnknownBirths=@{}; AmbiguousExits=0; IdentityErrors=@{}; ExitCandidates=@{}; MatchedExits=@{}; TimeOnlyExits=0; CandidateCount=0; NearbyExits=0; SkippedCandidates=0
        DialReasons=@{}; PendingDials=@{}; LaterForwarded=0; MaxFollowupMs=0; SkippedDials=0
        StageTotals=@{}; ResourcesByRole=@{}
        IdentityBatches=0; IdentityReasons=@{}; RetrySuccess=0; DialFailed=0; ProbeMs=0
        UniqueEvents = 0; Duplicates = 0; Failures = 0; Recoveries = 0
        AfterLocal = 0; AfterExternal = 0; AfterForwarded = 0
        Desktop = 0; Code = 0; Direct = 0; Blocked = 0; BlockedExternal = 0; Preview = 0; OtherLocal = 0
        Related = 0; Tools = @{}; Routes = 0; Forwarded = 0; Upstream = 0; Unexpected = 0
        ToolDns = 0; Notes = @{}; LiveWindows = 0; SingleOrigin = 0; DualOrigin = 0; TripleOrigin = 0; OriginConflict = 0
        ProbeIssues = @{}; ResourceCount = 0; Descendant = 0; PreviewExternal = 0
        Boundaries = @{}; Checks = 0; Batches = 0; MaxLag = 0; Gaps = [hashtable]::Synchronized(@{})
        Dns = '未完成核验'; Lease = '尚未确认'; Exit = '未核实'; SeenCode = $false
    })
}

# Keep only the first outstanding failure per target. No target is exported in the index.
function Update-GuardDialSummary($Stats, $Data) {
    if ($Data.Result -eq 'DialFailed') {
        $Stats.DialFailed++
        if ($Data.Chain -and $Data.Chain -cne 'strict-04') { $Stats.Unexpected++ }
        $reason = if ($Data.FailureKind -cin 'Timeout','Refused','Reset','Cancelled','Dns','Unreachable','Eof') { $Data.FailureKind } else { 'Other' }
        $Stats.DialReasons[$reason]++
    }
    if (!$Data.Target -or !$Data.ObservedUtc) { return }
    $at = [DateTimeOffset]::MinValue
    if (![DateTimeOffset]::TryParse([string]$Data.ObservedUtc,[ref]$at)) { return }
    $pending = $Stats.PendingDials
    if ($Data.Result -eq 'DialFailed') {
        if (!$pending.ContainsKey($Data.Target)) {
            if ($pending.Count -ge 512) { $Stats.SkippedDials++; return }
            $pending[$Data.Target]=$at
        }
    } elseif ($Data.Result -eq 'Forwarded' -and $Data.Chain -ceq 'strict-04' -and $pending.ContainsKey($Data.Target)) {
        $ms = ($at - $pending[$Data.Target]).TotalMilliseconds
        if ($ms -lt 0) { return }
        $Stats.LaterForwarded++
        $Stats.MaxFollowupMs=[Math]::Max([long]$Stats.MaxFollowupMs,[long]$ms)
        $pending.Remove($Data.Target)
    }
}

# The ETW stream is available at shutdown. PID/time proximity is diagnostic only.
function Add-GuardIdentityExample($Stats, $Data, [datetime]$Observed=[datetime]::UtcNow) {
    $Stats.IdentityOmitted += [int]$Data.Omitted
    if ($Data.Samples) {
        foreach ($entry in $Data.Samples) { Add-GuardIdentitySample $Stats $entry $Observed }
    } elseif ($Data.Examples) {
        # Older evidence stored a single example per reason.
        $reasons=if ($Data.Examples -is [Collections.IDictionary]) { $Data.Examples.Keys }
            else { $Data.Examples.PSObject.Properties.Name }
        foreach ($reason in $reasons) {
            if ($reason) { Add-GuardIdentitySample $Stats $Data.Examples.$reason $Observed }
        }
    }
}

function Add-GuardIdentitySample($Stats, $sample, [datetime]$Observed) {
    if (!$sample -or !$sample.PID) { return }
    $api=if ($sample.Api) { $sample.Api } else { 'Unknown' }
    $Stats.IdentityApis[$api]++
    $Stats.IdentityErrors[[string]$sample.ErrorCode]++
    if ($sample.ErrorCode -ne 87) { return }
    if ($Stats.CandidateCount -ge 2048) { $Stats.SkippedCandidates++; return }
    $key=[string]$sample.PID
    if (!$Stats.ExitCandidates.ContainsKey($key)) {
        $Stats.ExitCandidates[$key]=[Collections.Generic.List[object]]::new()
    }
    # Legacy Windows PowerShell JSON can shift DateTime.MinValue by the UTC offset.
    # A year-one timestamp cannot represent a Windows process creation time.
    $created=$sample.Created
    # Windows PowerShell 5.1 serialized some absent birth timestamps as {}.
    # Only an empty object is unknown. Never turn a malformed populated identity into a time match.
    if (($created -is [pscustomobject] -and !@($created.PSObject.Properties).Count) -or
        ($created -is [Collections.IDictionary] -and !$created.Count)) { $created=$null }
    if (($created -is [datetime] -and $created.Year -eq 1) -or
        ($created -is [string] -and $created -match '^0001-01-01(?:T| )')) { $created=$null }
    $observedAt=[datetimeoffset]::MinValue
    if ($sample.ObservedUtc -and [datetimeoffset]::TryParse($sample.ObservedUtc,[ref]$observedAt)) {
        $Observed=$observedAt.UtcDateTime
    }
    $candidate=@{At=$Observed.ToUniversalTime(); Created=$created; Cim=$sample.Cim}
    # Snapshot correlation is diagnostic only. Never supply a missing identity to policy.
    if (!$created -and $sample.Api -eq 'OpenProcess' -and $sample.ParentPID -and $sample.SnapshotUtc) {
        $snapshot=[datetimeoffset]::MinValue
        if ($sample.SnapshotUtc -is [datetime]) { $snapshot=[datetimeoffset]$sample.SnapshotUtc }
        elseif (![datetimeoffset]::TryParse([string]$sample.SnapshotUtc,[ref]$snapshot)) { $snapshot=[datetimeoffset]::MinValue }
        # Older logs only have the later sample time. Reject inverted or malformed intervals.
        $until=$candidate.At
        if ($null -ne $sample.LookupFailedUtc) {
            $failed=[datetimeoffset]::MinValue
            if ($sample.LookupFailedUtc -is [datetime]) { $failed=[datetimeoffset]$sample.LookupFailedUtc }
            elseif (![datetimeoffset]::TryParse([string]$sample.LookupFailedUtc,[ref]$failed)) { $failed=[datetimeoffset]::MinValue }
            $until=$failed.UtcDateTime
        }
        if ($snapshot.Year -gt 1 -and $snapshot.UtcDateTime -le $until -and $until -le $candidate.At) {
            $candidate.Until=$until
            $candidate.Snapshot=$snapshot.UtcDateTime
            $candidate.Parent=[string]$sample.ParentPID
        }
    }
    $Stats.ExitCandidates[$key].Add($candidate)
    if (!$created) {
        if (!$Stats.UnknownBirths[$key]) { $Stats.UnknownBirths[$key]=[Collections.Generic.List[object]]::new() }
        $Stats.UnknownBirths[$key].Add($candidate)
    }
    $Stats.CandidateCount++
}

function Add-GuardSnapshotStart($Stats,$IdText,$Parent,$Created) {
    if (!$Stats.UnknownBirths.ContainsKey($IdText)) { return }
    # One latest start per candidate PID. An intervening start invalidates the old lineage.
    $Stats.SnapshotStarts[$IdText]=@{Parent=[string]$Parent; Created=[string]$Created}
}

function Compare-GuardExitTime($Stats, $Fields, [datetime]$At) {
    $key=[string]$Fields.ProcessID
    $list=$Stats.ExitCandidates[$key]
    $unknown=$Stats.UnknownBirths[$key]
    if (!$list -and !$unknown) { return }
    $stamp=$At.ToUniversalTime()
    $start=$Stats.SnapshotStarts[$key]
    $birth=[datetimeoffset]::MinValue
    $paired=$start -and $start.Created -and $start.Created -ceq [string]$Fields.CreateTime -and
        [datetimeoffset]::TryParse($start.Created,[ref]$birth) -and $birth.Year -gt 1
    if ($paired) { $Stats.SnapshotStarts.Remove($key) }
    # Keep checking time-only candidates after a first nearby exit. PID reuse is not proof of identity.
    foreach ($candidate in $unknown) {
        $age=($candidate.At-$stamp).TotalSeconds
        if ($age -lt 0 -or $age -gt 10) { continue }
        if ($paired -and $candidate.Snapshot -and $candidate.Parent -ceq $start.Parent -and
            $birth.UtcDateTime -le $candidate.Snapshot -and $candidate.Snapshot -le $stamp -and $stamp -le $candidate.Until) {
            if (!$candidate.SpanExit) {
                $candidate.SpanExit=$stamp
                $Stats.SnapshotMatches++
            } elseif ($candidate.SpanExit -ne $stamp -and !$candidate.SpanMultiple) {
                $candidate.SpanMultiple=$true
                $Stats.SnapshotMultiple++
            }
        }
        if ($candidate.Ambiguous) { continue }
        if (!$candidate.FirstExit) { $candidate.FirstExit=$stamp }
        elseif ($candidate.FirstExit -ne $stamp) {
            $candidate.Ambiguous=$true
            $Stats.AmbiguousExits++
        }
    }
    if (!$list) { return }
    $exitKey="$key|$($stamp.Ticks)"
    if ($Stats.MatchedExits.ContainsKey($exitKey)) { return }
    # Prefer a matching birth timestamp over a nearby PID with no timestamp.
    $match=-1
    for ($i=0; $i -lt $list.Count; $i++) {
        $item=$list[$i]
        $delta=($item.At - $At.ToUniversalTime()).TotalSeconds
        if ($delta -lt 0 -or $delta -gt 10) { continue }
        if ($item.Created) {
            $born=[datetimeoffset]::MinValue
            if (![datetimeoffset]::TryParse([string]$Fields.CreateTime,[ref]$born)) { continue }
            $identity=[datetimeoffset]::MinValue
            if ($item.Created -is [datetime]) { $identity=[datetimeoffset]$item.Created }
            elseif (![datetimeoffset]::TryParse([string]$item.Created,[ref]$identity)) { continue }
            $ticks=$identity.UtcDateTime.Ticks
            $diff=$born.UtcDateTime.Ticks-$ticks
            if ($diff -ne 0 -and !($item.Cim -and $ticks%10 -eq 0 -and $diff -ge 0 -and $diff -le 9)) { continue }
            $match=$i
            break
        }
        if ($match -lt 0) { $match=$i }
    }
    if ($match -lt 0) { return }
    if (!$list[$match].Created) { $Stats.TimeOnlyExits++ }
    $Stats.MatchedExits[$exitKey]=$true
    $list.RemoveAt($match)
    $Stats.NearbyExits++
    if (!$list.Count) { $Stats.ExitCandidates.Remove($key) }
}

function Update-GuardSummary($Stats, $Type, $Data) {
    switch ($Type) {
        'LeaseAcquired' { $Stats.AcquiredAt=[DateTimeOffset]::Now; $Stats.Lease = '已取得，未确认撤销' }
        'LeaseReleased' { $Stats.ReleaseConfirmed = $true; $Stats.Lease = '已撤销'; $Stats.Dns = '检查通过，未发现违规查询' }
        'Lockdown' {
            $Stats.Locked = $true
            if ($Data.StateError) { $Stats.Gaps['锁定状态写入失败']=1 }
            if ($Data.MarkerError) { $Stats.Gaps['后备锁定标记写入失败']=1 }
            if ($Data.EventError) { $Stats.Gaps['锁定事件写入失败']=1 }
            if ($Data.LeaseReleasedUtc) { $Stats.ReleaseAt=[datetimeoffset]$Data.LeaseReleasedUtc }
            if ($Data.Lease -eq 'Unconfirmed') { $Stats.Gaps['未确认临时许可已撤销']=1 }
            $Stats.Stage = if ($Data.Lease -eq 'NotAcquired') { '预检' } elseif (!$Stats.Acknowledged) { '启动' } else { '运行' }
            $Stats.ProbeCodes = @([regex]::Matches([string]$Data.Error, 'curl exit (\d+)') | ForEach-Object { $_.Groups[1].Value })
            $Stats.Attempts = @([regex]::Matches([string]$Data.Error,'CONNECT=\d+ local-TCP=[\d.]+s TLS=[\d.]+s first-byte=[\d.]+s total=[\d.]+s') | ForEach-Object { $_.Value })
            $Stats.Interruption = switch -Regex ($Data.Error) {
                'permitted Claude to connect outside loopback' { 'Windows 记录到 Claude 非回环连接放行'; break }
                'WFP lease release|Guard supervisor release unconfirmed' { '临时联网许可撤销未确认'; break }
                'Critical audit' { '关键连接审计未通过'; break }
                'desktop process acknowledgement' { '桌面进程启动确认异常'; break }
                'publisher verification' { 'Claude Code 发布者验证失败'; break }
                'Claude Code installation changed' { 'Claude Code 路径变化，可能发生更新'; break }
                'Claude package changed|Claude changed during preflight' { '桌面应用包变化，可能发生更新'; break }
                'Trusted network evidence changed|Conflicting BGP' { '出口基准变化或来源冲突'; break }
                'exit-IP/country.*(curl exit 28|deadline|timed out)' { '出口 IP 与国家核验超时'; break }
                default { '其他保护异常，详见退出记录' }
            }
            if ($Data.Stage -eq 'FinalAudit') { $Stats.Stage='撤权后终审' }
            if ($Data.Error -match 'ASN|probe|TLS|DNS|HTTPS|BGP|Unexpected proxy peer') {
                $Stats.ProbeIssues[(Get-GuardProbeCategory $Data.Error)]++
            }
            if ($Data.ProxyKillError) { $Stats.Gaps['独立代理停止请求失败']=1 }
            if ($Data.ProxyWaitError) { $Stats.Gaps['独立代理退出检查曾失败']=1 }
            if ($Data.ProxyStoppedUtc) { $Stats.ProxyStopped=$true }
            if ($Data.IngressReleaseError) { $Stats.Gaps['未确认入口许可已撤销']=1 }
            if ($Data.Lease -eq 'Unconfirmed' -or $Data.IngressReleaseError) {
                $Stats.Lease = '撤销未确认'
                $Stats.ReleaseConfirmed = $false
            }
            elseif ($Data.Lease -eq 'Released') { $Stats.Lease = '已撤销' }
            elseif ($Data.Lease -eq 'NotAcquired') { $Stats.Lease = '未取得' }
            if ($Data.Error -match 'Observed a Windows DNS lookup') { $Stats.Dns = '触发域名查询保护，是否外发待核实' }
            elseif ($Data.Error -match 'DNS') { $Stats.Dns = '检查异常' }
        }
        'ExitVerified' {
            if ($Data.Verified) {
                $Stats.Checks++
                foreach ($name in 'ExitMs','AsnMs','DnsCheckMs','CymruMs','RipeMs','RouteViewsMs','MetadataMs','AsnRetryMs','ExitRetryMs') {
                    if ($null -eq $Data.ProbeStages.$name) { continue }
                    $ms=[long]$Data.ProbeStages.$name
                    if (!$Stats.StageTotals[$name]) { $Stats.StageTotals[$name]=@{Count=0;SumMs=0L;MaxMs=0L} }
                    $timing=$Stats.StageTotals[$name]
                    $timing.Count++
                    $timing.SumMs+=$ms
                    $timing.MaxMs=[Math]::Max([long]$timing.MaxMs,$ms)
                }
                if ($Data.ExitProbeRetry) { $Stats.RetrySuccess++ }
                $Stats.ProbeMs = [Math]::Max([long]$Stats.ProbeMs,[long]$Data.DurationMs)
                $Stats.ToolDns += [int]$Data.ToolDnsEvents
                if ($Data.AsnSources) {
                    $check = Get-GuardOriginCheck $Data
                    if ($check.Conflict) { $Stats.OriginConflict++ }
                    elseif ($check.Votes -eq 3) { $Stats.TripleOrigin++ }
                    elseif ($check.Votes -eq 2) { $Stats.DualOrigin++ }
                    else { $Stats.SingleOrigin++ }
                    foreach ($issue in $check.Failures.Values) { $Stats.ProbeIssues[$issue]++ }
                }
                $Stats.Exit = "$($Data.IPv4) / $($Data.Country) / $($Data.ASN)"
            }
        }
        'ProxyRoute' {
            $Stats.Routes++
            if ($Data.Result -eq 'DialFailed' -or $Stats.PendingDials.Count) { Update-GuardDialSummary $Stats $Data }
            if ($Data.Result -eq 'Forwarded') {
                $Stats.Forwarded++
                if ($Stats.ReleaseAt) {
                    if (!$Data.ObservedUtc) { $Stats.Gaps['代理转发时间缺失'] = 1 }
                    elseif ([datetimeoffset]$Data.ObservedUtc -ge $Stats.ReleaseAt) { $Stats.AfterForwarded++ }
                }
                if ($Data.Chain -ne 'strict-04') { $Stats.Unexpected++ }
            }
        }
        'AuditCoverage' {
            if ($Data.ToRecordId -lt $Data.FromRecordId) { $Stats.Gaps['安全日志编号回退'] = 1 }
            if ($Stats.Batches -and $Stats.LastId -ne $Data.FromRecordId) { $Stats.Gaps['连接记录不连续'] = 1 }
            $Stats.LastId = $Data.ToRecordId
            $Stats.Batches++
            if ($Data.Resources) {
                $Stats.ResourceCount++
                foreach ($resource in $Data.Resources) {
                    if ($resource.Unavailable) { $Stats.ResourceErrors++; continue }
                    if ($resource.Role -notin 'Broker','Proxy','Supervisor' -or $null -eq $resource.Handles) { continue }
                    $handles=[int]$resource.Handles
                    if (!$Stats.ResourcesByRole[$resource.Role]) {
                        $Stats.ResourcesByRole[$resource.Role]=@{First=$handles;Last=$handles;Peak=$handles;MaxDrop=0;Samples=0}
                    }
                    $usage=$Stats.ResourcesByRole[$resource.Role]
                    $usage.Samples++
                    $usage.MaxDrop=[Math]::Max([int]$usage.MaxDrop,([int]$usage.Last-$handles))
                    $usage.Peak=[Math]::Max([int]$usage.Peak,$handles)
                    $usage.Last=$handles
                }
            }
            if ($Data.LagMs -gt $Stats.MaxLag) { $Stats.MaxLag = $Data.LagMs }
        }
        'RelatedProcessConnection' {
            $Stats.Related++
            if ($Data.Role -eq 'Descendant') { $Stats.Descendant++ }
            elseif ($Data.Role -eq 'PreviewListener') { $Stats.PreviewExternal++ }
            $name = [IO.Path]::GetFileName($Data.Fields.Application)
            if ($name) { $Stats.Tools[$name]++ }
        }
        'PreexistingCowork' { $Stats.Notes['采集前已有 Cowork 进程，已记录关联起点，启动及此前流量未核实'] = 1 }
        'ProcessStarted' {
            if ($Data.Image -match '\\claude-code(?:-spare)?\\.*claude\.exe$') { $Stats.SeenCode = $true }
        }
        'ProcessAcknowledged' { $Stats.Acknowledged = $true }
        'ProcessBoundary' {
            $categories = @{ Desktop='Claude 桌面端'; Code='Claude Code'; Proxy='独立代理'; Windows='Windows 系统关联'; Tool='外部工具'; Unknown='归属未知' }
            $reasons = @{ Alive='最后快照仍存活，未观察到退出'; MissingExit='缺少退出事件，原因未知'; MissingStart='缺少启动事件'; Reused='PID 已复用，原进程退出未核实'; Unverified='身份无法核实' }
            $label = "$($categories[$Data.Category]) · $($reasons[$Data.Reason])"
            if ($Data.Category -eq 'Desktop' -and $Data.Name -ieq 'cowork-svc.exe' -and $Data.Reason -eq 'Alive') {
                if ($Data.CoworkServiceVerified -eq $true) {
                    $label = 'Cowork 后台服务 · 与运行中的 CoworkVMServiceStore 实例一致，退出未核实'
                } else {
                    $label = 'cowork-svc.exe · 截止时仍存活，服务身份未核实'
                }
            }
            $Stats.Boundaries[$label]++
            if ($Data.Category -eq 'Windows' -and $Data.Reason -eq 'Alive' -and
                $Data.Name -ieq 'RuntimeBroker.exe' -and $Data.SystemBrokerVerified -eq $true) { $Stats.LiveWindows++ }
            else { $Stats.Gaps['部分进程缺少启动或退出记录'] = 1 }
        }
        'ProcessAuditSummary' {
            $Stats.ProcessSummary = $true
            $Stats.ProcessCounts = $Data
            if ($Data.SnapshotError) { $Stats.Gaps['进程快照不可用'] = 1 }
            $Stats.OnlyLiveWindows = $Data.Starts -gt 0 -and $Stats.LiveWindows -gt 0 -and
                $Stats.LiveWindows -eq $Data.Unresolved -and !$Data.MissingStarts -and
                ($Data.Starts - $Data.Stops) -eq $Stats.LiveWindows -and !$Data.SnapshotError
            if ($Stats.OnlyLiveWindows) { $Stats.Notes['系统关联进程在采集截止前仍存活，退出时刻未核实'] = 1 }
            elseif (!$Data.Starts -or $Data.Starts -ne $Data.Stops -or $Data.Unresolved) { $Stats.Gaps['部分进程缺少启动或退出记录'] = 1 }
        }
        'ClaudeDirectConnection' { $Stats.External = $true }
        'WfpConnection' {
            $f = $Data.Fields
            if ($f.Direction -ne '%%14593') { return }
            $core = $f.Application -match '\\AnthropicPBC\.Claude_[^\\]+\\'
            if ($Data.EventId -eq 5157 -and $core) { $Stats.Blocked++ }
            elseif ($Data.EventId -ne 5156) { return }
            $address = $null
            if (![Net.IPAddress]::TryParse($f.DestAddress, [ref]$address)) { $Stats.Gaps['连接目标无法解析'] = 1; return }
            if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
            $local = [Net.IPAddress]::IsLoopback($address)
            if ($Data.EventId -eq 5157) {
                if (!$local) { $Stats.BlockedExternal++ }
                return
            }
            if ($core) {
                if ($Stats.ReleaseAt) {
                    if (!$Data.Time) { $Stats.Gaps['放行事件时间缺失'] = 1 }
                    elseif ([datetimeoffset]$Data.Time -ge $Stats.ReleaseAt) {
                        if ($local) { $Stats.AfterLocal++ } else { $Stats.AfterExternal++ }
                    }
                }
                if (!$local) { $Stats.Direct++; $Stats.External = $true; return }
                if ($address.ToString() -ne '127.0.0.1' -or $f.Protocol -ne 6) { $Stats.OtherLocal++ }
                elseif ($f.DestPort -eq 8001) { $Stats.Preview++ }
                elseif ($f.DestPort -ne 27897) { $Stats.OtherLocal++ }
                elseif ($f.Application -match '\\claude-code(?:-spare)?\\') { $Stats.Code++ }
                else { $Stats.Desktop++ }
            } elseif ($f.Application -match '\\MihomoStrict\.exe$' -and !$local) {
                if ($address.ToString() -eq $Stats.Ingress -and $f.DestPort -eq $Stats.Port -and $f.Protocol -eq 6) { $Stats.Upstream++ }
                else { $Stats.Unexpected++ }
            } elseif ($f.Application -match '\\ProbeCurl\.exe$' -and !$local) { $Stats.Unexpected++ }
        }
        'ProcessAuditGap' {
            if ($Data.Reason -eq 'Unpaired' -and $Stats.OnlyLiveWindows) { return }
            if ($Data.Reason -eq 'SnapshotUnavailable') { $Stats.Gaps['进程快照不可用'] = 1 }
            elseif ($Data.Reason -eq 'TraceFailed') { $Stats.Gaps['进程采集失败'] = 1 }
            elseif ($Data.Reason -eq 'CleanupFailed') { $Stats.Gaps['进程跟踪文件清理失败'] = 1 }
            elseif (!$Stats.Gaps['部分进程缺少启动或退出记录']) { $Stats.Gaps['进程记录不完整'] = 1 }
        }
        'ProxyAuditGap' { $Stats.Gaps['代理转发记录不完整'] = 1 }
        'AuditPolicyUnverified' { $Stats.Gaps['Windows 连接审计未确认启用'] = 1 }
        'RelatedProcessAuditGap' {
            $Stats.Gaps['关联程序归因不完整'] = 1
            $Stats.IdentityBatches++
            Add-GuardIdentityExample $Stats $Data
            $Stats.LastIdentity = [DateTimeOffset]::Now
            if (!$Stats.FirstIdentity) { $Stats.FirstIdentity = $Stats.LastIdentity }
            foreach ($reason in $Data.Reasons) { $Stats.IdentityReasons[$reason]++ }
        }
        'CodeUpdateReview' { $Stats.CodeUpdate = $Data.Status; $Stats.UpdateKind=$Data.Kind }
        'ObservationCancelled' { $Stats.ProbeCancelled=$true }
        'DesktopAckFailed' { $Stats.AckFailure = $Data.Reason }
        'AuditGap' { $Stats.Gaps['系统安全日志有缺口'] = 1 }
        'AuditReadFailed' { $Stats.Gaps['连接审计读取失败'] = 1 }
        'ObservationCleanupFailed' {
            $Stats.Gaps['出口验证收尾失败'] = 1
            if ($Data.Error -match 'Unexpected proxy peer') {
                $Stats.Unexpected++
                $Stats.ProbeIssues['Conflict']++
            } elseif ($Data.Error -match 'Conflicting BGP') {
                $Stats.OriginConflict++
                $Stats.ProbeIssues['Conflict']++
            }
        }
        'SessionCleanupFailed' { $Stats.Gaps['保护会话清理失败'] = 1 }
        'LockdownPathSyncFailed' { $Stats.Gaps['程序阻断规则同步失败'] = 1 }
    }
}

function Complete-GuardSummaryGaps($Stats) {
    $gaps = $Stats.Gaps
    if (!$Stats.Acknowledged) { $gaps['没有收到桌面端启动确认'] = 1 }
    if (!$Stats.ProcessSummary) { $gaps['缺少进程审计汇总'] = 1 }
    if (!$Stats.Batches -or !$Stats.Desktop) { $gaps['缺少桌面端代理连接记录'] = 1 }
    if ($Stats.SeenCode -and !$Stats.Code) { $Stats.Notes['Claude Code 已运行但未观察到代理连接，业务联网未验证'] = 1 }
    if (!$Stats.Checks -or !$Stats.Upstream -or !$Stats.Forwarded) { $gaps['出口或代理转发证据不足'] = 1 }
    if ($Stats.Lease -ne '已撤销') { $gaps['未确认临时许可已撤销'] = 1 }
    if ($Stats.ReleaseAt -and !$Stats.ProxyStopped) { $gaps['独立代理停止未确认'] = 1 }
}
function Format-GuardSummary($Stats, $Outcome, $Node) {
    Complete-GuardSummaryGaps $Stats
    $gaps=$Stats.Gaps
    $verdict = if ($Stats.Direct -or $Stats.External) { '警报：Windows 放行了 Claude 的非本机连接，请检查日志' }
        elseif ($Stats.AfterLocal -or $Stats.AfterForwarded) { '撤权后仍有放行或代理转发记录，需复核' }
        elseif ($Stats.Unexpected -or $Stats.OtherLocal) { '警报：发现预期以外的连接路径，请检查日志' }
        elseif ($Stats.OriginConflict) { '检测到 ASN 冲突，请检查出口记录' }
        elseif ($Stats.Locked -or $Outcome -ne 'Completed') { '保护中断，不能确认全程连接路径' }
        elseif ($gaps.Count) { '证据不完整，无法确认全程是否直连' }
        elseif ($Stats.Preview) { '未发现 Claude 直接外连，预览服务后续流量需另核实' }
        else { '已记录的 Claude 连接中未发现直接外连' }
    $reason = if ($Stats.Locked) { '触发保护锁定' } elseif ($Outcome -eq 'Completed') { '会话完成' } else { '保护检查未完成' }
    $codeText = if ($Stats.Code) { $Stats.Code } else { '未观察到' }
    $elapsed = [DateTimeOffset]::Now - $Stats.Start
    "—— 本次网络安全报告 · v2.6.0-rc.9 · $($Stats.Start.ToString('MM-dd HH:mm')) 起，共 $([int]$elapsed.TotalSeconds) 秒 ——"
    $level = Get-GuardReportLevel $Stats $Outcome
    "[$level] $reason · $verdict"
    if ($Stats.Interruption) { "中断原因  $($Stats.Interruption)" }
    if ($Stats.AckFailure) { "启动确认  $($Stats.AckFailure)" }
    if ($Stats.CodeUpdate) { "版本复核  $($Stats.CodeUpdate)" }
    if ($Stats.IdentityBatches) {
        "关联进程核实缺口  $($Stats.IdentityBatches) 批，首次 $($Stats.FirstIdentity.ToString('HH:mm:ss'))，末次 $($Stats.LastIdentity.ToString('HH:mm:ss'))"
    }
    "出口核验重试成功 $($Stats.RetrySuccess) 次，成功轮最长 $($Stats.ProbeMs) 毫秒，代理拨号失败 $($Stats.DialFailed) 条"
    if ($Stats.ProbeCancelled) { '关停时已取消在途核验，未计为通过。' }
    if ($Stats.CodeUpdate) {
        if ($Stats.UpdateKind -eq 'SignedAddition') { '新增文件发布者核验通过。请等待更新完成，使用保护快捷方式重新验证。' }
        else { '安装路径变化尚需复核。请检查文件与签名，保持保护锁定。' }
    }
    if ($Stats.CandidateCount) {
        "关联进程错误 87 样例 $($Stats.CandidateCount) 个，其中 $($Stats.NearbyExits) 个在此前 10 秒内有同 PID 退出记录（仅靠时间邻近 $($Stats.TimeOnlyExits) 个）。缺失创建时间且对应多个退出候选的样例 $($Stats.AmbiguousExits) 个，未纳入比对 $($Stats.SkippedCandidates) 个，另有超出每批样例上限 $($Stats.IdentityOmitted) 个。仅供诊断，仍保留缺口。"
        "其中 $($Stats.SnapshotMatches) 个样例的父 PID 相符，且配对进程的生命周期覆盖快照时刻（多候选 $($Stats.SnapshotMultiple) 个）。仅作竞态线索，不确认身份。"
    }
    if ($Stats.DialFailed) {
        $counts=foreach ($kind in ($Stats.DialReasons.Keys | Sort-Object)) { "$kind=$($Stats.DialReasons[$kind])" }
        "拨号失败分类  $($counts -join ' ')。同目标后续转发 $($Stats.LaterForwarded) 组，最长间隔 $($Stats.MaxFollowupMs) 毫秒，超限跳过 $($Stats.SkippedDials) 条。仅按日志接收时间统计。"
    }
    $labels=[ordered]@{ExitMs='出口 IP 与国家'; AsnMs='ASN 并行查询'; DnsCheckMs='DNS 收尾检查'
        CymruMs='Team Cymru'; RipeMs='RIPEstat'; RouteViewsMs='RouteViews'; MetadataMs='RouteViews 元数据'
        AsnRetryMs='ASN 重试合计'; ExitRetryMs='出口重试'}
    foreach ($name in $labels.Keys) {
        $t=$Stats.StageTotals[$name]
        if ($t.Count) { "成功轮次 · $($labels[$name])  $($t.Count) 次，平均 $([math]::Round($t.SumMs/$t.Count)) 毫秒，最长 $($t.MaxMs) 毫秒" }
    }
    foreach ($role in 'Broker','Supervisor','Proxy') {
        $h=$Stats.ResourcesByRole[$role]
        if ($h) { "$role 句柄  $($h.First) → $($h.Last)，峰值 $($h.Peak)，相邻采样最大回落 $($h.MaxDrop)" }
    }
    if ($Stats.ProbeCodes) { "失败阶段  $($Stats.Stage) · curl $($Stats.ProbeCodes -join ' → ')" }
    if ($Stats.ReleaseAt) {
        $proxyState = if ($Stats.ProxyStopped) { '独立代理已停止' } else { '独立代理停止未核实' }
        "撤权后记录  Claude 回环放行 $($Stats.AfterLocal) / 非回环放行 $($Stats.AfterExternal) / 代理转发观测 $($Stats.AfterForwarded) · $proxyState"
        '代理转发按日志接收时刻统计，可能含在途请求，不代表实际传输时刻。'
    } else { '撤权后记录  缺少撤权时间，无法统计。' }
    "ASN 旁路统计  三源 $($Stats.TripleOrigin) / 双源 $($Stats.DualOrigin) / 不足双源 $($Stats.SingleOrigin) / 冲突 $($Stats.OriginConflict)"
    if ($Stats.ProbeIssues.Count) { '探测来源异常  ' + (($Stats.ProbeIssues.Keys | Sort-Object | ForEach-Object { "$_ $($Stats.ProbeIssues[$_])" }) -join '、') }
    if ($Stats.ResourceErrors) { "资源数据缺失 $($Stats.ResourceErrors) 次，未计入趋势" }
    if ($Stats.ToolDns) { "子进程 DNS 事件 $($Stats.ToolDns) 条，含缓存查询，不能据此认定外发" }
    "外部工具非回环放行  子进程 $($Stats.Descendant) / 预览监听程序 $($Stats.PreviewExternal)    资源采样 $($Stats.ResourceCount) 轮"
    if ($Stats.Notes.Count) { '提示事项  ' + (($Stats.Notes.Keys | Sort-Object) -join '、') }
    "节点  $Node    最近探测  $($Stats.Exit)    探测成功 $($Stats.Checks) 次"
    "经本机代理的放行事件  Desktop $($Stats.Desktop)  /  Code $codeText"
    "非本机放行告警 $($Stats.Direct)  /  出站阻断 $($Stats.Blocked)（其中非回环阻断 $([int]$Stats.BlockedExternal)）  /  预览 $($Stats.Preview)  /  其他本机 $($Stats.OtherLocal)"
    "代理转发 $($Stats.Forwarded)  /  批准入口连接 $($Stats.Upstream)  /  代理路径异常 $($Stats.Unexpected)"
    "DNS  $($Stats.Dns)    临时联网许可  $($Stats.Lease)"
    "连接审计 $($Stats.Batches) 批，最大观测积压 $($Stats.MaxLag) 毫秒。外部关联程序放行 $($Stats.Related) 次，单独统计。"
    "WFP 已提交 $($Stats.UniqueEvents) 条，批内重复跳过 $($Stats.Duplicates) 条。关键审计失败 $($Stats.Failures) 次，恢复 $($Stats.Recoveries) 次。"
    if ($Stats.ProcessCounts) {
        $pc = $Stats.ProcessCounts
        "进程审计  启动 $($pc.Starts) 次，退出 $($pc.Stops) 次"
        if ($pc.ElapsedMs) { "进程审计收尾  $($pc.ElapsedMs) 毫秒，读取 $($pc.ReadMs) 毫秒，处理及写入 $($pc.ProcessMs) 毫秒，提交 $($pc.Commits) 批" }
        if ($pc.ParsedEvents) { "进程事件 $($pc.ParsedEvents) 条，读取含初始化 $($pc.OpenMs) 毫秒，处理中解析 $($pc.ParseMs) 毫秒、批写 $($pc.WriteMs) 毫秒" }
        if ($pc.ObservedAfterRelease) { "撤权后额外观察 $($pc.ObservationMs) 毫秒，期间退出 $($pc.LateExits) 个" }
    }
    foreach ($label in ($Stats.Boundaries.Keys | Sort-Object)) { "进程复核  $label  $($Stats.Boundaries[$label]) 个" }
    if ($Stats.Tools.Count) { '关联程序  ' + (($Stats.Tools.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Key) $($_.Value)" }) -join '、') }
    if ($gaps.Count) { '未核实项  ' + (($gaps.Clone().Keys | Sort-Object) -join '、') }
    '范围  Windows 连接事件、代理记录与 DNS 检查。日常报告不含网卡抓包，不能证明所有外部工具的路径。'
}

function Add-GuardEvidenceLine([string]$Log, $Entry, [int]$Depth) {
    Write-GuardLines $Log (($Entry | ConvertTo-Json -Depth $Depth -Compress) + [Environment]::NewLine)
}

function Write-GuardLines([string]$Log, [string]$line) {
    # One append per complete batch. Never retry an ambiguous write.
    $gate = [string]::Intern([IO.Path]::GetFullPath($Log).ToLowerInvariant())
    $bytes = [Text.Encoding]::UTF8.GetBytes($line)
    $delays = @(50,100,200)
    for ($attempt = 0; ; $attempt++) {
        $stream = $null
        # Bounded contention wait. Never retry a write that may already have reached disk.
        if (![Threading.Monitor]::TryEnter($gate, 500)) { throw 'Evidence writer busy.' }
        try {
            if ([IO.File]::Exists($Log) -and [IO.FileInfo]::new($Log).Length + $bytes.Length -gt 32MB) {
                $previous = $Log + '.1'
                if ([IO.File]::Exists($previous)) {
                    # Keep the previous generation if replacement fails.
                    [IO.File]::Replace($Log, $previous, [NullString]::Value)
                } else { [IO.File]::Move($Log, $previous) }
            }
            $stream = [IO.File]::Open($Log, 'OpenOrCreate', 'ReadWrite', 'Read')
            $offset = $stream.Seek(0, 'End')
            if ($offset) {
                $stream.Position = $offset - 1
                if ($stream.ReadByte() -ne 10) { throw 'Evidence tail incomplete.' }
            }
            try {
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush($true)
            } catch {
                # Exclusive writer: only undo our own uncommitted bytes.
                try { $stream.SetLength($offset); $stream.Flush($true) }
                catch { throw 'Evidence rollback uncertain.' }
                throw
            }
            return
        } catch {
            $code = $_.Exception.GetBaseException().HResult -band 65535
            if ($stream -or $code -notin 32,33 -or $attempt -ge $delays.Count) { throw }
        } finally {
            try { if ($stream) { $stream.Dispose() } }
            finally { [Threading.Monitor]::Exit($gate) }
        }
        Start-Sleep -Milliseconds $delays[$attempt]
    }
}

function Write-GuardEvidence {
    param([string]$Directory, [string]$Session, [string]$Type, $Data, [switch]$Snapshot, [switch]$RequireWrite)
    try {
        # An evidence disk failure must not erase a safety fault from the in-memory verdict.
        $critical=$Type -in 'Lockdown','ObservationCleanupFailed'
        if ($critical -and $script:GuardStats) {
            try { Update-GuardSummary $script:GuardStats $Type $Data }
            catch { $script:GuardStats.Gaps['统计失败']=1 }
        }
        $folder = Join-Path $Directory 'Evidence'
        $null = [IO.Directory]::CreateDirectory($folder)
        $log = Join-Path $folder 'session-evidence.jsonl'
        $entry = @{ Time = [DateTimeOffset]::UtcNow.ToString('o'); Session = $Session; Type = $Type; Data = $Data }
        Add-GuardEvidenceLine $log $entry 8
        if (!$critical -and $script:GuardStats) {
            try { Update-GuardSummary $script:GuardStats $Type $Data }
            catch { $script:GuardStats.Gaps['统计失败'] = 1 }
        }
        if ($Snapshot) {
            $processes = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
                $_.ProcessName -match 'Claude|cowork|github-mcp|chrome-native-host|MihomoStrict|ProbeCurl' -or
                $_.Path -match '(?i)AnthropicPBC\.Claude_|\\ClaudeProxyGuardCommunity\\Strict\\'
            } | ForEach-Object {
                @{ PID = $_.Id; Name = $_.ProcessName; Path = $_.Path }
            })
            $inventory = @{ Time = [DateTimeOffset]::UtcNow.ToString('o'); Session = $Session; Type = 'ProcessInventory'; Data = $processes }
            Add-GuardEvidenceLine $log $inventory 5
            $file = Join-Path $folder ($Session + '-' + $Type + '-' + [guid]::NewGuid().ToString('N') + '.xml')
            $output = & (Join-Path $env:SystemRoot 'System32\netsh.exe') wfp show filters "file=$file" verbose=on 2>&1
            if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $file)) {
                throw "WFP snapshot failed: $output"
            }
            $snapshotEntry = @{ Time = [DateTimeOffset]::UtcNow.ToString('o'); Session = $Session; Type = 'WfpSnapshot'; Data = @{
                Stage = $Type; File = [IO.Path]::GetFileName($file); SHA256 = (Get-FileHash -LiteralPath $file).Hash
            }}
            Add-GuardEvidenceLine $log $snapshotEntry 5
            $expired = @(Get-ChildItem -LiteralPath $folder -Filter '*.xml' -File | Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip 48)
            foreach ($item in $expired) { [IO.File]::Delete($item.FullName) }
        }
    } catch {
        if ($script:GuardStats) { $script:GuardStats.Gaps['审计写入失败'] = 1 }
        if ($RequireWrite) { throw }
        if (!$script:GuardStats -or !$script:GuardStats.WriteWarningShown) {
            Write-Warning ('Evidence recording failed: ' + $_.Exception.Message)
            if ($script:GuardStats) { $script:GuardStats.WriteWarningShown = $true }
        }
    }
}
function Write-GuardExitEvidence($Directory, $Session, $Phase, $Evidence, [long]$DurationMs) {
    Write-GuardEvidence $Directory $Session 'ExitVerified' @{
        OriginCheck = Get-GuardOriginCheck $Evidence; ToolDnsEvents = [int]$Evidence.ToolDnsEvents
        Phase = $Phase; DurationMs = $DurationMs; ProbeStages = $Evidence.ProbeStages; IPv4 = $Evidence.ProxyPublicIPv4
        ASN = $Evidence.ASN; Country = $Evidence.Country; Endpoint = $Evidence.ProxyEndpoint
        AsnSources = $Evidence.AsnSources; ExitProbeRetry = $Evidence.ExitProbeRetry; Verified = $true
    }
}

function Test-GuardConnectionAuditPolicy {
    if (!('ClaudeGuardAuditPolicy' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class ClaudeGuardAuditPolicy {
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditQuerySystemPolicy(ref Guid subcategory, uint count, out IntPtr policy);

    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr policy);

    [StructLayout(LayoutKind.Sequential)]
    private struct Policy {
        public Guid Subcategory;
        public uint Flags;
        public Guid Category;
    }

    public static bool SuccessEnabled(Guid subcategory) {
        IntPtr address;
        if (!AuditQuerySystemPolicy(ref subcategory, 1, out address))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            var policy = (Policy)Marshal.PtrToStructure(address, typeof(Policy));
            if (policy.Subcategory != subcategory) throw new InvalidOperationException("Unexpected audit subcategory.");
            return (policy.Flags & 1) != 0;
        } finally {
            AuditFree(address);
        }
    }
}
'@
    }
    [ClaudeGuardAuditPolicy]::SuccessEnabled([guid]'0CCE9226-69AE-11D9-BED3-505054503030')
}

function Get-GuardPreviewOwners {
    # Take a fresh local snapshot every time. Avoid an expensive CIM query
    # on hosts with no preview listener. Never cache an owner across batches.
    $listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    foreach ($endpoint in $listeners) {
        if ($endpoint.Port -ne 8001) { continue }
        $owners = @(Get-NetTCPConnection -State Listen -LocalPort 8001 -ErrorAction Stop)
        foreach ($owner in $owners) {
            if ($owner.LocalAddress -in '127.0.0.1','0.0.0.0','::') { $owner.OwningProcess }
        }
        return
    }
}

function Get-GuardProcessRows([string]$InstallPath) {
    try {
        Initialize-GuardProcessSnapshot
        $rows = [GuardProcessSnapshot]::ReadTree($InstallPath)
        if (!$rows.Count) { throw 'Empty process snapshot.' }
        return $rows
    } catch {
        # Preserve the original fresh enumeration if the native snapshot cannot be used.
        foreach ($item in (Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,CreationDate,ExecutablePath -ErrorAction Stop)) {
            try {
                @{ ProcessId=$item.ProcessId; ParentProcessId=$item.ParentProcessId
                   CreationDate=$item.CreationDate; ExecutablePath=$item.ExecutablePath; Cim=$true }
            } finally { $item.Dispose() }
        }
    }
}

function Set-GuardIdentityGap($Cursor, $Row, $Role) {
    $Cursor.IdentityGap=$true
    if (!$Cursor.IdentityDetails) { $Cursor.IdentityDetails=@{} }
    $reason = if (!$Row.ExecutablePath) { 'Path' } else { 'Created' }
    $key = "$Role/$reason"
    $created=$null
    if ($Row.CreationDate -and $Row.CreationDate -ne [datetime]::MinValue) { $created=$Row.CreationDate }
    # Preserve sub-millisecond precision through Windows PowerShell JSON serialization.
    if ($created -is [datetime]) { $created=$created.ToUniversalTime().ToString('o') }
    if (!$Cursor.IdentitySeen) {
        $Cursor.IdentitySeen=@{}
        $Cursor.IdentitySamples=[Collections.Generic.List[object]]::new()
        $Cursor.IdentityOmitted=0
    }
    # The descendant walk may revisit a row several times in one snapshot.
    $token="$key|$($Row.ProcessId)"
    if ($Cursor.IdentitySeen[$token]) { return }
    $Cursor.IdentitySeen[$token]=$true
    $sample=@{ PID=$Row.ProcessId; ParentPID=$Row.ParentProcessId; Created=$created
        ErrorCode=$Row.IdentityError; Cim=[bool]$Row.Cim; Api=$Row.IdentityApi; Reason=$key
        SnapshotUtc=$Row.SnapshotUtc; LookupFailedUtc=$Row.LookupFailedUtc; ObservedUtc=[datetime]::UtcNow.ToString('o') }
    if (!$Cursor.IdentityDetails[$key]) { $Cursor.IdentityDetails[$key]=$sample }
    if ($Cursor.IdentitySamples.Count -lt 64) { $Cursor.IdentitySamples.Add($sample) }
    else { $Cursor.IdentityOmitted++ }
}

function Get-GuardRelatedProcesses([string]$InstallPath, $Cursor) {
    $processes = @(Get-GuardProcessRows $InstallPath)
    $package = @{}
    $related = @{}
    # Keep known children even after their parent exits. Discard stale PID identities.
    if ($Cursor.KnownChildren) {
        foreach ($p in $processes) {
            $key = [string]$p.ProcessId
            $old = $Cursor.KnownChildren[$key]
            if ($old -and (!$p.ExecutablePath -or !$p.CreationDate -or $p.CreationDate -eq [datetime]::MinValue)) {
                # A different, known creation time proves that the cached PID has been reused.
                if (!$old.Created -or !$p.CreationDate -or $p.CreationDate -eq [datetime]::MinValue -or $old.Created -eq $p.CreationDate) {
                    Set-GuardIdentityGap $Cursor $p 'KnownChild'
                }
            }
            if ($old -and $old.Created -eq $p.CreationDate -and $old.Path -eq $p.ExecutablePath) { $related[$key] = $old }
        }
    }
    foreach ($process in $processes) {
        if ($process.ExecutablePath -and ($process.ExecutablePath.StartsWith($InstallPath + '\', [StringComparison]::OrdinalIgnoreCase) -or
            $process.ExecutablePath -match '\\Claude-Data\\AnthropicPBC\.Claude_[^\\]+\\claude-code(?:-spare)?\\(?:[^\\]+\\){0,2}claude\.exe$')) {
            $package[[string]$process.ProcessId] = $process.CreationDate
        }
    }
    do {
        $count = $related.Count
        foreach ($process in $processes) {
            $id = [string]$process.ProcessId
            $parentId = [string]$process.ParentProcessId
            $parentCreated = $package[$parentId]
            if (!$parentCreated -and $related[$parentId].Role -eq 'Descendant') { $parentCreated = $related[$parentId].Created }
            if ($Cursor -and $parentCreated -and (!$process.ExecutablePath -or !$process.CreationDate -or $process.CreationDate -eq [datetime]::MinValue)) {
                if (!$process.CreationDate -or $process.CreationDate -eq [datetime]::MinValue -or $process.CreationDate -ge $parentCreated) {
                    Set-GuardIdentityGap $Cursor $process 'Descendant'
                }
            }
            if (!$package.ContainsKey($id) -and !$related.ContainsKey($id) -and $parentCreated -and
                $process.ExecutablePath -and $process.CreationDate -ge $parentCreated) {
                $related[$id] = @{ Path = $process.ExecutablePath; Created = $process.CreationDate; Role = 'Descendant' }
            }
        }
    } while ($related.Count -ne $count)
    if ($Cursor) { $Cursor.KnownChildren = $related.Clone() }
    try { $previewIds = @(Get-GuardPreviewOwners) }
    catch {
        if (!$Cursor) { throw }
        $Cursor.PreviewError = $_.Exception.HResult
        return $related
    }
    if (!$previewIds.Count) { return $related }
    foreach ($process in ($processes | Where-Object ProcessId -in $previewIds)) {
        $id = [string]$process.ProcessId
        if ($process.ExecutablePath -and $process.CreationDate -and $process.CreationDate -ne [datetime]::MinValue) {
            $related[$id] = @{ Path = $process.ExecutablePath; Created = $process.CreationDate; Role = 'PreviewListener' }
        } elseif ($Cursor) { Set-GuardIdentityGap $Cursor $process 'PreviewListener' }
    }
    $related
}

function Get-GuardConnectionFinding([int]$EventId, $Fields, [string]$Package, $Related, [datetime]$EventTime) {
    if ($EventId -ne 5156 -or $Fields.Direction -ne '%%14593') { return }
    $address = $null
    if (![Net.IPAddress]::TryParse($Fields.DestAddress, [ref]$address)) { return }
    if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($address)) { return }
    if ($Fields.Application -match '\\Claude-Data\\AnthropicPBC\.Claude_[^\\]+\\claude-code(?:-spare)?\\(?:[^\\]+\\){0,2}claude\.exe$') { return 'ClaudeDirectConnection' }
    if ($Package -and $Fields.Application -match ('[\\/]' + [regex]::Escape($Package) + '[\\/]')) {
        return 'ClaudeDirectConnection'
    }
    $process = $Related[[string]$Fields.ProcessID]
    if ($process -and $process.Created -le $EventTime -and
        $Fields.Application -and $process.Path -match '^[A-Za-z]:' -and
        $Fields.Application.EndsWith($process.Path.Substring(2), [StringComparison]::OrdinalIgnoreCase)) {
        return 'RelatedProcessConnection'
    }
}

function New-GuardEventReader([string]$Query, [switch]$Reverse) {
    $filter = [Diagnostics.Eventing.Reader.EventLogQuery]::new('Security', 'LogName', $Query)
    $filter.ReverseDirection = [bool]$Reverse
    [Diagnostics.Eventing.Reader.EventLogReader]::new($filter)
}

# Boundaries require only identity and timestamp, never formatted event messages.
function Get-GuardSecurityBoundary([switch]$Oldest, [string]$FilterXPath='*') {
    $reader = New-GuardEventReader $FilterXPath -Reverse:(!$Oldest)
    $record = $null
    try {
        $reader.BatchSize = 1
        $record = $reader.ReadEvent()
        if (!$record -or $record.RecordId -le 0 -or !$record.TimeCreated) {
            throw 'Security log boundary is missing or invalid.'
        }
        @{ RecordId=[long]$record.RecordId; TimeCreated=$record.TimeCreated }
    } finally {
        try { if ($record) { $record.Dispose() } }
        finally { $reader.Dispose() }
    }
}

function Write-GuardAuditStatus($Directory, $Session, $Cursor, $State, $Category) {
    # No event payloads or exception strings. Never depend on the primary writer here.
    if (!$Cursor.StrictAudit) { return }
    try {
        $status = [ordered]@{
            Session=$Session; State=$State; Category=$Category; Failures=$Cursor.Failures
            FirstUtc=$Cursor.FirstFaultUtc; LastUtc=$Cursor.LastFaultUtc
            RecordedUtc=[DateTimeOffset]::UtcNow.ToString('o'); Through=$Cursor.RecordId
        }
        $file = Join-Path $Directory ('audit-health-' + $Session + '.jsonl')
        [IO.File]::AppendAllText($file, (($status | ConvertTo-Json -Compress) + [Environment]::NewLine))
    } catch {
        if ($script:GuardStats) { $script:GuardStats.Gaps['独立故障记录写入失败'] = 1 }
    }
}

function Test-GuardAuditExpired($Cursor) {
    $stamp = $Cursor.Committed
    if (!$stamp) { return $false }
    return ($stamp.Timer.ElapsedMilliseconds -ge 30000 -or [DateTimeOffset]::UtcNow -ge $stamp.Deadline)
}

function Assert-GuardAuditReady($Cursor) {
    Assert-GuardConnectionAudit $Cursor
    if ($Cursor.Closing -or !$Cursor.Committed -or $Cursor.Failed -or (Test-GuardAuditExpired $Cursor)) {
        throw 'Critical audit unavailable. Permission cannot be granted.'
    }
}

function Save-GuardAuditBatch($Directory, $Session, $Batch, $Coverage) {
    $folder = Join-Path $Directory 'Evidence'
    $null = [IO.Directory]::CreateDirectory($folder)
    $text = [Text.StringBuilder]::new()
    $batchId = [guid]::NewGuid().ToString('N')
    $Coverage.Batch = $batchId
    $Coverage.Entries = $Batch.Count
    $Batch.Add(@{Type='AuditCoverage'; Data=$Coverage})
    foreach ($item in $Batch) {
        $row = @{ Time=[DateTimeOffset]::UtcNow.ToString('o'); Session=$Session
            Type=$item.Type; Batch=$batchId; Data=$item.Data }
        $null = $text.AppendLine(($row | ConvertTo-Json -Depth 8 -Compress))
        if ($text.Length -gt 8MB) { throw 'Critical audit batch too large.' }
    }
    Write-GuardLines (Join-Path $folder 'session-evidence.jsonl') $text.ToString()
}

function Save-GuardConnectionAudit {
    param([string]$Directory, [string]$Session, [System.Collections.IDictionary]$Cursor,
        [string]$Package, [string]$InstallPath, [scriptblock]$ReportWarning = {}, [switch]$Enforce)
    $auditTimer = [Diagnostics.Stopwatch]::StartNew()
    $issues = @()
    $policyOK = $true
    $latest=$oldest=$tail=$firstPending=$null
    $stage = 'Read'
    if ($script:GuardStats -or $Cursor.StrictAudit) {
        try {
            if (!(Test-GuardConnectionAuditPolicy)) { throw 'WFP auditing is disabled.' }
        } catch {
            $policyOK = $false
            Write-GuardEvidence $Directory $Session 'AuditPolicyUnverified' @{ Error = $_.Exception.Message }
            $issues += '无法确认 Windows 连接审计状态，本次报告会标记证据不足。'
        }
    }
    $relatedStart = $auditTimer.ElapsedMilliseconds
    $related = @{}
    if ($InstallPath) {
        try {
            $Cursor.PreviewError = $null
            $Cursor.IdentityGap = $false
            $Cursor.IdentityDetails = @{}
            $Cursor.IdentitySeen=$null
            $Cursor.IdentitySamples=$null
            $Cursor.IdentityOmitted=0
            $related = Get-GuardRelatedProcesses $InstallPath $Cursor
            if ($Cursor.IdentityGap) { throw 'Related process identity unavailable.' }
            if ($null -ne $Cursor.PreviewError) { throw "Preview listener lookup failed ($($Cursor.PreviewError))." }
            $listeners = @($related.Values | Where-Object Role -eq 'PreviewListener' | ForEach-Object Path | Sort-Object -Unique)
            $signature = $listeners -join '|'
            if ($signature -and $signature -ne $Cursor.PreviewListeners) {
                Write-GuardEvidence $Directory $Session 'PreviewListeners' @{ Paths = $listeners }
            }
            $Cursor.PreviewListeners = $signature
        }
        catch {
            $reasons = @($Cursor.IdentityDetails.Keys)
            if ($null -ne $Cursor.PreviewError) { $reasons += 'ListenerLookup' }
            if (!$reasons.Count) { $reasons = @('ProcessLookup') }
            Write-GuardEvidence $Directory $Session 'RelatedProcessAuditGap' @{
                Error=$_.Exception.Message; Reasons=$reasons; Examples=$Cursor.IdentityDetails; Samples=$Cursor.IdentitySamples; Omitted=$Cursor.IdentityOmitted; ListenerError=$Cursor.PreviewError
            }
            if (!$Cursor.IdentityNotices) { $Cursor.IdentityNotices=@{} }
            foreach ($reason in $reasons) {
                if (!$Cursor.IdentityNotices[$reason]) {
                    $issues += "外部进程审计不完整（$reason），同类缺口将在退出时汇总。"
                    $Cursor.IdentityNotices[$reason]=$true
                }
            }
        }
    }
    $relatedMs = $auditTimer.ElapsedMilliseconds - $relatedStart
    try {
        if (!$policyOK -and $Cursor.StrictAudit) {
            $Cursor.Fatal = 'Policy'
            throw 'Critical audit policy unavailable.'
        }
        $latest = Get-GuardSecurityBoundary
        $oldest = Get-GuardSecurityBoundary -Oldest
        if ($latest.RecordId -lt $Cursor.RecordId -or $oldest.RecordId -gt ($Cursor.RecordId + 1)) {
            $Cursor.Fatal = 'RecordGap'
            Write-GuardEvidence $Directory $Session 'AuditGap' @{
                PreviousRecordId = $Cursor.RecordId; OldestRecordId = $oldest.RecordId; LatestRecordId = $latest.RecordId
            }
            $issues += 'Windows 连接审计有缺口，该时段的连接路径无法完整核实。'
        }
        if ($Cursor.Fatal) { throw 'Critical audit continuity lost.' }
        $fromRecord = $Cursor.RecordId
        $target = [long]$latest.RecordId
        $batchTimer = [Diagnostics.Stopwatch]::StartNew()
        $matched = 0
        $batch = [Collections.Generic.List[object]]::new()
        $seen = @{}
        $duplicates = 0
        do {
            $through = [Math]::Min($target, [long]$fromRecord + 2048)
            $query = "*[System[((EventID=5156 or EventID=5157 or EventID=5152 or EventID=5153 or EventID=1102) and EventRecordID > $fromRecord and EventRecordID <= $through)]]"
            $reader = New-GuardEventReader $query
            try {
                while ($null -ne ($event = $reader.ReadEvent())) {
                    try {
                        # RecordId anchors the scan. A wall-clock rollback cannot exclude a new event.
                        if ($event.Id -eq 1102) {
                            $Cursor.Fatal='RecordGap'
                            Write-GuardEvidence $Directory $Session 'AuditGap' @{Stage='LogCleared'; RecordId=$event.RecordId}
                            throw 'Critical audit log cleared.'
                        }
                        # Event IDs 5152/53/56/57 start with process ID and application.
                        if ($event -is [System.Diagnostics.Eventing.Reader.EventLogRecord]) {
                            $properties = $event.Properties
                            if ($properties.Count -ge 2 -and $properties[1].Value -is [string] -and
                                $properties[1].Value -match '\\' -and
                                $properties[1].Value -notmatch 'AnthropicPBC\.Claude_|\\ClaudeProxyGuardCommunity\\Strict\\' -and
                                !$related.ContainsKey([string]$properties[0].Value)) { continue }
                        }
                        $xml = [xml]$event.ToXml()
                        $fields = [ordered]@{}
                        foreach ($field in $xml.Event.EventData.Data) { $fields[$field.Name] = $field.'#text' }
                        $finding = Get-GuardConnectionFinding $event.Id $fields $Package $related $event.TimeCreated
                        $isCore = $fields.Application -match '(?i)AnthropicPBC\.Claude_|\\ClaudeProxyGuardCommunity\\Strict\\'
                        if (!$finding -and !$isCore) { continue }
                        $key = [string]$event.RecordId
                        $identity = $xml.OuterXml
                        if ($seen.ContainsKey($key)) {
                            if ($seen[$key] -cne $identity) {
                                $Cursor.Fatal = 'RecordConflict'
                                throw 'Critical audit conflicting event identity.'
                            }
                            $duplicates++
                            continue
                        }
                        if ($seen.Count -ge 16384) { $Cursor.Fatal = 'Overflow'; throw 'Critical audit overflow.' }
                        $seen[$key] = $identity
                        if ($finding) {
                            $detail = @{ Time = $event.TimeCreated.ToUniversalTime().ToString('o'); RecordId = $event.RecordId; Fields = $fields }
                            if ($finding -eq 'ClaudeDirectConnection') {
                                $Cursor.DirectConnection = $detail
                            } else {
                                $detail.Role = $related[[string]$fields.ProcessID].Role
                                $detail.Category = switch ([IO.Path]::GetFileName($fields.Application)) {
                                    { $_ -in 'wps.exe','wpp.exe','wpscloudsvr.exe','promecefpluginhost.exe' } { 'Office'; break }
                                    { $_ -in 'git.exe','python.exe','powershell.exe','pwsh.exe','node.exe' } { 'Development'; break }
                                    default { 'Other' }
                                }
                            }
                            $batch.Add(@{Type=$finding; Data=$detail})
                        }
                        if ($isCore) {
                            $batch.Add(@{Type='WfpConnection'; Data=@{
                                Time = $event.TimeCreated.ToUniversalTime().ToString('o')
                                EventId = $event.Id; RecordId = $event.RecordId; Fields = $fields
                            }})
                            $matched++
                        }
                    } finally { $event.Dispose() }
                }
            } finally { $reader.Dispose() }
            $fromRecord = $through
        } while ($through -lt $target)
        if ($Cursor.PendingRecords) {
            foreach ($id in $Cursor.PendingRecords.Keys) {
                if ($seen[$id] -cne $Cursor.PendingRecords[$id]) {
                    $Cursor.Fatal = 'ReplayMismatch'
                    throw 'Critical audit replay mismatch.'
                }
            }
        }
        $Cursor.PendingRecords = $seen
        $scanMs = $batchTimer.ElapsedMilliseconds
        $tail = Get-GuardSecurityBoundary
        $lag = 0
        if ($tail.RecordId -gt $target) {
            $firstPending = Get-GuardSecurityBoundary -Oldest -FilterXPath "*[System[EventRecordID > $target]]"
            if ($firstPending.TimeCreated) {
                $lag = [Math]::Max(0, [int]([datetime]::UtcNow - $firstPending.TimeCreated.ToUniversalTime()).TotalMilliseconds)
            }
        }
        if ($lag -gt 5000) { $issues += 'Windows 连接审计进度落后超过 5 秒。' }
        $coverage = @{
            FromRecordId = $Cursor.RecordId; ToRecordId = $latest.RecordId
            DurationMs = $batchTimer.ElapsedMilliseconds; LagMs = $lag
            RelatedMs = $relatedMs; ScanMs = $scanMs; TailMs = $batchTimer.ElapsedMilliseconds - $scanMs
            BeforeCommitMs = $auditTimer.ElapsedMilliseconds
            MatchedEvents = $matched; OldestAvailableRecordId = $oldest.RecordId
            DuplicateEvents = $duplicates; Generation = $Session
        }
        if ($Cursor.ResourceTargets -and !$Cursor.Closing) {
            $resources = @(Get-GuardResourceSample $Cursor)
            if ($resources.Count) { $coverage.Resources = $resources }
        }
        # A filtered scan returning no matches cannot distinguish quiet periods from eviction.
        $oldestAfter = Get-GuardSecurityBoundary -Oldest
        if ($tail.RecordId -lt $target -or $oldestAfter.RecordId -gt ($Cursor.RecordId + 1)) {
            $Cursor.Fatal = 'RecordGap'
            Write-GuardEvidence $Directory $Session 'AuditGap' @{
                PreviousRecordId=$Cursor.RecordId; OldestRecordId=$oldestAfter.RecordId
                LatestRecordId=$tail.RecordId; TargetRecordId=$target; Stage='AfterScan'
            }
            throw 'Critical audit continuity lost during scan.'
        }
        # Recheck identity, not just monotonic numbering: a cleared log can regrow past the cursor.
        if ($Cursor.StrictAudit -and $Cursor.LatestTime -and $Cursor.RecordId -gt 0) {
            if ($oldestAfter.RecordId -gt $Cursor.RecordId) {
                $Cursor.Fatal='RecordGap'
                Write-GuardEvidence $Directory $Session 'AuditGap' @{Stage='AnchorEvicted';PreviousRecordId=$Cursor.RecordId}
                throw 'Critical audit anchor lost.'
            }
            $anchor = if ($tail.RecordId -eq $Cursor.RecordId) { $tail }
                else { Get-GuardSecurityBoundary -FilterXPath "*[System[EventRecordID=$($Cursor.RecordId)]]" }
            if ($anchor.RecordId -ne $Cursor.RecordId -or !$anchor.TimeCreated -or
                $anchor.TimeCreated.ToUniversalTime().Ticks -ne $Cursor.LatestTime.ToUniversalTime().Ticks) {
                $Cursor.Fatal='RecordGap'
                Write-GuardEvidence $Directory $Session 'AuditGap' @{Stage='AnchorChanged';PreviousRecordId=$Cursor.RecordId}
                throw 'Critical audit record identity changed.'
            }
        }
        # Poll as usual. Never advance the cursor or refresh a lease deadline on an omitted write.
        if ($Cursor.StrictAudit -and $Cursor.Committed -and !$Cursor.Closing -and !$Cursor.Preflight -and
            !$Cursor.Failed -and !$Cursor.Fatal -and !$Enforce -and !$issues.Count -and !$batch.Count -and
            !$coverage.Resources -and !$Cursor.LastWarning -and $target -eq $Cursor.RecordId -and
            $tail.RecordId -eq $target -and $Cursor.Committed.Timer.ElapsedMilliseconds -lt 1000 -and
            !(Test-GuardAuditExpired $Cursor)) {
            $Cursor.PendingRecords=$null
            return
        }
        $stage = 'Commit'
        Save-GuardAuditBatch $Directory $Session $batch $coverage
        $Cursor.RecordId = $latest.RecordId
        $Cursor.LatestTime = $latest.TimeCreated
        $Cursor.PendingRecords = $null
        if ($Cursor.StrictAudit -and !$Cursor.Closing -and !$Cursor.Preflight -and (Test-GuardAuditExpired $Cursor)) {
            $Cursor.Fatal = 'Expired'
            if ($script:GuardStats) { $script:GuardStats.Gaps['关键审计超过时限'] = 1 }
        }
        $Cursor.Committed = @{Timer=[Diagnostics.Stopwatch]::StartNew(); Deadline=[DateTimeOffset]::UtcNow.AddSeconds(30)}
        if ($script:GuardStats) {
            try {
                foreach ($item in $batch) { Update-GuardSummary $script:GuardStats $item.Type $item.Data }
                $script:GuardStats.Duplicates += $duplicates
                $script:GuardStats.UniqueEvents += $matched
            } catch { $script:GuardStats.Gaps['统计失败'] = 1 }
        }
        if ($Cursor.Failed -and !$Cursor.Fatal) {
            $Cursor.Failed = $false
            if ($script:GuardStats) {
                $script:GuardStats.Gaps.Remove('关键连接审计未恢复')
                $script:GuardStats.Recoveries++
            }
            & $ReportWarning '关键连接审计已恢复，已从上次提交位置重新核对。'
            Write-GuardAuditStatus $Directory $Session $Cursor 'Recovered' $Cursor.Category
        }
    } catch {
        $failure = $_.Exception.GetBaseException()
        if ($failure.Message -match 'Evidence (rollback uncertain|tail incomplete)') { $Cursor.Fatal = 'UncertainTail' }
        $Cursor.Failed = $true
        $Cursor.Failures = 1 + [int]$Cursor.Failures
        $Cursor.Category = if ($Cursor.Fatal) { $Cursor.Fatal } else { "$stage/$($failure.HResult -band 65535)" }
        $Cursor.LastFaultUtc = [DateTimeOffset]::UtcNow.ToString('o')
        if (!$Cursor.FirstFaultUtc) { $Cursor.FirstFaultUtc = $Cursor.LastFaultUtc }
        if ($script:GuardStats) {
            $script:GuardStats.Gaps['关键连接审计未恢复'] = 1
            $script:GuardStats.Failures = $Cursor.Failures
        }
        $issues += "关键连接审计失败（$($Cursor.Category)），暂停许可续期。"
        Write-GuardAuditStatus $Directory $Session $Cursor 'Failed' $Cursor.Category
    }
    Send-GuardAuditNotices $Cursor $issues $ReportWarning
    if ($Enforce) { Assert-GuardConnectionAudit $Cursor }
}

function Send-GuardAuditNotices($Cursor, $issues, $ReportWarning) {
    if ($script:GuardStats -and $script:GuardStats.Gaps.Count) {
        if (!$Cursor.GapNotices) { $Cursor.GapNotices=@{} }
        # Copy under the synchronized table lock, then send notices outside it.
        $snapshot=$script:GuardStats.Gaps.Clone()
        foreach ($reason in $snapshot.Keys) {
            if ($reason -notin '关联程序归因不完整','关键连接审计未恢复' -and !$Cursor.GapNotices[$reason]) {
                $issues += "审计缺口（$reason），详见退出报告。"
                $Cursor.GapNotices[$reason]=$true
            }
        }
    }
    # Compare each active condition independently. A transient notice must not
    # re-emit a persistent critical alert or mask its return after recovery.
    $fresh = @($issues | Where-Object { $_ -and $_ -notin $Cursor.ActiveIssues })
    $Cursor.ActiveIssues = @($issues)
    $Cursor.LastWarning = $issues -join ' '
    if ($fresh.Count) { & $ReportWarning ($fresh -join ' ') }
}

function Assert-GuardConnectionAudit($Cursor) {
    $finding = $Cursor.DirectConnection
    if (!$finding) {
        if ($Cursor.StrictAudit -and ($Cursor.Fatal -or ($Cursor.Closing -and $Cursor.Failed) -or (!$Cursor.Closing -and (Test-GuardAuditExpired $Cursor)))) {
            throw "Critical audit unavailable or stale. $($Cursor.Fatal)"
        }
        return
    }
    $fields = $finding.Fields
    throw "Windows permitted Claude to connect outside loopback ($($fields.DestAddress):$($fields.DestPort), event $($finding.RecordId))."
}

function Test-GuardAuditAtEnd($Cursor) {
    if (!$Cursor.LatestTime -or $Cursor.Failed -or $Cursor.Fatal) { return $false }
    try {
        $latest = Get-GuardSecurityBoundary
        return $latest.RecordId -eq $Cursor.RecordId -and $latest.TimeCreated -eq $Cursor.LatestTime
    } catch { return $false }
}
function New-GuardProxyAudit {
    if (!('ClaudeGuardProxyAudit' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text.RegularExpressions;

public sealed class ClaudeGuardProxyAudit {
    private static readonly Regex Route = new Regex(
        @"\[TCP\]\s+(?:dial (?<failed>[\w.-]+)(?: \(match [^)]*\))? )?(?<source>127\.0\.0\.1:\d{1,5}) --> (?<target>(?:[\w.-]+|\[[\da-fA-F:.]+\]):\d{1,5})(?: using (?<chain>[\w.-]+)| error:)",
        RegexOptions.CultureInvariant);
    private readonly Queue<Entry> entries = new Queue<Entry>();
    private int gaps;

    public sealed class Entry {
        public string ObservedUtc, Source, Target, Chain, Result, FailureKind;
    }

    public static string ClassifyFailure(string message) {
        string error = message.ToLowerInvariant();
        if (error.Contains("context canceled") || error.Contains("context cancelled")) return "Cancelled";
        if (error.Contains("10060") || error.Contains("超时") || error.Contains("没有正确答复")) return "Timeout";
        if (error.Contains("10061") || error.Contains("积极拒绝") || error.Contains("actively refused")) return "Refused";
        if (error.Contains("10054") || error.Contains("强迫关闭") || error.Contains("强制关闭") || error.Contains("forcibly closed")) return "Reset";
        if (error.Contains("11001") || error.Contains("不知道这样的主机") || error.Contains("找不到主机")) return "Dns";
        if (error.Contains("10051") || error.Contains("10065") || error.Contains("不可达") || error.Contains("无法访问的网络")) return "Unreachable";
        if (error.Contains("已取消") || error.Contains("被取消")) return "Cancelled";
        if (Regex.IsMatch(error, @"\beof\b")) return "Eof";
        if (error.Contains("timeout") || error.Contains("timed out") || error.Contains("deadline exceeded")) return "Timeout";
        if (error.Contains("connection refused")) return "Refused";
        if (error.Contains("connection reset")) return "Reset";
        if (error.Contains("no such host") || error.Contains("dns resolve failed")) return "Dns";
        if (error.Contains("unreachable") || error.Contains("no route to host")) return "Unreachable";
        return "Other";
    }

    public void Attach(Process process) {
        process.OutputDataReceived += Receive;
        process.ErrorDataReceived += Receive;
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
    }

    private int streamsEnded;
    public bool WaitForStreams(int milliseconds) {
        return System.Threading.SpinWait.SpinUntil(
            () => System.Threading.Interlocked.CompareExchange(ref streamsEnded, 0, 0) == 2, milliseconds);
    }

    private void Receive(object sender, DataReceivedEventArgs args) {
        if (args.Data == null) { System.Threading.Interlocked.Increment(ref streamsEnded); return; }
        if (!args.Data.Contains("[TCP]") || !args.Data.Contains(" --> ")) return;
        var match = Route.Match(args.Data);
        lock (entries) {
            if (!match.Success || entries.Count >= 4096) { gaps++; return; }
            entries.Enqueue(new Entry {
                ObservedUtc = DateTimeOffset.UtcNow.ToString("o"),
                Source = match.Groups["source"].Value,
                Target = match.Groups["target"].Value,
                Chain = match.Groups["failed"].Success ? match.Groups["failed"].Value : match.Groups["chain"].Value,
                FailureKind = match.Groups["failed"].Success ? ClassifyFailure(args.Data.Substring(match.Index + match.Length)) : null,
                Result = match.Groups["failed"].Success ? "DialFailed" : "Forwarded"
            });
        }
    }

    public Entry[] Drain(out int missed) {
        lock (entries) {
            missed = gaps;
            gaps = 0;
            var batch = entries.ToArray();
            entries.Clear();
            return batch;
        }
    }
}
'@
    }
    [ClaudeGuardProxyAudit]::new()
}

function Save-GuardProxyAudit($Directory, $Session, $Audit) {
    if (!$Audit) { return }
    $entries = @()
    $written = $false
    try {
        $missed = 0
        $entries = $Audit.Drain([ref]$missed)
        if ($entries.Count) {
            $folder = Join-Path $Directory 'Evidence'
            $null = [IO.Directory]::CreateDirectory($folder)
            $lines = [Text.StringBuilder]::new()
            foreach ($entry in $entries) {
                $row = @{ Time=[DateTimeOffset]::UtcNow.ToString('o'); Session=$Session; Type='ProxyRoute'; Data=$entry }
                $null = $lines.AppendLine(($row | ConvertTo-Json -Depth 8 -Compress))
            }
            Write-GuardLines (Join-Path $folder 'session-evidence.jsonl') $lines.ToString()
            $written = $true
            if ($script:GuardStats) {
                foreach ($entry in $entries) { Update-GuardSummary $script:GuardStats 'ProxyRoute' $entry }
            }
        }
        if ($missed) {
            Write-GuardEvidence $Directory $Session 'ProxyAuditGap' @{ UnrecordedLines = $missed }
        }
    } catch {
        if (!$written) { $missed += $entries.Count }
        if ($script:GuardStats) { $script:GuardStats.Gaps['代理转发记录不完整'] = 1 }
        Write-GuardEvidence $Directory $Session 'ProxyAuditGap' @{ Error = $_.Exception.Message; UnrecordedLines=$missed }
    }
}

function Start-GuardProcessAudit($Directory, $Session, [string]$InstallPath) {
    try {
        try { Initialize-GuardProcessSnapshot }
        catch { Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{ Reason='SnapshotUnavailable'; ErrorCode=$_.Exception.HResult } }
        $name = 'ClaudeGuard-Processes-' + $Session
        $path = Join-Path (Join-Path $Directory 'Evidence') ($name + '.etl')
        $logman = Join-Path $env:SystemRoot 'System32\logman.exe'
        $beforeTrace = [datetime]::UtcNow
        & $logman start $name -p 'Microsoft-Windows-Kernel-Process' 0x10 4 -o $path -f bin -max 64 -ets | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not start Windows process trace.' }
        $roots = @{}
        if ($InstallPath) {
            try {
                $expected = Join-Path $InstallPath 'app\resources\cowork-svc.exe'
                foreach ($proc in [Diagnostics.Process]::GetProcessesByName('cowork-svc')) {
                    try {
                        $born = $proc.StartTime.ToUniversalTime()
                        if ($born -ge $beforeTrace) { continue }
                        if (!$proc.MainModule.FileName) { throw 'Missing service image.' }
                        if ($proc.MainModule.FileName -ine $expected) { continue }
                        $roots[[string]$proc.Id] = $born
                        Write-GuardEvidence $Directory $Session 'PreexistingCowork' @{ PID=$proc.Id; Created=$born.ToString('o') }
                    } catch {
                        Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{Reason='InitialIdentityUnavailable'}
                    } finally { $proc.Dispose() }
                }
            } catch { Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{Reason='InitialIdentityUnavailable'} }
        }
        @{ Name = $name; Path = $path; Tool = $logman; ExistingRoots = $roots }
    } catch {
        Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{ Reason='TraceFailed'; ErrorCode=$_.Exception.HResult }
    }
}

# Snapshot only process identity. No command lines, network queries or persistent handles.
function Initialize-GuardProcessSnapshot {
    if (!('GuardProcessSnapshot' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

public static class GuardProcessSnapshot {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct ProcessEntry {
        public uint Size, Usage, Id;
        public UIntPtr Heap;
        public uint Module, Threads, Parent;
        public int Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string Name;
    }
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint id);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern bool Process32First(IntPtr snapshot, ref ProcessEntry item);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern bool Process32Next(IntPtr snapshot, ref ProcessEntry item);
    public sealed class TreeRow {
        public uint ProcessId, ParentProcessId;
        public int IdentityError;
        public string IdentityApi, SnapshotUtc, LookupFailedUtc;
        public DateTime CreationDate;
        public string ExecutablePath;
    }
    public static bool NeedsModule(string image, string installPath) {
        return !String.IsNullOrEmpty(image) &&
            image.IndexOf(@"\WindowsApps\AnthropicPBC.Claude_",StringComparison.OrdinalIgnoreCase)>=0 &&
            (String.IsNullOrEmpty(installPath) ||
             !image.StartsWith(installPath.TrimEnd('\\')+@"\",StringComparison.OrdinalIgnoreCase));
    }
    public static List<TreeRow> ReadTree() { return ReadTree(null); }
    public static List<TreeRow> ReadTree(string installPath) {
        var rows = new List<TreeRow>();
        var path = new StringBuilder(32768);
        IntPtr snapshot = CreateToolhelp32Snapshot(2, 0);
        if (snapshot == new IntPtr(-1)) throw new System.ComponentModel.Win32Exception();
        try {
            long cutoff = DateTime.UtcNow.ToFileTimeUtc();
            string snapshotUtc=DateTime.FromFileTimeUtc(cutoff).ToString("o");
            var item = new ProcessEntry();
            item.Size = (uint)Marshal.SizeOf(item);
            if (!Process32First(snapshot, ref item)) throw new System.ComponentModel.Win32Exception();
            do {
                if (item.Id == 0) continue;
                var row = new TreeRow { ProcessId=item.Id, ParentProcessId=item.Parent, SnapshotUtc=snapshotUtc };
                bool critical = String.Equals(item.Name,"claude.exe",StringComparison.OrdinalIgnoreCase) ||
                                String.Equals(item.Name,"cowork-svc.exe",StringComparison.OrdinalIgnoreCase);
                IntPtr h = OpenProcess(0x1000, false, (int)item.Id);
                if (h == IntPtr.Zero) {
                    row.IdentityError=Marshal.GetLastWin32Error();
                    row.IdentityApi="OpenProcess";
                    if (row.IdentityError==87) row.LookupFailedUtc=DateTime.UtcNow.ToString("o");
                    if (critical) throw new InvalidOperationException("Application identity unavailable.");
                    rows.Add(row);
                    continue;
                }
                try {
                    int size = path.Capacity;
                    long born,exit,kernel,user;
                    if (!GetProcessTimes(h,out born,out exit,out kernel,out user))
                        throw new System.ComponentModel.Win32Exception();
                    if (exit!=0) continue;
                    // A wall-clock step or PID reuse makes the parent snapshot ambiguous. Re-query via CIM.
                    if (born>cutoff) throw new InvalidOperationException("Snapshot creation order is uncertain.");
                    row.CreationDate=DateTime.FromFileTimeUtc(born).ToLocalTime();
                    if (QueryFullProcessImageName(h,0,path,ref size)) row.ExecutablePath=path.ToString(0,size);
                    else { row.IdentityError=Marshal.GetLastWin32Error(); row.IdentityApi="QueryFullProcessImageName"; if (critical) throw new System.ComponentModel.Win32Exception(row.IdentityError); }
                    // MSIX on another volume can expose a physical WindowsApps path here,
                    // while AppxPackage/CIM use the registered path. Never rewrite a prefix blindly.
                    if (NeedsModule(row.ExecutablePath,installPath)) {
                        try {
                            using (var proc=Process.GetProcessById((int)item.Id)) {
                                string module=proc.MainModule.FileName;
                                if (proc.StartTime.ToUniversalTime().ToFileTimeUtc()!=born || proc.HasExited ||
                                    String.IsNullOrEmpty(module)) throw new InvalidOperationException("Package identity changed.");
                                row.ExecutablePath=module;
                            }
                        } catch (Exception) {
                            // Only discard a confirmed exit of the original handle, never a reused PID.
                            if (!critical && GetProcessTimes(h,out born,out exit,out kernel,out user) && exit!=0) continue;
                            throw;
                        }
                    }
                    rows.Add(row);
                } finally { CloseHandle(h); }
            } while (Process32Next(snapshot,ref item));
            int error = Marshal.GetLastWin32Error();
            if (error!=18) throw new System.ComponentModel.Win32Exception(error);
            return rows;
        } finally { CloseHandle(snapshot); }
    }
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int id);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetProcessTimes(IntPtr h, out long created, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder buf, ref int size);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)]
    static extern uint QueryDosDevice(string drive, StringBuilder buffer, int length);
    public static bool IsSystemBroker(string image) { return IsSystemImage(image, "RuntimeBroker.exe"); }
    public static bool IsServiceManager(string image) { return IsSystemImage(image, "services.exe"); }
    private static bool IsSystemImage(string image, string name) {
        string dir = Environment.SystemDirectory;
        if (String.IsNullOrEmpty(dir) || dir.Length < 3 || dir[1] != ':') return false;
        var device = new StringBuilder(32768);
        if (QueryDosDevice(dir.Substring(0,2), device, device.Capacity) == 0) return false;
        string expected = device.ToString() + dir.Substring(2) + @"\" + name;
        return String.Equals(expected, image, StringComparison.OrdinalIgnoreCase);
    }
    public sealed class Item {
        public string Image;
        public long Ticks;
        public int Error;
        public DateTime Observed;
    }
    public static Dictionary<string,Item> Read() {
        var pending = Task.Run(() => Collect());
        if (!pending.Wait(500)) throw new TimeoutException("Process snapshot timed out.");
        return pending.Result;
    }
    private static Dictionary<string,Item> Collect() {
        var rows = new Dictionary<string,Item>();
        var watch = Stopwatch.StartNew();
        var buf = new StringBuilder(32768);
        var processes = Process.GetProcesses();
        try {
            foreach (var p in processes) {
                if (watch.ElapsedMilliseconds >= 500) throw new TimeoutException("Incomplete process snapshot.");
                int id = p.Id;
                var row = new Item();
                var h = OpenProcess(0x1000, false, id);
                try {
                    int size = buf.Capacity;
                    long created, exit, kernel, user;
                    if (h == IntPtr.Zero || !QueryFullProcessImageName(h, 1, buf, ref size) ||
                        !GetProcessTimes(h, out created, out exit, out kernel, out user)) {
                        row.Error = Marshal.GetLastWin32Error();
                    } else if (exit == 0) {
                        row.Image = buf.ToString(0, size);
                        row.Ticks = DateTime.FromFileTimeUtc(created).Ticks;
                    }
                    row.Observed = DateTime.UtcNow;
                    rows[id.ToString()] = row;
                } finally { if (h != IntPtr.Zero) CloseHandle(h); }
            }
            return rows;
        } finally {
            foreach (var p in processes) p.Dispose();
        }
    }
}
'@
    }
}

function Get-GuardProcessCategory($Image, $Package, $PackageName, $IsProxy, $IsChild) {
    if ($IsProxy -and $Image -match '[\\/]MihomoStrict\.exe$') { return 'Proxy' }
    if ($Image -match '\\Claude-Data\\AnthropicPBC\.Claude_[^\\]+\\claude-code(?:-spare)?\\(?:[^\\]+\\){0,2}claude\.exe$') { return 'Code' }
    if ($Package -and $Image -match ('[\\/]' + [regex]::Escape($Package) + '[\\/]')) { return 'Desktop' }
    $packaged = $Package -and $PackageName -eq $Package
    if (!$packaged -and !$IsChild) { return }
    if ($Image -match '^\\Device\\HarddiskVolume\d+\\Windows\\(?:System32|SysWOW64)\\[^\\]+\.exe$') { return 'Windows' }
    if ($IsChild -and $Image -match '[\\/][^\\/]+\.exe$') { return 'Tool' }
    'Unknown'
}

function New-GuardProcessHistory {
    @{ Active = @{}; ById = @{}; ExistingRoots=@{}; MissingStarts = @(); Starts = 0; Stops = 0; Late = 0 }
}

function Add-GuardProcessBoundary($History, $IsStart, $Fields, $At, $Package, $ProxyId, $ObserveFrom) {
    $idText = [string]$Fields.ProcessID
    $image = [string]$Fields.ImageName
    $created = [string]$Fields.CreateTime
    $key = "$idText|$created"
    $parent = [string]$Fields.ParentProcessID
    # An initial identity can establish lineage, never a synthetic start or a network exemption.
    $History.ExistingRoots.Remove($idText)
    $child = $History.ById.ContainsKey($parent) -or
        ($History.ExistingRoots.ContainsKey($parent) -and $History.ExistingRoots[$parent] -le $At)
    $proxy = $ProxyId -and $idText -eq [string]$ProxyId
    if ($IsStart) {
        # A new occupant of a PID must not inherit the former parent's attribution.
        $previous = $History.ById[$idText]
        if ($previous -and $previous -ne $key -and $created) {
            $History.Active[$previous].Reused = $true
        }
        $History.ById.Remove($idText)
        $category = Get-GuardProcessCategory $image $Package $Fields.PackageFullName $proxy $child
        if (!$category) { return }
        $History.Starts++
        $History.ById[$idText] = $key
        $History.Active[$key] = @{ PID=$idText; ParentPID=$parent; Created=$created; Image=$image; Category=$category; At=$At
            Packaged=($Package -and $Fields.PackageFullName -eq $Package) }
        return 'ProcessStarted'
    }
    if ($created -and $History.Active.ContainsKey($key)) {
        $History.Active.Remove($key)
        if ($History.ById[$idText] -eq $key) { $History.ById.Remove($idText) }
        if ($ObserveFrom -and $At -ge $ObserveFrom) { $History.Late++ }
    } else {
        # ETW also contains unrelated system-wide exits. Require independent attribution.
        $category = Get-GuardProcessCategory $image $Package $Fields.PackageFullName $proxy $false
        if (!$category) { return }
        $History.MissingStarts += @{ MissingStart=$true; PID=$idText; Created=$created; Image=$image; Category=$category; At=$At }
    }
    $History.Stops++
    'ProcessExited'
}

# Post-release diagnosis only. Never exempt a service from process or network gaps.
function Test-GuardCoworkService($Row, $Snapshot, [long]$CreatedTicks, $Cutoff) {
    if (!$Row.ParentPID -or !$Snapshot.ContainsKey($Row.ParentPID)) { return $false }
    $manager = $Snapshot[$Row.ParentPID]
    if ($manager.Error -or !$manager.Ticks -or $manager.Ticks -ge $CreatedTicks -or
        $manager.Observed -lt $Row.At -or $manager.Observed -gt $Cutoff -or
        ![GuardProcessSnapshot]::IsServiceManager($manager.Image)) { return $false }
    $service = $proc = $null
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='CoworkVMServiceStore'" -Property Name,State,ProcessId -OperationTimeoutSec 2 -ErrorAction Stop
        if (!$service -or $service.Name -ne 'CoworkVMServiceStore' -or $service.State -ne 'Running' -or
            [string]$service.ProcessId -ne $Row.PID) { return $false }
        $proc = [Diagnostics.Process]::GetProcessById([int]$Row.PID)
        return ($proc.StartTime.ToUniversalTime().Ticks -eq $CreatedTicks -and !$proc.HasExited)
    } catch { return $false }
    finally {
        if ($proc) { $proc.Dispose() }
        if ($service -is [IDisposable]) { $service.Dispose() }
    }
}

function Get-GuardProcessFindings($History, $Snapshot, $Cutoff, $SnapshotError) {
    foreach ($row in @($History.Active.Values) + $History.MissingStarts) {
        $reason = 'MissingStart'
        $last = $row.At
        $errorCode = 0
        if (!$row.MissingStart) {
            $reason = 'MissingExit'
            $live = if ($null -ne $Snapshot -and $Snapshot.ContainsKey($row.PID)) { $Snapshot[$row.PID] }
            $stamp = [DateTimeOffset]::MinValue
            if ($row.Reused) { $reason='Reused' }
            elseif ($SnapshotError) { $reason='Unverified'; $errorCode=$SnapshotError }
            elseif ($live.Error) { $reason='Unverified'; $errorCode=$live.Error }
            elseif (![DateTimeOffset]::TryParse($row.Created, [ref]$stamp) -or !$row.Image) { $reason='Unverified' }
            elseif ($live.Ticks -and $live.Ticks -ne $stamp.UtcTicks) { $reason='Reused' }
            elseif ($live.Ticks) {
                if ($live.Image -ine $row.Image -or $live.Observed -lt $row.At -or $live.Observed -gt $Cutoff) {
                    $reason='Unverified'
                } else { $reason='Alive'; $last=$live.Observed }
            }
        }
        $cowork = $false
        if ($reason -eq 'Alive' -and $row.Category -eq 'Desktop' -and
            $row.Image -match '\\app\\resources\\cowork-svc\.exe$') {
            try { $cowork = Test-GuardCoworkService $row $Snapshot $stamp.UtcTicks $Cutoff }
            catch { $cowork = $false }
        }
        @{
            PID=$row.PID; Created=$row.Created; Name=[IO.Path]::GetFileName($row.Image)
            CoworkServiceVerified=$cowork
            Category=$row.Category; Reason=$reason; ErrorCode=$errorCode
            SystemBrokerVerified=($reason -eq 'Alive' -and $row.Packaged -and $row.Category -eq 'Windows' -and
                ('GuardProcessSnapshot' -as [type]) -and [GuardProcessSnapshot]::IsSystemBroker($row.Image))
            LastObservedUtc=$last.ToString('o'); CutoffUtc=$Cutoff.ToString('o')
        }
    }
}

function Submit-GuardProcessBatch($Log, $Rows) {
    $text = [Text.StringBuilder]::new()
    $json=$null
    # Fixed, shallow process rows only. Reuse the framework serializer for this batch.
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        try {
            if (!('System.Web.Script.Serialization.JavaScriptSerializer' -as [type])) {
                Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
            }
            $json=[System.Web.Script.Serialization.JavaScriptSerializer]::new()
        } catch { $json=$null }
    }
    if ($json) {
        foreach ($row in $Rows) {
            $json.Serialize($row,$text)
            $null=$text.AppendLine()
        }
    } else {
        foreach ($row in $Rows) {
            $null = $text.AppendLine((ConvertTo-Json -InputObject $row -Compress -Depth 8 -ErrorAction Stop))
        }
    }
    Write-GuardLines $Log $text.ToString()
    if ($script:GuardStats -and !$script:GuardStats.SeenCode) {
        foreach ($row in $Rows) {
            if ($row.Type -eq 'ProcessStarted' -and $row.Data.Image -match '\\claude-code(?:-spare)?\\.*claude\.exe$') {
                $script:GuardStats.SeenCode = $true
                break
            }
        }
    }
    $Rows.Clear()
}

function Save-GuardSessionIndex($Directory, $Session, $Stats, $Outcome) {
    $folder = Join-Path $Directory 'Reports'
    $null = [IO.Directory]::CreateDirectory($folder)
    $file = Join-Path $folder ($Stats.Start.ToString('yyyyMMdd-HHmmss') + '-' + $Session + '.json')
    Complete-GuardSummaryGaps $Stats
    $index = [ordered]@{
        Version='2.6.0-rc.9'; Session=$Session; Outcome=$Outcome; Level=Get-GuardReportLevel $Stats $Outcome
        Start=$Stats.Start.ToString('o'); End=[DateTimeOffset]::Now.ToString('o')
        Gaps=@($Stats.Gaps.Clone().Keys); DetailRetention='Rotating'; DetailCompleteness='NotVerified'
    }
    foreach ($key in 'AcquiredAt','ReleaseAt','Lease','Locked','Interruption','Stage','AckFailure','CodeUpdate',
        'Checks','RetrySuccess','ProbeMs','ProbeCodes','Attempts','ProbeIssues','Forwarded','DialFailed','Direct',
        'StageTotals','ResourcesByRole','DialReasons','LaterForwarded','MaxFollowupMs','SkippedDials',
        'AfterLocal','AfterExternal','AfterForwarded','Unexpected','OriginConflict','SnapshotMatches','SnapshotMultiple','TimeOnlyExits','AmbiguousExits','IdentityApis','IdentityOmitted','IdentityErrors','NearbyExits','CandidateCount','SkippedCandidates','UpdateKind','ProbeCancelled',
        'Dns','Batches','UniqueEvents','IdentityBatches','IdentityReasons','FirstIdentity','LastIdentity') {
        $index[$key]=$Stats[$key]
    }
    foreach ($key in 'Starts','Stops','ElapsedMs','ReadMs','ProcessMs','ParsedEvents','OpenMs','ParseMs','WriteMs','Commits') {
        $index[$key]=$Stats.ProcessCounts.$key
    }
    $json = $index | ConvertTo-Json -Depth 6 -ErrorAction Stop
    $tmp = $file + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    [IO.File]::WriteAllText($tmp,$json,[Text.UTF8Encoding]::new($false))
    [IO.File]::Move($tmp,$file)
}

function New-GuardProcessReader([string]$Path) {
    $xpath='*[System[(EventID=1 or EventID=2) and Provider[@Name="Microsoft-Windows-Kernel-Process"]]]'
    $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($Path,[Diagnostics.Eventing.Reader.PathType]::FilePath,$xpath)
    $query.ReverseDirection=$false
    $query.TolerateQueryErrors=$false
    [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
}

function Initialize-GuardProcessParser {
    if ('GuardProcessXml' -as [type]) { return }
    Add-Type -ReferencedAssemblies System.Xml.dll -TypeDefinition @'
using System;
using System.Collections;
using System.Xml;
public static class GuardProcessXml {
    public static Hashtable Parse(string xml) {
        var fields=new Hashtable(StringComparer.OrdinalIgnoreCase);
        var doc=new XmlDocument { XmlResolver=null };
        doc.LoadXml(xml);
        foreach (XmlElement item in doc.GetElementsByTagName("Data")) {
            string name=item.GetAttribute("Name");
            switch (name.ToUpperInvariant()) {
                case "PROCESSID": case "PARENTPROCESSID": case "CREATETIME":
                case "IMAGENAME": case "PACKAGEFULLNAME": case "EXITCODE":
                    fields[name]=item.InnerText; break;
            }
        }
        if (String.IsNullOrEmpty(fields["ProcessID"] as string))
            throw new FormatException("Missing process identity.");
        return fields;
    }
}
'@
}

function Save-GuardProcessAudit($Directory, $Session, $Trace, $Package, $ProxyId, [switch]$AfterRelease) {
    if (!$Trace) { return }
    $snapshot = $null
    $reader = $null
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $commits = 0
    $rows = [Collections.Generic.List[object]]::new()
    $snapshotError = 0
    $observeFrom = $null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($AfterRelease) {
            $observeFrom = [DateTime]::UtcNow
            try {
                Start-Sleep -Milliseconds 1000
                $snapshot = [GuardProcessSnapshot]::Read()
            } catch { $snapshotError = $_.Exception.GetBaseException().HResult }
        }
        $timer.Stop()
        & $Trace.Tool stop $Trace.Name -ets | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not stop Windows process trace.' }
        $cutoff = [DateTime]::UtcNow
        $history = New-GuardProcessHistory
        if ($Trace.ExistingRoots) { $history.ExistingRoots = $Trace.ExistingRoots.Clone() }
        $log = Join-Path $Directory 'Evidence\session-evidence.jsonl'
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($log))
        $readStart = $elapsed.ElapsedMilliseconds
        Initialize-GuardProcessParser
        $reader=New-GuardProcessReader $Trace.Path
        $openMs=$elapsed.ElapsedMilliseconds-$readStart
        $readMs=$openMs
        $readCount=0
        $parseTicks=0L
        $readTicks=0L
        $writeMs=0L
        while ($true) {
            $before=$elapsed.ElapsedTicks
            $event=$reader.ReadEvent()
            $readTicks+=$elapsed.ElapsedTicks-$before
            if ($null -eq $event) { break }
            try {
                $before=$elapsed.ElapsedTicks
                $fields=[GuardProcessXml]::Parse($event.ToXml())
                $readCount++
                $parseTicks+=$elapsed.ElapsedTicks-$before
                $at = $event.TimeCreated.ToUniversalTime()
                $isStart=$event.Id -eq 1
            } finally {
                if ($event -is [IDisposable]) { $event.Dispose() }
            }
            $type = Add-GuardProcessBoundary $history $isStart $fields $at $Package $ProxyId $observeFrom
            if (!$type) { continue }
            $idText=[string]$fields.ProcessID
            if ($isStart) {
                if ($script:GuardStats -and $script:GuardStats.UnknownBirths.ContainsKey($idText)) {
                    Add-GuardSnapshotStart $script:GuardStats $idText $fields.ParentProcessID $fields.CreateTime
                }
            } elseif ($script:GuardStats -and ($script:GuardStats.ExitCandidates.ContainsKey($idText) -or $script:GuardStats.UnknownBirths.ContainsKey($idText))) {
                Compare-GuardExitTime $script:GuardStats $fields $at
            }
            $rows.Add(@{ Time=[DateTimeOffset]::UtcNow.ToString('o'); Session=$Session; Type=$type; Data=@{
                EventUtc = $at.ToString('o')
                PID = $fields.ProcessID; ParentPID = $fields.ParentProcessID; Created = $fields.CreateTime
                Image = $fields.ImageName; ExitCode = $fields.ExitCode
            }})
            if ($rows.Count -ge 256) {
                $before=$elapsed.ElapsedMilliseconds
                Submit-GuardProcessBatch $log $rows
                $writeMs+=$elapsed.ElapsedMilliseconds-$before
                $commits++
            }
        }
        if (!$readCount) { throw 'No process events in trace.' }
        if ($rows.Count) {
            $before=$elapsed.ElapsedMilliseconds
            Submit-GuardProcessBatch $log $rows
            $writeMs+=$elapsed.ElapsedMilliseconds-$before
            $commits++
        }
        $readMs+=[long]($readTicks*1000.0/[Diagnostics.Stopwatch]::Frequency)
        $parseMs=[long]($parseTicks*1000.0/[Diagnostics.Stopwatch]::Frequency)
        $findings = @(Get-GuardProcessFindings $history $snapshot $cutoff $snapshotError)
        foreach ($finding in $findings) { Write-GuardEvidence $Directory $Session 'ProcessBoundary' $finding }
        Write-GuardEvidence $Directory $Session 'ProcessAuditSummary' @{
            Commits=$commits; ElapsedMs=$elapsed.ElapsedMilliseconds
            ReadMs=$readMs; ProcessMs=($elapsed.ElapsedMilliseconds-$readStart-$readMs)
            ParsedEvents=$readCount; OpenMs=$openMs; ParseMs=$parseMs; WriteMs=$writeMs
            Starts=$history.Starts; Stops=$history.Stops; LateExits=$history.Late
            WithoutObservedExit=@($history.Active.Values | ForEach-Object { $_.PID })
            MissingStarts=$history.MissingStarts.Count; Unresolved=$findings.Count
            ObservedAfterRelease=[bool]$AfterRelease; ObservationMs=$timer.ElapsedMilliseconds; CutoffUtc=$cutoff.ToString('o'); SnapshotError=$snapshotError
        }
        if (!$history.Starts -or $findings.Count) {
            Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{ Reason='Unpaired' }
        }
    } catch {
        Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{ Reason='TraceFailed'; ErrorCode=$_.Exception.HResult; Pending=$rows.Count; Commits=$commits }
        if ($script:GuardStats) { $script:GuardStats.Gaps['进程审计收尾失败'] = 1 }
    } finally {
        if ($reader) {
            try { $reader.Dispose() }
            catch { Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{ Reason='CleanupFailed'; ErrorCode=$_.Exception.HResult } }
        }
        try { [IO.File]::Delete($Trace.Path) }
        catch { Write-GuardEvidence $Directory $Session 'ProcessAuditGap' @{ Reason='CleanupFailed'; ErrorCode=$_.Exception.HResult } }
    }
}
