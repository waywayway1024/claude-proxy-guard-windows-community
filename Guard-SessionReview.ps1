# Read-only, post-session matching. Never persist unrelated Security events.
function Add-GuardToolLifetime($Index, $Type, $Data, $Package) {
    $idText = [string]$Data.PID
    if (!$idText -or !$Data.Created) { $Index.Invalid++; return }
    $created = ([datetimeoffset]$Data.Created).UtcTicks
    $key = "$idText/$created"
    if ($Type -eq 'ProcessExited') {
        $item = $Index.Open[$key]
        if (!$item) { $Index.Invalid++; return }
        $item.End = ([datetimeoffset]$Data.EventUtc).UtcTicks
        if ($item.End -lt $created) { $item.Valid=$false; $Index.Invalid++ }
        $Index.Open.Remove($key)
        if ($Index.Current[$idText] -eq $key) { $Index.Current.Remove($idText) }
        return
    }
    $old = $Index.Current[$idText]
    if ($old) {
        $Index.Open[$old].Valid = $false
        $Index.Invalid++
        $Index.Current.Remove($idText)
    }
    $path = [string]$Data.Image
    $parent = $Index.Open[[string]$Index.Current[[string]$Data.ParentPID]]
    $core = ($Package -and $path -match ('[\\/]' + [regex]::Escape($Package) + '[\\/]')) -or
        $path -match '\\Claude-Data\\AnthropicPBC\.Claude_[^\\]+\\claude-code(?:-spare)?\\(?:[^\\]+\\){0,2}claude\.exe$'
    $item = @{ Id=$idText; Image=$path; Start=$created; End=$null; Valid=$true; Depth=0; Core=$core }
    if (!$core -and $parent -and $parent.Valid -and $parent.Start -le $created -and ($parent.Core -or $parent.Depth)) {
        $item.Depth = $parent.Depth + 1
        $item.Parent = $parent
        if (!$Index.Tools[$idText]) { $Index.Tools[$idText]=[Collections.Generic.List[object]]::new() }
        $Index.Tools[$idText].Add($item)
    }
    $Index.Current[$idText]=$key
    $Index.Open[$key]=$item
}

function Test-GuardToolChain($Item) {
    $node=$Item
    while ($node) {
        if (!$node.Valid -or !$node.End) { return $false }
        if ($node.Core) { return $true }
        if (!$node.Parent -or $node.Parent.End -lt $node.Start) { return $false }
        $node=$node.Parent
    }
    $false
}

function Add-GuardToolEvent($Index, $Result, $Id, $At, $Fields, $RecordId) {
    if ($Id -notin 5156,5157 -or $Fields.Direction -ne '%%14593') { return }
    $instances = $Index.Tools[[string]$Fields.ProcessID]
    if (!$instances) { return }
    $ticks=([datetimeoffset]$At).UtcTicks
    $matchesAtTime=@(foreach ($entry in $instances) {
        if ($entry.Start -le $ticks -and (!$entry.End -or $ticks -le $entry.End) -and
            $entry.Image -and $entry.Image -ieq $Fields.Application) { $entry }
    })
    if (!$matchesAtTime.Count) { return }
    if ($matchesAtTime.Count -ne 1 -or !(Test-GuardToolChain $matchesAtTime[0])) { $Result.Unknown++; return }
    $address=$null
    if (![ipaddress]::TryParse($Fields.DestAddress,[ref]$address)) { $Result.Unknown++; return }
    if ($address.IsIPv4MappedToIPv6) { $address=$address.MapToIPv4() }
    if ($Id -eq 5157) { $Result.Blocked++; return }
    if ([ipaddress]::IsLoopback($address)) { $Result.Local++; return }
    if ($address.Equals([ipaddress]::Any) -or $address.Equals([ipaddress]::IPv6Any)) { $Result.Unknown++; return }
    $Result.External++
    if ($Fields.Protocol -eq 6) { $Result.Tcp++ }
    elseif ($Fields.Protocol -eq 17) { $Result.Udp++ }
    else { $Result.Other++ }
    if ($address.AddressFamily -eq 'InterNetworkV6') { $Result.IPv6++ }
    if ($Fields.DestPort -eq 53) { $Result.Port53++ }
    if (!$Index.Reported.ContainsKey([string]$RecordId)) { $Result.Extra++ }
    $Result.MaxDepth=[math]::Max([int]$Result.MaxDepth,[int]$matchesAtTime[0].Depth)
}

function Measure-GuardToolHistory($Index) {
    $result=[ordered]@{ External=0; Extra=0; Local=0; Blocked=0; Tcp=0; Udp=0; Other=0; IPv6=0; Port53=0; MaxDepth=0; Unknown=0; Unpaired=0; Status='Unavailable' }
    foreach ($list in $Index.Tools.Values) {
        foreach ($item in $list) { if (!(Test-GuardToolChain $item)) { $result.Unpaired++ } }
    }
    if (!$Index.From -or $Index.To -lt $Index.From -or !$Index.Start -or !$Index.End) { return [pscustomobject]$result }
    try {
        $earliest=Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
        $latest=Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
        if ($earliest.RecordId -gt ($Index.From+1) -or $latest.RecordId -lt $Index.To) { throw 'Range unavailable' }
        $query="*[System[(EventID=5156 or EventID=5157) and EventRecordID > $($Index.From) and EventRecordID <= $($Index.To)]]"
        $filter=[Diagnostics.Eventing.Reader.EventLogQuery]::new('Security','LogName',$query)
        $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($filter)
        try {
            while ($null -ne ($event=$reader.ReadEvent())) {
                try {
                    $p=$event.Properties
                    if ($p.Count -lt 2 -or !$Index.Tools.ContainsKey([string]$p[0].Value)) { continue }
                    $at=[datetimeoffset]$event.TimeCreated
                    if ($at -lt $Index.Start -or $at -gt $Index.End) { $result.Unknown++; continue }
                    $fields=@{}
                    foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$field.Name]=$field.'#text' }
                    Add-GuardToolEvent $Index $result $event.Id $at $fields $event.RecordId
                } finally { $event.Dispose() }
            }
        } finally { $reader.Dispose() }
        $oldestAfter=Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($oldestAfter.RecordId -gt ($Index.From+1)) { throw 'Range rotated' }
        $result.Status=if ($result.Unpaired -or $result.Unknown -or $Index.Invalid -or $Index.Open.Count) {'Partial'} else {'Read'}
    } catch { $result.Status='Unavailable'; $result.Unknown++ }
    [pscustomobject]$result
}

function Get-GuardResourceTrend($Rows) {
    foreach ($role in 'Broker','Supervisor','Proxy') {
        $items=@($Rows | Where-Object { $_.Role -eq $role -and !$_.Unavailable })
        if (!$items.Count) { continue }
        $first=$items[0]; $last=$items[-1]
        $seconds=($last.At-$first.At).TotalSeconds
        [pscustomobject]@{
            Role=$role; Samples=$items.Count; Seconds=[math]::Round($seconds,1)
            HandleDelta=$last.Handles-$first.Handles; PeakHandles=($items.Handles|Measure-Object -Maximum).Maximum
            ThreadDelta=$last.Threads-$first.Threads
            PrivateMiBDelta=[math]::Round(($last.PrivateBytes-$first.PrivateBytes)/1MB,2)
            PeakPrivateMiB=[math]::Round(($items.PrivateBytes|Measure-Object -Maximum).Maximum/1MB,2)
            CpuOneCorePercent=if ($seconds -gt 0) { [math]::Round(($last.CpuMs-$first.CpuMs)/(10*$seconds),2) }
        }
    }
}
