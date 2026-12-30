#Requires -RunAsAdministrator
param([switch]$Update, [switch]$Existing)
if ($Existing -and $Update) { throw 'Cannot update an active session.' }
# One short acceptance run, never part of routine monitoring.
$ErrorActionPreference = 'Stop'
$guard = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
$pkt = Join-Path $env:SystemRoot 'System32\pktmon.exe'
$tag = [guid]::NewGuid().ToString('N')
$work = Join-Path $guard "Wire-$tag"
$etl = Join-Path $work 'headers.etl'
$pcap = Join-Path $work 'headers.pcapng'
$decoded = Join-Path $work 'headers.txt'
$file = Join-Path $guard 'last-wire-check.json'
$result = [ordered]@{ Run = $tag; Status = 'Preparing'; Start = (Get-Date).ToString('o') }
. (Join-Path $PSScriptRoot 'Guard-Update.ps1')
. (Join-Path $PSScriptRoot 'Guard-Setup.ps1')
Assert-StandaloneMaintenance $guard
Assert-GuardOptionalItem $file
function Publish-Check {
    [IO.File]::WriteAllText($file, ($result | ConvertTo-Json -Depth 4), [Text.Encoding]::UTF8)
}
try {
    Publish-Check
    if ($Update) {
        $before = Get-Date
        & (Join-Path $PSScriptRoot 'Test-AndUpdateStrict.ps1')
        $updateLog = Join-Path $guard 'last-update.log'
        if ((Get-Item $updateLog).LastWriteTime -lt $before -or (Get-Content $updateLog -Tail 1) -notlike 'PASS: Strict tests*') { throw 'Installation failed.' }
    }
    . (Join-Path $guard 'ClaudeGuardMihomo.ps1')
    $state = Get-Content (Join-Path $guard 'State\strict-state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($Existing) {
        if ($state.Status -ne 'Monitoring' -or !(Get-Process Claude -ErrorAction SilentlyContinue) -or !(Get-Process MihomoStrict -ErrorAction SilentlyContinue)) { throw 'No protected session.' }
    } elseif ($state.Status -ne 'Ready') { throw 'Guard is not Ready.' }
    if ((Invoke-GuardBrokerMihomo '/configs').mode -cne 'global' -or (Invoke-GuardBrokerMihomo '/proxies/GLOBAL').now -cne $state.Baseline.ClashNode) {
        throw 'Clash must use the approved node in Global mode.'
    }
    if (!$Existing -and (Get-Process Claude,MihomoStrict -ErrorAction SilentlyContinue)) { throw 'An active session already exists.' }
    $cfg = Get-Content (Join-Path $guard 'Isolated04\approved-node.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $ingress = [string]$cfg.IngressAddress
    $port = [int]$cfg.Settings.port
    $adapters = @(Get-NetAdapter -Physical | Where-Object Status -eq Up)
    if (!$adapters.Count) { throw 'No active physical adapter.' }
    $macs = @($adapters | ForEach-Object { $_.MacAddress -replace '[:-]','' })
    $ips = @(Get-NetIPAddress -InterfaceIndex $adapters.ifIndex -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress)
    $result.Adapters = @($adapters.Name)
    $null = New-Item -Path $work -ItemType Directory
    & "$env:SystemRoot\System32\icacls.exe" $work /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot secure trace directory.' }
    $from = (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
    $result.FilterCheck = ((& $pkt filter list | Out-String).Trim() -match '(?i)(none|无|µùá)$')
    $components = @(& $pkt list)
    $ids = @(foreach ($line in $components) {
        foreach ($adapter in $adapters) {
            if ($line -match '^\s*(\d+)\s+' -and ($line.Contains($adapter.InterfaceDescription) -or $line.Contains($adapter.MacAddress))) { $Matches[1] }
        }
    })
    $result.ComponentIds = $ids
    if (!$ids.Count) { throw 'Physical NIC component not found.' }
    $null = & $pkt start --capture --comp @ids --pkt-size 64 --file-name $etl --file-size 64
    if ($LASTEXITCODE) { throw 'PktMon could not start. Existing session or driver unavailable.' }
    try {
        $result.Status = 'Capturing'
        $result.CaptureStart = (Get-Date).ToString('o')
        Publish-Check
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $appAt = $null
        while ($timer.Elapsed.TotalSeconds -lt 110) {
            Start-Sleep -Milliseconds 500
            if (Get-Process Claude -ErrorAction SilentlyContinue) {
                if ($null -eq $appAt) { $appAt = $timer.Elapsed.TotalSeconds }
                if ($timer.Elapsed.TotalSeconds - $appAt -ge 45) { break }
            } elseif ($null -ne $appAt) { Start-Sleep -Seconds 2; break }
        }
    } finally {
        $null = & $pkt stop
        if ($LASTEXITCODE) { throw 'PktMon stop failed.' }
    }
    $result.CaptureEnd = (Get-Date).ToString('o')
    $result.Status = 'Analyzing'
    Publish-Check
    $result.PossibleRollover = (Get-Item $etl).Length -ge 63MB
    $null = & $pkt etl2pcap $etl --out $pcap
    if ($LASTEXITCODE) { throw 'PktMon conversion failed.' }
    # Only keep aggregate counts and ephemeral source ports for the pinned ingress.
    $ports = @{}
    $links = @{}
    $lens = @{}
    $macHits = $ipHits = 0
    $v4 = $v6 = $dns = $tunnel = $frames = $unsupported = 0
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($pcap))
    try {
        while ($reader.BaseStream.Position -lt $reader.BaseStream.Length) {
            $offset = $reader.BaseStream.Position
            $kind = $reader.ReadUInt32()
            $size = $reader.ReadUInt32()
            if ($size -lt 12 -or $offset + $size -gt $reader.BaseStream.Length) { throw 'Incomplete pcapng block.' }
            if ($kind -eq 1) { $links[[string]$reader.ReadUInt16()]++ }
            if ($kind -eq 6 -and $size -ge 46) {
                $frames++
                $reader.BaseStream.Position = $offset + 20
                $n = $reader.ReadUInt32()
                $null = $reader.ReadUInt32()
                $b = $reader.ReadBytes([Math]::Min(64,[int]$n))
                $lens[[string]$n]++
                # Native Wi-Fi can put LLC/SNAP after a variable-length MAC header.
                if ($b.Length -ge 52 -and ($b[0] -band 12) -eq 8 -and ([BitConverter]::ToString($b,10,6).Replace('-','') -in $macs)) {
                    foreach ($i in 24,26,28,30,32,36) {
                        if ([BitConverter]::ToString($b,$i,6) -eq 'AA-AA-03-00-00-00') {
                            $b = [byte[]]($b[4..15] + $b[($i+6)..($b.Length-1)])
                            break
                        }
                    }
                }
                $macHit = $b.Length -ge 14 -and ([BitConverter]::ToString($b,6,6).Replace('-','') -in $macs)
                $ipHit = $b.Length -ge 34 -and $b[12] -eq 8 -and !$b[13] -and ($b[26..29] -join '.') -in $ips
                if ($macHit) { $macHits++ }
                if ($ipHit) { $ipHits++ }
                if ($macHit -or $ipHit) {
                    $proto = $b[12]*256 + $b[13]
                    if ($proto -eq 34525) { $v6++ }
                    elseif ($proto -eq 2048 -and $b.Length -ge 38) {
                        $v4++
                        $h = 14 + 4*($b[14] -band 15)
                        if ($h + 4 -le $b.Length -and $b[23] -in 6,17 -and ($b[20] -band 31) -eq 0 -and !$b[21]) {
                            $dst = $b[$h+2]*256 + $b[$h+3]
                            if ($dst -eq 53) { $dns++ }
                            if ($dst -eq $port -and $b[23] -eq 6 -and ($b[30..33] -join '.') -eq $ingress) {
                                $tunnel++
                                $ports[[string]($b[$h]*256 + $b[$h+1])] = $true
                            }
                        }
                    } elseif ($proto -ne 2054) { $unsupported++ }
                }
            }
            $reader.BaseStream.Position = $offset + $size
        }
    } finally { $reader.Dispose() }
    if (!$tunnel) {
        $null = & $pkt etl2txt $etl --out $decoded
        if (!$LASTEXITCODE) {
            $result.DecodedIngress = @(Select-String -LiteralPath $decoded -SimpleMatch $ingress).Count
            $result.DecodedAdapter = @(Select-String -LiteralPath $decoded -SimpleMatch $ips).Count
        }
    }
    $result.LinkTypes = $links
    $result.Lengths = $lens
    $result.SourceMacMatches = $macHits
    $result.SourceIPMatches = $ipHits
    $result.Frames = $frames
    $result.PhysicalIPv4 = $v4
    $result.PhysicalIPv6 = $v6
    $result.OtherFrames = $unsupported
    $result.SystemIPv4Port53 = $dns
    $result.IngressPackets = $tunnel
    $result.IngressPorts = $ports.Count
    $to = (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
    $result.SecurityRolled = (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest).RecordId -gt ($from+1)
    . (Join-Path $guard 'ClaudeGuardEvidence.ps1')
    $events = New-GuardEventReader "*[System[EventID=5156 and EventRecordID > $from and EventRecordID <= $to]]"
    $matched = @{}
    $desktop = $code = $direct = $other = $proxy = 0
    try {
        while ($null -ne ($ev = $events.ReadEvent())) {
            try {
                if ($ev.TimeCreated -gt ([DateTimeOffset]$result.CaptureEnd).LocalDateTime -or $ev.TimeCreated -lt ([DateTimeOffset]$result.CaptureStart).LocalDateTime) { continue }
                $p = $ev.Properties
                if ($p[1].Value -notmatch 'AnthropicPBC\.Claude_|\\MihomoStrict\.exe$') { continue }
                $xml = [xml]$ev.ToXml()
                $f = @{}
                foreach ($item in $xml.Event.EventData.Data) { $f[$item.Name] = $item.'#text' }
                if ($f.Direction -ne '%%14593') { continue }
                if ($f.Application -match '\\MihomoStrict\.exe$') {
                    if ($f.DestAddress -eq $ingress -and $f.DestPort -eq $port -and $f.Protocol -eq 6) {
                        $proxy++
                        if ($ports[$f.SourcePort]) { $matched[$f.SourcePort] = $true }
                    }
                } elseif ($f.DestAddress -eq '127.0.0.1' -and $f.DestPort -eq 27897 -and $f.Protocol -eq 6) {
                    if ($f.Application -match '\\claude-code(?:-spare)?\\') { $code++ } else { $desktop++ }
                } elseif ([Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($f.DestAddress))) { $other++ }
                else { $direct++ }
            } finally { $ev.Dispose() }
        }
    } finally { $events.Dispose() }
    $result.DesktopProxy = $desktop
    $result.CodeProxy = $code
    $result.OtherLocal = $other
    $result.NonLoopbackAllowed = $direct
    $result.ProxyWfp = $proxy
    $result.MatchedIngressPorts = $matched.Count
    $result.Status = if ($direct -or $other) { 'Review' }
        elseif (!$matched.Count -or !$macHits -or !$desktop -or !$result.FilterCheck -or $result.SecurityRolled -or $result.PossibleRollover) { 'Inconclusive' }
        else { 'Finished' }
} catch {
    $result.Status = 'Failed'
    $result.Error = $_.Exception.Message
    $result.Line = $_.InvocationInfo.ScriptLineNumber
} finally {
    try {
        [IO.File]::Delete($etl)
        [IO.File]::Delete($pcap)
        [IO.File]::Delete($decoded)
        if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work) }
    } finally { $result.Cleaned = ![IO.Directory]::Exists($work); Publish-Check }
}
if ($result.Status -ne 'Finished') { exit 1 }
