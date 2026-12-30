function Get-GuardPhysicalRoute {
    $physical = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object Status -eq 'Up')
    $physicalRoute = Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop |
        Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.InterfaceIndex -in $physical.ifIndex -and $_.NextHop -ne '0.0.0.0' -and $_.State -eq 'Alive' } |
        Sort-Object @{ Expression = { [int]$_.RouteMetric + [int]$_.InterfaceMetric } }, InterfaceIndex |
        Select-Object -First 1
    if ($physicalRoute.InterfaceAlias) {return $physicalRoute}
}

function New-ClaudeGuardIsolated04Config {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ApprovedNode,
        [Parameter(Mandatory)][System.Net.IPAddress]$IngressAddress,
        [Parameter(Mandatory)][ValidateRange(1,65535)][int]$ListenPort
    )

    if ($IngressAddress.AddressFamily -ne 'InterNetwork' -or $ListenPort -eq 17897) {
        throw 'The isolated instance requires a numeric IPv4 ingress and a separate listening port.'
    }
    [uint16]$ingressPort = 0
    if ($ApprovedNode.type -cne 'ss' -or $ApprovedNode.cipher -isnot [string] -or !$ApprovedNode.cipher.Trim() -or
        $ApprovedNode.password -isnot [string] -or !$ApprovedNode.password -or
        ![uint16]::TryParse([string]$ApprovedNode.port, [ref]$ingressPort) -or !$ingressPort) {
        throw 'The approved Shadowsocks settings are incomplete.'
    }

    $node = @{
        name = 'strict-04'
        type = 'ss'
        server = $IngressAddress.ToString()
        port = $ingressPort
        cipher = $ApprovedNode.cipher
        password = $ApprovedNode.password
        udp = $false
    }
    if ($ApprovedNode.plugin) {
        $node.plugin = $ApprovedNode.plugin
        if ($ApprovedNode['plugin-opts']) { $node['plugin-opts'] = $ApprovedNode['plugin-opts'] }
    }
    return @{
        mode = 'rule'
        ipv6 = $false
        'allow-lan' = $false
        'log-level' = 'silent'
        tun = @{ enable = $false }
        dns = @{ enable = $false; ipv6 = $false }
        proxies = @($node)
        listeners = @(@{ name = 'strict-only'; type = 'http'; listen = '127.0.0.1'; port = $ListenPort; proxy = $node.name })
        rules = @('MATCH,REJECT')
    }
}

function Start-ClaudeGuardIsolated04 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ApprovedNode,
        [Parameter(Mandatory)][System.Net.IPAddress]$IngressAddress,
        [Parameter(Mandatory)][guid]$Policy,
        [Parameter(Mandatory)][string]$Directory,
        [ValidateRange(1,65535)][int]$ListenPort = 27897,
        $ConnectionAudit
    )
    $ErrorActionPreference = 'Stop'
    $protected = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
    if ([IO.Path]::GetFullPath($Directory) -ine (Join-Path $protected 'Isolated04')) {
        throw 'The isolated proxy must run from its protected installation directory.'
    }
    $exe = Join-Path $Directory 'MihomoStrict.exe'
    $configPath = Join-Path $Directory 'session.json'
    if (!(Test-Path -LiteralPath $exe -PathType Leaf) -or (Test-Path -LiteralPath $configPath)) {
        throw 'The isolated executable is missing or its previous session has not been cleaned up.'
    }

    $config = New-ClaudeGuardIsolated04Config $ApprovedNode $IngressAddress $ListenPort
    $approvedJson = $config | ConvertTo-Json -Depth 12 -Compress
    $physicalRoute = Get-GuardPhysicalRoute
    if (!$physicalRoute -or !$physicalRoute.InterfaceAlias) { throw 'No active physical IPv4 route for the approved proxy ingress.' }

    # Bind only the isolated outbound. Keep the approved node fingerprint independent of the local adapter.
    $config.proxies[0]['interface-name'] = $physicalRoute.InterfaceAlias
    if ($ConnectionAudit) { $config['log-level'] = 'info' }
    $runtimeJson = $config | ConvertTo-Json -Depth 12 -Compress
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $approvedHash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($approvedJson))).Replace('-', '')
        $bytes = [Text.Encoding]::UTF8.GetBytes($runtimeJson)
        $runtimeHash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')
    } finally { $sha.Dispose() }
    $lease = [ClaudeGuardWfpPaths]::OpenPinnedIPv4Lease($Policy, [string[]]@($exe), $IngressAddress, [uint16]$config.proxies[0].port)
    $process = $null
    $ownsConfig = $false
    try {
        $stream = [IO.File]::Open($configPath, 'CreateNew', 'Write', 'None')
        $ownsConfig = $true
        try {
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
        $start = [Diagnostics.ProcessStartInfo]::new($exe, ('-d "' + $Directory + '" -f "' + $configPath + '"'))
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = [bool]$ConnectionAudit
        $start.RedirectStandardError = [bool]$ConnectionAudit
        $process = [Diagnostics.Process]::Start($start)
        if ($ConnectionAudit) { $ConnectionAudit.Attach($process) }
        $deadline = [DateTime]::UtcNow.AddSeconds(8)
        do {
            if ($process.HasExited) { throw 'The isolated proxy exited before opening its listening port.' }
            $listener = @(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $ListenPort -State Listen -OwningProcess $process.Id -ErrorAction SilentlyContinue)
            if (!$listener.Count) { Start-Sleep -Milliseconds 100 }
        } while (!$listener.Count -and [DateTime]::UtcNow -lt $deadline)
        if ($listener.Count -ne 1) { throw 'The isolated proxy did not open its dedicated listener.' }

        return @{ Process = $process; Lease = $lease; ConnectionAudit = $ConnectionAudit; ConfigPath = $configPath; ListenPort = $ListenPort; ConfigHash = $runtimeHash; ApprovedConfigHash = $approvedHash
            ProxyIdentity = @{ Since = [DateTimeOffset]$process.StartTime; Name = $process.ProcessName } }
    } catch {
        $startFailure = $_
        try { Stop-ClaudeGuardIsolated04 @{ Process = $process; Lease = $lease; ConfigPath = $(if ($ownsConfig) { $configPath }) } }
        catch { throw "$($startFailure.Exception.Message) | Cleanup: $($_.Exception.Message)" }
        throw $startFailure
    }
}

function Stop-ClaudeGuardIsolated04 {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Session)
    $ErrorActionPreference = 'Stop'
    $failures = @()
    try {
        if ($Session.Lease) { $Session.Lease.Dispose() }
    } catch { $failures += $_ }
    finally {
        try {
            foreach ($key in 'PreviousDnsTrace','DnsTrace') {
                try { Stop-IsolatedDnsTrace $Session -TraceKey $key }
                catch { $failures += $_ }
            }
        } finally {
            try {
                if ($Session.Process) {
                    if (!$Session.Process.HasExited) { $Session.Process.Kill() }
                    # A timeout is a cleanup failure, never proof of termination.
                    if (!$Session.Process.WaitForExit(5000)) { throw 'Isolated proxy exit not confirmed.' }
                    if ($Session.ConnectionAudit -and !$Session.ConnectionAudit.WaitForStreams(5000)) {
                        throw 'Isolated proxy audit streams did not finish.'
                    }
                }
            } catch { $failures += $_ }
            finally {
                try { if ($Session.Process) { $Session.Process.Dispose() } } catch { $failures += $_ }
                try { if ($Session.ProbeWorker) { $Session.ProbeWorker.Dispose() } } catch { $failures += $_ }
                try { if ($Session.ConfigPath) { [IO.File]::Delete($Session.ConfigPath) } } catch { $failures += $_ }
            }
        }
    }
    if ($failures.Count -eq 1) { throw $failures[0] }
    if ($failures.Count) { throw (($failures | ForEach-Object { $_.Exception.Message }) -join ' | Cleanup: ') }
}

function New-IsolatedDnsTrace($Session) {
    $name = 'ClaudeGuard-Dns-' + [guid]::NewGuid().ToString('N')
    $path = Join-Path (Split-Path -Parent $Session.ConfigPath) ($name + '.etl')
    $logman = Join-Path $env:SystemRoot 'System32\logman.exe'
    $providers = $path + '.providers'
    [IO.File]::WriteAllLines($providers, [string[]]@(
        'Microsoft-Windows-DNS-Client 0xffffffffffffffff 5'
        'Microsoft-Windows-Kernel-Process 0x10 4'
    ), [Text.Encoding]::ASCII)
    try {
        $started = [DateTimeOffset]::UtcNow
        & $logman start $name -pf $providers -o $path -ets | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not start isolated DNS and process evidence collection.' }
        @{ Name = $name; Path = $path; Tool = $logman; Started = $started }
    } finally { [IO.File]::Delete($providers) }
}

function Stop-IsolatedDnsTrace($Session, [switch]$PreserveFile, [string]$TraceKey = 'DnsTrace') {
    $trace = $Session[$TraceKey]
    if (!$trace) { return }
    $failure = @()
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $stop = & {
            $ErrorActionPreference = 'Continue'
            $output = & $trace.Tool stop $trace.Name -ets 2>&1
            @{ Code = $LASTEXITCODE; Text = ($output -join ' ') }
        }
        if ($stop.Code -eq 0) { break }
        $failure += "attempt=$attempt exit=$($stop.Code) output=$($stop.Text)"
        if ($attempt -eq 1) { Start-Sleep -Milliseconds 150 }
    }
    if ($stop.Code -ne 0) {
        $end = [DateTimeOffset]::UtcNow
        $exists = [IO.File]::Exists($trace.Path)
        throw "Could not stop isolated DNS evidence collection. name=$($trace.Name) start=$($trace.Started.ToString('o')) end=$($end.ToString('o')) fileExists=$exists $($failure -join ' | ')"
    }
    if ($failure.Count) { Write-Warning "DNS trace stop recovered: $($trace.Name) $failure" }
    $Session[$TraceKey] = $null
    if (!$PreserveFile) { [IO.File]::Delete($trace.Path) }
}

function Switch-IsolatedDnsTrace($Session) {
    $nextTrace = New-IsolatedDnsTrace $Session
    $Session.PreviousDnsTrace = $Session.DnsTrace
    $Session.DnsTrace = $nextTrace
    Stop-IsolatedDnsTrace $Session -PreserveFile -TraceKey 'PreviousDnsTrace'
}

function Test-ClaudeLocalhostDnsEvent([int]$EventId, $Fields) {
    if ($Fields.QueryName -notmatch '\Alocalhost\.?\z') { return $false }
    if ($EventId -eq 3007) { return $true } # DnsQueryEx pending has no query type field.
    if ($Fields.QueryType -notin '1','28') { return $false }
    switch ($EventId) {
        3006 { return $Fields.IsNetworkQuery -eq '0' -and !$Fields.ServerList }
        3016 { return $true }
        { $_ -in 3008,3018 } {
            $results = @([string]$Fields.QueryResults -split '[;\s]+' | Where-Object { $_ })
            $loopback = @('127.0.0.1','::1')
            if ($EventId -eq 3008) { $loopback += '::ffff:127.0.0.1' }
            return !@($results | Where-Object { $_ -notin $loopback }).Count
        }
        default { return $false }
    }
}

function Update-IsolatedDnsProcesses($Processes, $Events, [string]$InstallPath, $Tools) {
    if (!$InstallPath) { return }
    $prefix = $InstallPath.TrimEnd('\') + '\'
    $package = Split-Path -Leaf $InstallPath
    $volumePrefix = if ($prefix -match '^[A-Za-z]:\\') { $prefix.Substring(2) }
    foreach ($event in $Events) {
        $fields = @{}
        $xml = [xml]$event.ToXml()
        foreach ($field in $xml.Event.EventData.Data) { $fields[$field.Name] = $field.'#text' }

        $processId = [string]$fields.ProcessID
        $created = [DateTimeOffset]::MinValue
        if (!$processId -or ![DateTimeOffset]::TryParse($fields.CreateTime, [ref]$created)) { continue }
        # Keep descendant DNS evidence separate from the enforced identities.
        if ($null -ne $Tools) {
            $items = $Tools[$processId]
            if ($event.Id -eq 2) {
                if ($items -and $items.ContainsKey($created.UtcTicks)) {
                    $end = [DateTimeOffset]::MinValue
                    if ([DateTimeOffset]::TryParse($fields.ExitTime, [ref]$end)) { $items[$created.UtcTicks].Until = $end }
                }
            } else {
                foreach ($old in $items.Values) {
                    if ($old.Since -lt $created -and $old.Until -gt $created) { $old.Until = $created }
                }
            }
        }
        $known = $Processes[$processId]
        if ($event.Id -eq 2) {
            if ($known -and $known.ContainsKey($created.UtcTicks)) {
                $exited = [DateTimeOffset]::MinValue
                if ([DateTimeOffset]::TryParse($fields.ExitTime, [ref]$exited)) {
                    $known[$created.UtcTicks].Until = $exited
                }
            }
            continue
        }

        # A later start closes any earlier identity for this PID, even if its exit was missed.
        foreach ($identity in $known.Values) {
            if ($identity.Since -lt $created -and $identity.Until -gt $created) { $identity.Until = $created }
        }
        $image = [string]$fields.ImageName
        $nativeImage = $image -replace '^\\Device\\HarddiskVolume\d+', ''
        if ($image -notmatch '\\Claude-Data\\AnthropicPBC\.Claude_[^\\]+\\claude-code(?:-spare)?\\(?:[^\\]+\\){0,2}claude\.exe$' -and $fields.PackageFullName -ine $package -and
            !$image.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and
            (!$volumePrefix -or !$nativeImage.StartsWith($volumePrefix, [StringComparison]::OrdinalIgnoreCase))) {
            if ($null -ne $Tools -and $fields.ParentProcessID) {
                $parentKey = [string]$fields.ParentProcessID
                if ((Find-IsolatedDnsProcess $Processes @{} $parentKey $created) -or
                    (Find-IsolatedDnsProcess $Tools @{} $parentKey $created)) {
                    if (!$items) { $items = $Tools[$processId] = @{} }
                    $items[$created.UtcTicks] = @{ Since=$created; Until=[DateTimeOffset]::MaxValue }
                }
            }
            continue
        }
        if (!$known) { $known = $Processes[$processId] = @{} }
        if (!$known.ContainsKey($created.UtcTicks)) {
            $role = 'unknown'
            if ($fields.CommandLine -match '(?:^|\s)--type=([a-zA-Z0-9_-]{1,48})(?:\s|$)') { $role = $Matches[1] }
            elseif ($fields.CommandLine -and $fields.CommandLine -notmatch '--type') { $role = 'no-type-flag' }
            $known[$created.UtcTicks] = @{
                Since = $created; Until = [DateTimeOffset]::MaxValue; Name = [IO.Path]::GetFileName($image); Image = $image; Role = $role
            }
        }
    }
}

function Find-IsolatedDnsProcess($Processes, $Live, [string]$ProcessId, [DateTimeOffset]$At) {
    if (!$ProcessId) { return }
    foreach ($identity in $Processes[$ProcessId].Values) {
        if ($identity.Since -le $At -and $At -lt $identity.Until) { return $identity }
    }
    $current = $Live[$ProcessId]
    if ($current -and $current.Since -le $At -and (!$current.Until -or $At -lt $current.Until)) { return $current }
}

function Test-ExternalBrowserDns([string[]]$Clients, [int]$EventProcess, [DateTimeOffset]$At) {
    # Unknown, reused and service PIDs must not exempt a probe lookup.
    $ids = if ($Clients.Count) { $Clients } else { @($EventProcess) }
    foreach ($id in $ids) {
        if ($id -notmatch '^[1-9]\d{0,8}$') { return $false }
        $p = $null
        try {
            $p = Get-Process -Id ([int]$id) -ErrorAction Stop
            if (!$p.Path -or $p.StartTime.ToUniversalTime() -gt $At.UtcDateTime -or
                $p.Path -notmatch '^[A-Z]:\\Program Files(?: \(x86\))?\\(?:Google\\Chrome\\Application\\chrome|Microsoft\\Edge\\Application\\msedge|Mozilla Firefox\\firefox|BraveSoftware\\Brave-Browser\\Application\\brave)\.exe$') {
                return $false
            }
        } catch { return $false }
        finally { if ($p -is [Diagnostics.Process]) { $p.Dispose() }; $p=$null }
    }
    return $true
}

function Assert-IsolatedDnsTrace($Session, [string]$InstallPath) {
    if (!('ClaudeGuardDnsControl' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ClaudeGuardDnsControl {
    [DllImport("dnsapi.dll", CharSet=CharSet.Unicode)]
    private static extern int DnsQuery_W(string name, ushort type, uint options, IntPtr servers, out IntPtr records, IntPtr reserved);
    [DllImport("dnsapi.dll")]
    private static extern void DnsRecordListFree(IntPtr records, int freeType);
    public static void CheckCache(string name) {
        IntPtr records;
        DnsQuery_W(name, 1, 0x10, IntPtr.Zero, out records, IntPtr.Zero);
        if (records != IntPtr.Zero) DnsRecordListFree(records, 1);
    }
}
'@
    }
    $sentinel = 'claudeguard-' + [guid]::NewGuid().ToString('N') + '.invalid'
    [ClaudeGuardDnsControl]::CheckCache($sentinel)
    $traceFile = $Session.DnsTrace.Path
    Switch-IsolatedDnsTrace $Session
    try {
        $traceEvents = @(Get-WinEvent -Path $traceFile -Oldest -ErrorAction Stop)
        if (!$Session.DnsProcesses) { $Session.DnsProcesses = @{} }
        $processes = $Session.DnsProcesses
        $processEvents = $traceEvents | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Kernel-Process' -and $_.Id -in 1,2 }
        if ($null -eq $Session.DnsTools) { $Session.DnsTools = @{} }
        Update-IsolatedDnsProcesses $processes $processEvents $InstallPath $Session.DnsTools

        $live = @{}
        # Final DNS review runs after the original proxy has exited.
        $live[[string]$Session.Process.Id] = if ($Session.ProxyIdentity) { $Session.ProxyIdentity.Clone() } else { @{
            Since = [DateTimeOffset]$Session.Process.StartTime; Name = $Session.Process.ProcessName
        } }
        if ($Session.Process.HasExited) {
            $live[[string]$Session.Process.Id].Until = [DateTimeOffset]$Session.Process.ExitTime
        }
        if ($InstallPath) {
            foreach ($process in (Get-CimInstance Win32_Process -Filter "ExecutablePath LIKE '%AnthropicPBC.Claude%'")) {
                if ($process.ExecutablePath -and $process.CreationDate -and
                    ($process.ExecutablePath.StartsWith($InstallPath + '\', [StringComparison]::OrdinalIgnoreCase) -or
                     $process.ExecutablePath -match '\\Claude-Data\\AnthropicPBC\.Claude_[^\\]+\\claude-code(?:-spare)?\\(?:[^\\]+\\){0,2}claude\.exe$')) {
                    $live[[string]$process.ProcessId] = @{ Since = [DateTimeOffset]$process.CreationDate; Name = $process.Name; Image = $process.ExecutablePath }
                }
            }
        }
        $events = $traceEvents | Where-Object ProviderName -eq 'Microsoft-Windows-DNS-Client'
        $seen = $false
        foreach ($event in $events) {
            $raw = $event.ToXml()
            if ($raw -match [regex]::Escape($sentinel)) { $seen = $true; continue }
            [xml]$record = $raw
            $clients = @($record.Event.EventData.Data |
                Where-Object Name -in 'ClientPID','ClientProcessId','QueryProcessId' |
                ForEach-Object { $_.'#text' })
            $at = [DateTimeOffset]::new($event.TimeCreated)
            $eventPidMatched = [bool](Find-IsolatedDnsProcess $processes $live $event.ProcessId $at)
            $matchedClients = @($clients | Where-Object { Find-IsolatedDnsProcess $processes $live $_ $at })
            if (!$eventPidMatched -and !$matchedClients.Count -and $Session.DnsTools.Count) {
                foreach ($client in @($clients) + @($event.ProcessId)) {
                    if (Find-IsolatedDnsProcess $Session.DnsTools @{} $client $at) {
                        $Session.ToolDnsEvents++
                        break
                    }
                }
            }
            $probeHostMatched = $raw -match '(?i)\bone\.one\.one\.one\b'
            if ($probeHostMatched -and !$eventPidMatched -and !$matchedClients.Count -and
                (Test-ExternalBrowserDns $clients $event.ProcessId $at)) { continue }
            if ($eventPidMatched -or $matchedClients.Count -or $probeHostMatched) {
                $proxyPid = $Session.Process.Id
                if (!$probeHostMatched -and $event.ProcessId -ne $proxyPid -and $proxyPid -notin $matchedClients) {
                    $fields = @{}
                    foreach ($field in $record.Event.EventData.Data) { $fields[$field.Name] = $field.'#text' }
                    if (Test-ClaudeLocalhostDnsEvent $event.Id $fields) { continue }
                }
                $message = 'Observed a Windows DNS lookup related to the isolated proxy or Claude.'
                try {
                    $matchesFound = @(
                        if ($eventPidMatched) { 'event-pid' }
                        if ($matchedClients.Count) { 'client-pid' }
                        if ($probeHostMatched) { 'probe-hostname' }
                    )
                    $query = $record.Event.EventData.Data | Where-Object Name -in 'QueryName','DnsQueryName','QName' | Select-Object -First 1
                    $domain = [string]$query.'#text'
                    if ($domain -notmatch '^[\p{L}\p{N}._-]{1,254}$') { $domain = 'unavailable' }
                    $processIds = @($matchedClients)
                    if ($eventPidMatched) { $processIds += $event.ProcessId }
                    $processNames = @(foreach ($observedId in ($processIds | Sort-Object -Unique)) {
                        $identity = Find-IsolatedDnsProcess $processes $live $observedId $at
                        if ($identity.Name) { "${observedId}:$($identity.Name)[$($identity.Image)@$($identity.Since.ToString('o'));role=$($identity.Role)]" }
                    })
                    $eventTime = if ($event.TimeCreated) { $event.TimeCreated.ToUniversalTime().ToString('o') } else { 'unavailable' }
                    $details = "event-id=$($event.Id) event-time=$eventTime event-pid=$($event.ProcessId) client-pids=$($matchedClients -join ',') processes=$($processNames -join ',') query=$domain match=$($matchesFound -join ',')"
                    $network = $record.Event.EventData.Data | Where-Object Name -eq 'IsNetworkQuery' | Select-Object -First 1
                    $flag = if ($network.'#text' -in '0','1','true','false') { $network.'#text' } else { 'unknown' }
                    $message += " dns-details: $details network-query=$flag"
                } catch {
                    $message += ' dns-details: unavailable'
                }
                throw $message
            }
        }
        if (!$seen) { throw 'DNS evidence collection did not record the local cache-only control.' }
        foreach ($toolId in @($Session.DnsTools.Keys)) {
            $instances = $Session.DnsTools[$toolId]
            foreach ($key in @($instances.Keys)) {
                if ($instances[$key].Until -le $Session.DnsTrace.Started) { $instances.Remove($key) }
            }
            if (!$instances.Count) { $Session.DnsTools.Remove($toolId) }
        }
        foreach ($processId in @($processes.Keys)) {
            $known = $processes[$processId]
            foreach ($created in @($known.Keys)) {
                if ($known[$created].Until -le $Session.DnsTrace.Started) { $known.Remove($created) }
            }
            if (!$known.Count) { $processes.Remove($processId) }
        }
    } finally {
        foreach ($entry in $traceEvents) {
            if ($entry -is [Diagnostics.Eventing.Reader.EventRecord]) { $entry.Dispose() }
        }
        [IO.File]::Delete($traceFile)
    }
}

function Get-IsolatedLocalEvidence($Session) {
    if ($Session.Process.HasExited -or $Session.Lease.IsClosed -or $Session.Lease.IsInvalid -or $Session.ListenPort -ne 27897) {
        throw 'The isolated proxy or its pinned ingress lease is unavailable.'
    }
    $listener = @(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $Session.ListenPort -State Listen)
    if ($listener.Count -ne 1 -or $listener[0].OwningProcess -ne $Session.Process.Id) {
        throw 'The isolated listener identity changed.'
    }
    $hash = (Get-FileHash -LiteralPath $Session.ConfigPath -Algorithm SHA256).Hash
    if ($hash -cne $Session.ConfigHash) { throw 'The isolated proxy configuration changed.' }
    Get-ClaudeGuardIPv6Evidence -MihomoIPv6 $false
}

function Wait-IsolatedExitProbe($Worker, $Pending, [scriptblock]$CheckLocal) {
    while (!$Pending.AsyncWaitHandle.WaitOne(250)) { & $CheckLocal }
    $result = $Worker.EndInvoke($Pending)
    if ($result.Count -ne 1 -or $result[0].PSObject.BaseObject -isnot [System.Collections.IDictionary]) {
        throw 'The isolated exit probe did not return a single evidence record.'
    }
    $result[0].PSObject.BaseObject
}

function Get-ClaudeGuardIsolatedEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Session,
        [Parameter(Mandatory)][string]$Node,
        [Parameter(Mandatory)][string]$ProbePath,
        [Parameter(Mandatory)][guid]$ProbePolicy,
        [string]$InstallPath,
        [switch]$Monitoring,
        [switch]$CrossCheckIPv4,
        [scriptblock]$MonitorLocal,
        [scriptblock]$ReportCheck = {},
        [Threading.CancellationToken]$Cancellation = [Threading.CancellationToken]::None
    )

    $ErrorActionPreference = 'Stop'
    $Cancellation.ThrowIfCancellationRequested()
    & $ReportCheck '正在检查隔离代理的监听进程、配置和 IPv6 状态。'
    $ipv6 = Get-IsolatedLocalEvidence $Session
    $Cancellation.ThrowIfCancellationRequested()
    & $ReportCheck '通过 · 隔离代理监听进程、配置和 IPv6 检查完成。'
    & $ReportCheck '正在记录 DNS 路径，探测完成后核对。'
    if (!$Session.DnsTrace) { $Session.DnsTrace = New-IsolatedDnsTrace $Session }
    $Cancellation.ThrowIfCancellationRequested()
    if ($CrossCheckIPv4 -and ($Monitoring -or $MonitorLocal -or $Session.ListenPort -ne 27897)) { throw 'IPv4 cross-check requires an isolated manual verification.' }
    if ($Monitoring -or $MonitorLocal) {
        if ($Session.ProbeWorker -and $Session.ProbeMonitoring -ne [bool]$Monitoring) {
            $Session.ProbeWorker.Dispose()
            $Session.ProbeWorker = $null
        }
        if (!$Session.ProbeWorker) {
            $Session.ProbeMonitoring = [bool]$Monitoring
            $Session.ProbeWorker = [PowerShell]::Create()
        }
        # Reuse the runspace but never the caller's token or argument list.
        $worker = $Session.ProbeWorker
        $worker.Commands.Clear()
        $null = $worker.AddScript({
                param($ModulePath, $ProbePath, $ProbePolicy, $ProxyPort, $Cancellation, $InSession)
                $ErrorActionPreference = 'Stop'
                Import-Module -Name $ModulePath
                Get-ClaudeGuardProxyIPv4Evidence -ProbePath $ProbePath -ProbePolicy $ProbePolicy -ProxyPort $ProxyPort -VerifyHostname -Monitoring:$InSession -Cancellation $Cancellation
            }).AddArgument((Join-Path $PSScriptRoot 'ClaudeGuardStrict.psm1')).
                AddArgument($ProbePath).AddArgument($ProbePolicy).AddArgument($Session.ListenPort).AddArgument($Cancellation).AddArgument([bool]$Monitoring)
        $pending = $worker.BeginInvoke()
        # If a local check throws, strict mode revokes the desktop lease before isolated cleanup disposes the worker.
        $dnsTimer = [Diagnostics.Stopwatch]::StartNew()
        $sample = Wait-IsolatedExitProbe $worker $pending {
            # Broker revocation runs independently. Drain the inner worker so an actual
            # endpoint mismatch cannot be replaced by a local cancellation exception.
            if ($Cancellation.IsCancellationRequested) { return }
            if ($Session.Process.HasExited -or ($Session.Lease -and ($Session.Lease.IsClosed -or $Session.Lease.IsInvalid))) {
                throw 'The isolated proxy or its pinned ingress lease is unavailable.'
            }
            if ($MonitorLocal) { & $MonitorLocal }
            if ($dnsTimer.ElapsedMilliseconds -ge 4000) {
                $null = Get-IsolatedLocalEvidence $Session
                Assert-IsolatedDnsTrace $Session $InstallPath
                $dnsTimer.Restart()
            }
        }
        $Cancellation.ThrowIfCancellationRequested()
        $ipv6 = Get-IsolatedLocalEvidence $Session
    } else {
        $sample = Get-ClaudeGuardProxyIPv4Evidence -ProbePath $ProbePath -ProbePolicy $ProbePolicy -ProxyPort $Session.ListenPort -VerifyHostname -CrossCheckIPv4:$CrossCheckIPv4 -Monitoring:$Monitoring -ReportCheck $ReportCheck -Cancellation $Cancellation
    }
    $Cancellation.ThrowIfCancellationRequested()
    & $ReportCheck '正在核对 DNS 跟踪结果。'
    $dnsClock = [Diagnostics.Stopwatch]::StartNew()
    Assert-IsolatedDnsTrace $Session $InstallPath
    if ($sample.ProbeStages) { $sample.ProbeStages.DnsCheckMs = $dnsClock.ElapsedMilliseconds }
    $Cancellation.ThrowIfCancellationRequested()
    if ($Session.Process.HasExited -or $Session.Lease.IsClosed -or $Session.Lease.IsInvalid) { throw 'The isolated proxy stopped during verification.' }
    & $ReportCheck '通过 · DNS 路径检查完成。'
    foreach ($item in $ipv6.GetEnumerator()) { $sample[$item.Key] = $item.Value }
    $sample.ToolDnsEvents = [int]$Session.ToolDnsEvents
    $Session.ToolDnsEvents = 0
    $sample.ClashMode = 'isolated'
    $sample.ClashNode = $Node
    $sample.ProxyEndpoint = '127.0.0.1:27897'
    $sample.MihomoConfigHash = $Session.ApprovedConfigHash
    $sample.ProxyVerified = $true
    $sample.DnsVerified = $true
    $sample.DnsRoute = 'isolated-04-pinned-ingress-and-proxied-target'
    return $sample
}

Export-ModuleMember -Function Get-GuardPhysicalRoute, New-ClaudeGuardIsolated04Config, Start-ClaudeGuardIsolated04, Stop-ClaudeGuardIsolated04, Get-ClaudeGuardIsolatedEvidence
