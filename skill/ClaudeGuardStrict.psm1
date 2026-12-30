$script:EvidenceFields = @(
    'ProxyPublicIPv4', 'HostIPv6State', 'ProxyIPv6State', 'ProxyPublicIPv6',
    'ASN', 'Country', 'ClashMode', 'ClashNode', 'ProxyEndpoint', 'DnsRoute', 'MihomoConfigHash'
)

function Get-StrictEvidence($sample) {
    if ($sample -isnot [System.Collections.IDictionary]) { throw 'Network evidence is missing.' }
    if ($sample.DnsVerified -isnot [bool] -or !$sample.DnsVerified) { throw 'DNS route is unverified.' }
    if ($sample.ProxyVerified -isnot [bool] -or !$sample.ProxyVerified) { throw 'Proxy or upstream route is unverified.' }
    $result = [ordered]@{}
    foreach ($field in $script:EvidenceFields) {
        if ($sample[$field] -isnot [string] -or ($field -ne 'ProxyPublicIPv6' -and !$sample[$field].Trim())) {
            throw "Missing network evidence: $field."
        }
        $result[$field] = $sample[$field].Trim()
    }
    $ip = $null
    if (![Net.IPAddress]::TryParse($result.ProxyPublicIPv4, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') {
        throw 'Invalid proxy IPv4 evidence.'
    }
    $result.ProxyPublicIPv4 = $ip.ToString()
    if ($result.HostIPv6State -cnotin 'Disabled','Unavailable','Available' -or
        $result.ProxyIPv6State -cnotin 'Disabled','Unavailable','Available') { throw 'Unverified IPv6 state.' }
    if ($result.ProxyIPv6State -ceq 'Available') {
        if (![Net.IPAddress]::TryParse($result.ProxyPublicIPv6, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetworkV6') {
            throw 'Invalid proxy IPv6 evidence.'
        }
        $result.ProxyPublicIPv6 = $ip.ToString()
    } elseif ($result.ProxyPublicIPv6) { throw 'Inconsistent proxy IPv6 evidence.' }
    if ($result.MihomoConfigHash -cnotmatch '^[0-9A-F]{64}$') { throw 'Invalid Mihomo configuration fingerprint.' }
    $approvedEndpoint = ($result.ClashMode -ceq 'global' -and $result.ProxyEndpoint -ceq '127.0.0.1:17897') -or
        ($result.ClashMode -ceq 'isolated' -and $result.ProxyEndpoint -ceq '127.0.0.1:27897')
    if ($result.ASN -cnotmatch '^AS[1-9][0-9]*$' -or $result.Country -cnotmatch '^[A-Z]{2}$' -or !$approvedEndpoint) {
        throw 'Invalid routing, ASN or country evidence.'
    }
    return $result
}

# Only a Ready produced by manual recovery carries this reference. Read just
# the two complete records at its original byte offset, never a prior unlock.
function Test-StrictUnlockReceipt($Directory,$Receipt) {
    # The writer passes a hashtable. A persisted receipt must be a JSON object.
    if (($Receipt -isnot [hashtable] -and $Receipt -isnot [pscustomobject]) -or
        $Receipt.Id -isnot [string] -or $Receipt.Id -cnotmatch '\A[a-f0-9]{32}\z' -or
        ($Receipt.Offset -isnot [int] -and $Receipt.Offset -isnot [long]) -or $Receipt.Offset -lt 0) {
        return $false
    }
    $file=$line=$null
    try {
        $file=[IO.File]::OpenRead((Join-Path $Directory 'strict-events.jsonl'))
        $offset=[long]$Receipt.Offset
        if ($offset -ge $file.Length) { return $false }
        # A torn prior line is preserved by inserting one LF at the recorded offset.
        $file.Position=$offset
        if ($file.ReadByte() -ne 10) {
            if ($offset -gt 0) {
                $file.Position=$offset-1
                if ($file.ReadByte() -ne 10) { return $false }
            } else { $file.Position=0 }
        }
        $utf8=[Text.UTF8Encoding]::new($false,$true)
        $buffer=[byte[]]::new(4096)
        $line=[IO.MemoryStream]::new()
        $pos=$end=0
        foreach ($kind in 'ManualUnlockVerified','ManuallyUnlocked') {
            # Frame bytes before decoding. Never decode unrelated bytes after the second LF.
            $line.SetLength(0)
            do {
                if ($pos -eq $end) {
                    $end=$file.Read($buffer,0,$buffer.Length)
                    if (!$end) { return $false }
                    $pos=0
                }
                $lf=[Array]::IndexOf($buffer,[byte]10,$pos,($end-$pos))
                $next=if ($lf -lt 0) { $end } else { $lf }
                if ($line.Length+($next-$pos) -gt 3*65536) { return $false }
                $line.Write($buffer,$pos,($next-$pos))
                $pos=$next
            } while ($lf -lt 0)
            $pos++
            $text=$utf8.GetString($line.GetBuffer(),0,[int]$line.Length)
            # ConvertFrom-Json may unwrap a one-element top-level array.
            if ($text.Length -gt 65536 -or !$text.TrimStart().StartsWith('{')) { return $false }
            $event=$text | ConvertFrom-Json -ErrorAction Stop
            $want=if($kind -eq 'ManualUnlockVerified'){'PendingCommit'}else{'Ready'}
            if ($event.Result -isnot [pscustomobject] -or $event.Type -isnot [string] -or
                $event.Result.UnlockId -isnot [string] -or $event.Result.Status -isnot [string] -or
                ![string]::Equals($event.Type,$kind,[StringComparison]::Ordinal) -or
                ![string]::Equals($event.Result.UnlockId,$Receipt.Id,[StringComparison]::Ordinal) -or
                ![string]::Equals($event.Result.Status,$want,[StringComparison]::Ordinal)) { return $false }
        }
        return $true
    } catch { return $false }
    finally {
        if ($line) { $line.Dispose() }
        if ($file) { $file.Dispose() }
    }
}

function Read-StrictState([string]$Directory) {
    $path = Join-Path $Directory 'strict-state.json'
    if (!(Test-Path -LiteralPath $path)) { throw 'Trusted state is missing. Manual confirmation is required.' }
    $state = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($state.Version -ne 1 -or $state.Status -cnotin 'Ready','Monitoring','LOCKDOWN' -or !$state.Baseline) {
        throw 'Trusted state is invalid. Manual confirmation is required.'
    }
    if ($state.Status -ceq 'Ready' -and $state.PSObject.Properties['UnlockReceipt'] -and
        !(Test-StrictUnlockReceipt $Directory $state.UnlockReceipt)) { $state.Status='LOCKDOWN' }
    return $state
}

function Write-StrictState([string]$Directory, [string]$Status, $Baseline, $UnlockReceipt) {
    $path = Join-Path $Directory 'strict-state.json'
    $temporary = Join-Path $Directory ([guid]::NewGuid().ToString('N') + '.tmp')
    $backup = $temporary + '.bak'
    $record = @{ Version = 1; Status = $Status; Baseline = $Baseline }
    if ($UnlockReceipt) { $record.UnlockReceipt=$UnlockReceipt }
    $json = $record | ConvertTo-Json -Depth 4 -Compress
    try {
        $file = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($json)
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        } finally { $file.Dispose() }
        if ([IO.File]::Exists($path)) { [IO.File]::Replace($temporary, $path, $backup) }
        else { [IO.File]::Move($temporary, $path) }
    } finally {
        [IO.File]::Delete($temporary)
        [IO.File]::Delete($backup)
    }
}

function Write-StrictEvent([string]$Directory, [string]$Type, $Baseline, $Observed, $Result) {
    $entry = @{
        Time = [DateTimeOffset]::UtcNow.ToString('o')
        Type = $Type
        Baseline = $Baseline
        Observed = $Observed
        Result = $Result
    } | ConvertTo-Json -Depth 5 -Compress
    $file=[IO.File]::Open((Join-Path $Directory 'strict-events.jsonl'),'OpenOrCreate','ReadWrite','Read')
    try {
        if ($file.Length) {
            $file.Position=$file.Length-1
            if ($file.ReadByte() -ne 10) {
                Write-Warning 'Unterminated strict event preserved; starting a separate line.'
                $file.WriteByte(10)
            }
        }
        $bytes=[Text.Encoding]::UTF8.GetBytes($entry + [Environment]::NewLine)
        $file.Write($bytes,0,$bytes.Length)
        if ($Result.UnlockId) { $file.Flush($true) }
    } finally { $file.Dispose() }
}

function Assert-TrustedEvidence($Baseline, $Observed) {
    $changed = @($script:EvidenceFields | Where-Object { $Baseline.$_ -cne $Observed[$_] })
    if ($changed.Count) { throw ('Trusted network evidence changed: ' + ($changed -join ', ') + '.') }
}

function Open-StrictStateLock([string]$Directory) {
    [IO.File]::Open((Join-Path $Directory 'strict-session.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
}

function Confirm-ClaudeGuardStrictState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StateDirectory,
        [Parameter(Mandatory)][scriptblock]$Observe,
        [switch]$AcceptNewBaseline,
        [IO.FileStream]$SessionLock,
        [scriptblock]$BeforeCommit
    )
    $ErrorActionPreference = 'Stop'
    $lock = $SessionLock
    if (!$lock) { $lock = Open-StrictStateLock $StateDirectory }
    elseif (!$lock.CanWrite -or $lock.Name -ine [IO.Path]::GetFullPath((Join-Path $StateDirectory 'strict-session.lock')) -or
            $lock.Length -gt 1 -or $AcceptNewBaseline -or !$BeforeCommit) { throw 'Invalid recovery lock or verification context.' }
    try {
        $observed = Get-StrictEvidence (& $Observe)
        if ($AcceptNewBaseline) {
            try { $state = Read-StrictState $StateDirectory } catch { $state = $null }
            $baseline = $observed
            $action = 'BaselineAccepted'
        } else {
            $state = Read-StrictState $StateDirectory
            $baseline = $state.Baseline
            Assert-TrustedEvidence $baseline $observed
            $action = 'ManuallyUnlocked'
        }
        $result = @{ PreviousStatus = $state.Status; Status = 'Ready' }
        if ($AcceptNewBaseline) {
            Write-StrictEvent $StateDirectory $action $(if ($state) { $state.Baseline }) $observed $result
            Write-StrictState $StateDirectory 'Ready' $baseline
            if ($lock.Length) { $lock.SetLength(0); $lock.Flush($true) }
            return
        }
        if ($SessionLock -and $state.Status -cne 'LOCKDOWN' -and !($state.Status -ceq 'Ready' -and $lock.Length -eq 1)) {
            throw 'Recovery requires LOCKDOWN.'
        }
        if ($BeforeCommit) { $null = & $BeforeCommit }
        # Protect Ready during replacement. No successful unlock event before the state commit.
        $lock.SetLength(1)
        $lock.Flush($true)
        try {
            $receipt=$null
            if ($SessionLock) {
                $log=[IO.FileInfo]::new((Join-Path $StateDirectory 'strict-events.jsonl'))
                $receipt=@{Id=[guid]::NewGuid().ToString('N'); Offset=$(if($log.Exists){$log.Length}else{0})}
                $result.UnlockId=$receipt.Id
            }
            Write-StrictState $StateDirectory 'Ready' $baseline $receipt
            if ($SessionLock) {
                # A crash after marker removal must still leave evidence of verification.
                Write-StrictEvent $StateDirectory 'ManualUnlockVerified' $state.Baseline $observed @{ Status='PendingCommit'; UnlockId=$receipt.Id }
            }
            $lock.SetLength(0)
            $lock.Flush($true)
            Write-StrictEvent $StateDirectory $action $state.Baseline $observed $result
            if ($receipt -and !(Test-StrictUnlockReceipt $StateDirectory $receipt)) { throw 'Manual unlock receipt incomplete.' }
        } catch {
            $failure = $_
            try { $lock.SetLength(1); $lock.Flush($true) } catch { Write-Warning 'Unlock fallback marker failed.' }
            try { Write-StrictState $StateDirectory 'LOCKDOWN' $baseline } catch { Write-Warning 'Unlock rollback failed.' }
            throw $failure
        }
    } finally { if (!$SessionLock) { $lock.Dispose() } }
}

function Confirm-GuardIPv4Migration {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$StateDirectory,
          [Parameter(Mandatory)][string]$ExpectedIPv4,
          [Parameter(Mandatory)][string]$NewIPv4,
          [Parameter(Mandatory)][scriptblock]$Observe,
          [switch]$Apply)
    $ErrorActionPreference = 'Stop'
    foreach ($text in $ExpectedIPv4,$NewIPv4) {
        $ip = $null
        if (![ipaddress]::TryParse($text,[ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -cne $text) {
            throw 'Use canonical IPv4 addresses.'
        }
    }
    if ($ExpectedIPv4 -ceq $NewIPv4) { throw 'IPv4 is unchanged.' }
    $lock = Open-StrictStateLock $StateDirectory
    try {
        $path = Join-Path $StateDirectory 'strict-state.json'
        $hash = (Get-FileHash -LiteralPath $path).Hash
        $prior = Read-StrictState $StateDirectory
        $old = $prior.Baseline
        $locked=$prior.Status -ceq 'LOCKDOWN' -or ($prior.Status -ceq 'Ready' -and $lock.Length -eq 1)
        if (!$locked -or $lock.Length -gt 1 -or $old.ClashMode -cne 'isolated' -or $old.ProxyPublicIPv4 -cne $ExpectedIPv4 -or
            @($old.PSObject.Properties.Name).Count -ne $script:EvidenceFields.Count) { throw 'Unexpected locked baseline.' }
        $raw = & $Observe
        $candidate = Get-StrictEvidence $raw
        if ($candidate.ProxyPublicIPv4 -cne $NewIPv4 -or $raw.SecondaryIPv4 -cne $NewIPv4) { throw 'IPv4 sources disagree or are unavailable.' }
        foreach ($field in $script:EvidenceFields) {
            if ($field -ne 'ProxyPublicIPv4' -and $old.$field -cne $candidate[$field]) { throw "Migration rejected: $field changed." }
        }
        $votes = 0
        foreach ($source in 'Team Cymru','RIPEstat','RouteViews') {
            $value = [string]$raw.AsnSources.$source
            if ($value -ceq $candidate.ASN) { $votes++ }
            elseif ($value -cmatch '^AS\d+(,AS\d+)*$') { throw 'Conflicting migration ASN.' }
        }
        if ($votes -lt 2) { throw 'Two independent ASN replies required for migration.' }
        $result = [ordered]@{ Previous=$ExpectedIPv4; Proposed=$NewIPv4; ASN=$candidate.ASN; Votes=$votes; Country=$candidate.Country; Applied=$false }
        if (!$Apply) { return [pscustomobject]$result }
        if ((Get-FileHash -LiteralPath $path).Hash -cne $hash) { throw 'State changed during verification.' }
        $backup = Join-Path $StateDirectory ('before-ipv4-' + [guid]::NewGuid().ToString('N') + '.json')
        [IO.File]::Copy($path,$backup,$false)
        if ((Get-FileHash -LiteralPath $backup).Hash -cne $hash) { throw 'Backup verification failed.' }
        Write-StrictEvent $StateDirectory 'IPv4MigrationVerified' $old $candidate @{ Backup=[IO.Path]::GetFileName($backup); Votes=$votes }
        Write-StrictState $StateDirectory 'Ready' $candidate
        if ($lock.Length) { $lock.SetLength(0); $lock.Flush($true) }
        $result.Applied = $true
        $result.Backup = $backup
        [pscustomobject]$result
    } finally { $lock.Dispose() }
}

function Complete-StrictPendingAudit($Directory, $Pending, $Lock, [scriptblock]$Check, [scriptblock]$Record) {
    if (!$Pending.Baseline -or !$Lock.CanWrite) { throw 'Missing final audit context.' }
    try {
        & $Check
        if ($Lock.Length -or (Read-StrictState $Directory).Status -cne 'Monitoring') {
            throw 'Unexpected state during final audit.'
        }
        Write-StrictState $Directory 'Ready' $Pending.Baseline
    } catch {
        $cause=$_
        $result=@{Status='LOCKDOWN'; PreviousStatus='Monitoring'; Lease='Released'
            Processes='AlreadyExited'; Error=$cause.Exception.Message; Stage='FinalAudit'}
        try { Write-StrictState $Directory 'LOCKDOWN' $Pending.Baseline }
        catch {
            $result.StateError=$_.Exception.Message
            try { $Lock.SetLength(1); $Lock.Flush($true) }
            catch { $result.MarkerError=$_.Exception.Message }
        }
        try { Write-StrictEvent $Directory 'FinalAudit' $Pending.Baseline $null $result }
        catch { $result.EventError=$_.Exception.Message }
        try { & $Record 'Lockdown' $result } catch { Write-Warning $_.Exception.Message }
        throw $cause
    }
}

function Get-StrictReleaseTime($Lease) {
    if ($Lease.PSObject.Properties['ReleaseConfirmedUtc'] -or $Lease.PSObject.Methods['CloseClean']) {
        if (!$Lease.ReleaseConfirmedUtc) { throw 'Guard supervisor release unconfirmed.' }
        return $Lease.ReleaseConfirmedUtc
    }
    return [DateTimeOffset]::UtcNow.ToString('o')
}

function Invoke-ClaudeGuardStrictSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$StateDirectory,
        [Parameter(Mandatory)][scriptblock]$Observe,
        [Parameter(Mandatory)][scriptblock]$AcquireProxyLease,
        [Parameter(Mandatory)][scriptblock]$StartClaude,
        [Parameter(Mandatory)][scriptblock]$TestRunning,
        [Parameter(Mandatory)][scriptblock]$StopClaude,
        [scriptblock]$RecordEvidence = {},
        [scriptblock]$VerifyNormalExit = {},
        [scriptblock]$StopForwarding = {},
        [scriptblock]$BeforeProcessStop = {},
        [IO.FileStream]$SessionLock,
        [hashtable]$PendingAudit
    )
    $ErrorActionPreference = 'Stop'
    $lock = $SessionLock
    if (!$lock) { $lock = Open-StrictStateLock $StateDirectory }
    elseif (!$lock.CanWrite -or $lock.Name -ine [IO.Path]::GetFullPath((Join-Path $StateDirectory 'strict-session.lock'))) {
        throw 'Invalid broker session lock.'
    }
    $lease = $null
    $observed = $null
    $launchAttempted = $false
    $shutdown = @{}
    try {
        if ($lock.Length) { throw 'LOCKDOWN requires manual confirmation after a state write failure.' }
        try { $state = Read-StrictState $StateDirectory }
        catch {
            $original=$_
            try { Write-StrictEvent $StateDirectory 'StartDenied' $null $null @{ Status='LOCKDOWN'; Error=$original.Exception.Message } } catch { Write-Warning 'Start denial log unavailable.' }
            throw $original
        }
        if ($state.Status -cne 'Ready') {
            if ($state.Status -ceq 'Monitoring') {
                Write-StrictState $StateDirectory 'LOCKDOWN' $state.Baseline
                Write-StrictEvent $StateDirectory 'InterruptedSession' $state.Baseline $null @{ Status = 'LOCKDOWN' }
            }
            throw 'LOCKDOWN requires manual confirmation.'
        }

        $stage = 'Preflight'
        try {
            # Persist the active session before any preflight callback can be interrupted.
            # Monitoring is a recovery marker, never authorization to acquire the lease.
            Write-StrictState $StateDirectory 'Monitoring' $state.Baseline
            try { & $RecordEvidence 'BeforePreflight' $null } catch { Write-Warning $_.Exception.Message }
            $observed = & $Observe
            $observed = Get-StrictEvidence $observed
            Assert-TrustedEvidence $state.Baseline $observed
            $stage = 'AcquireProxyLease'
            $lease = & $AcquireProxyLease
            if ($lease -isnot [IDisposable]) { throw 'The WFP proxy lease was not established.' }
            try { & $RecordEvidence 'LeaseAcquired' $null } catch { Write-Warning $_.Exception.Message }
            $stage = 'StartClaude'
            $launchAttempted = $true
            $null = & $StartClaude
            $stage = 'Monitor'
            while (& $TestRunning) {
                $observed = $null
                $observed = & $Observe -Monitoring
                $observed = Get-StrictEvidence $observed
                Assert-TrustedEvidence $state.Baseline $observed
                Start-Sleep -Milliseconds 150
            }
            $stage = 'CloseProxyLease'
            $shutdown.CloseAttempted = $true
            if ($lease.PSObject.Methods['CloseClean']) { $lease.CloseClean() } else { $lease.Dispose() }
            $shutdown.LeaseReleasedUtc = Get-StrictReleaseTime $lease
            $lease = $null
            $null = & $StopForwarding $shutdown
            & $VerifyNormalExit
            # Keep Monitoring durable until the broker completes its post-cleanup Security tail.
            if ($null -ne $PendingAudit) {
                if (!$SessionLock) { throw 'Deferred audit requires the exclusive session lock.' }
                $PendingAudit.Baseline=$state.Baseline
            } else { Write-StrictState $StateDirectory 'Ready' $state.Baseline }
            try { & $RecordEvidence 'LeaseReleased' $shutdown } catch { Write-Warning $_.Exception.Message }
        } catch {
            $failure = $_
            $result = [ordered]@{ PreviousStatus = $state.Status; Status = 'LOCKDOWN'; Error = $failure.Exception.Message; Lease = 'NotAcquired'; Processes = 'NotStarted' }
            $result.FailureDetectedUtc = [DateTimeOffset]::UtcNow.ToString('o')
            if ($lease -is [IDisposable]) {
                try {
                    if (!$shutdown.CloseAttempted) {
                        $lease.Dispose()
                        $shutdown.LeaseReleasedUtc = Get-StrictReleaseTime $lease
                    }
                } catch { $result.ReleaseError = $_.Exception.Message }
                if ($shutdown.CloseAttempted -and $lease.ReleaseConfirmedUtc) {
                    # A non-clean supervisor exit can still confirm the release independently.
                    $shutdown.LeaseReleasedUtc=$lease.ReleaseConfirmedUtc
                }
                $lease=$null
                $result.Lease=if ($shutdown.LeaseReleasedUtc) { 'Released' } else { 'Unconfirmed' }
            } elseif ($shutdown.LeaseReleasedUtc) { $result.Lease = 'Released' }
            # Independent of StopClaude, which can block on process enumeration.
            if (!$shutdown.ProxyStoppedUtc) {
                try { $null = & $StopForwarding $shutdown }
                catch { $result.ProxyStopError = $_.Exception.Message }
            }
            foreach ($key in $shutdown.Keys) { $result[$key] = $shutdown[$key] }
            if ($launchAttempted) {
                try { $null = & $BeforeProcessStop $result }
                catch { $result.EarlyPathError = $_.Exception.Message }
                $result.StopStartedUtc = [DateTimeOffset]::UtcNow.ToString('o')
                try { $null = & $StopClaude; $result.Processes = 'Stopped' }
                catch { $result.Processes = $_.Exception.Message }
            }
            try { Write-StrictState $StateDirectory 'LOCKDOWN' $state.Baseline }
            catch {
                $result.StateError = $_.Exception.Message
                # Persistent fallback on the already exclusive lock. Only manual verification clears it.
                try { $lock.SetLength(1); $lock.Flush($true) }
                catch { $result.MarkerError=$_.Exception.Message }
            }
            try { Write-StrictEvent $StateDirectory $stage $state.Baseline $observed $result }
            catch { $result.EventError=$_.Exception.Message }
            try { & $RecordEvidence 'Lockdown' $result } catch { Write-Warning $_.Exception.Message }
            throw $failure
        }
    } finally {
        try {
            if ($lease -is [IDisposable]) { $lease.Dispose() }
        } finally { if (!$SessionLock) { $lock.Dispose() } }
    }
}



function Get-ClaudeGuardIPv6Evidence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$MihomoIPv6)

    $ErrorActionPreference = 'Stop'
    if ($MihomoIPv6 -isnot [bool] -or $MihomoIPv6) {
        throw 'Mihomo IPv6 disablement could not be verified.'
    }
    $routes = @(Get-NetRoute -AddressFamily IPv6 | Where-Object DestinationPrefix -eq '::/0')
    $addresses = @(Get-NetIPAddress -AddressFamily IPv6 | Where-Object IPAddress -match '^[23][0-9A-Fa-f]{3}:')
    $physical = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    $bindings = @(foreach ($adapter in $physical) {
        Get-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6
    })
    if ($routes.Count -or $addresses.Count -or !$physical.Count -or $bindings.Count -ne $physical.Count -or
        @($bindings | Where-Object { $_.Enabled -ne $false }).Count) {
        throw 'Windows IPv6 disablement could not be verified on active physical adapters.'
    }

    # Disabled records verified local and Mihomo policy, separate from testing the upstream node's address families.
    return @{ HostIPv6State = 'Disabled'; ProxyIPv6State = 'Disabled'; ProxyPublicIPv6 = '' }
}

function Get-StrictProxyHttpsArguments([string]$Url, [string[]]$Headers, [uint16]$ProxyPort, [double]$TimeoutSeconds) {
    @(
        '--disable', '--silent', '--show-error', '--max-time', $TimeoutSeconds.ToString('0.###', [Globalization.CultureInfo]::InvariantCulture), '--noproxy', 'never-bypass.invalid',
        '--proxy', ("http://127.0.0.1:$ProxyPort"), '--proto', '=https',
        '--write-out', '\npeer=%{remote_ip}:%{remote_port} status=%{http_code}\nprobe-details: CONNECT=%{http_connect} local-TCP=%{time_connect}s TLS=%{time_appconnect}s first-byte=%{time_starttransfer}s total=%{time_total}s curl-error=%{errormsg}\n'
    ) + $Headers + $Url
}

function ConvertFrom-StrictProxyHttps($response, [uint16]$ProxyPort, [double]$TimeoutSeconds, [string]$Check) {
    $details = $response.Lines | Where-Object { $_ -clike 'probe-details:*' } | Select-Object -Last 1
    if ($response.ExitCode -ne 0 -or
        @($response.Lines | Where-Object { $_ -ceq "peer=127.0.0.1:$ProxyPort status=200" }).Count -ne 1) {
        throw "Proxy HTTPS $Check probe failed or peer unconfirmed (curl exit $($response.ExitCode), timeout ${TimeoutSeconds}s). $details"
    }
    return [pscustomobject]@{
        Body = @($response.Lines | Where-Object { $_ -cnotlike 'peer=*' -and $_ -cnotlike 'probe-details:*' })
        Details = $details
    }
}

function Get-StrictRetryDecision($response, [uint16]$ProxyPort) {
    $transient = $response.ExitCode -in 28,52,55,56 -or
        ($response.ExitCode -eq 35 -and @($response.Lines -like '*failed to receive handshake*').Count)
    $peers = @($response.Lines -clike 'peer=*')
    # Schannel can discard the peer on early EOF. Only the WFP-pinned isolated probe may retry it.
    $clearedPeer = $ProxyPort -eq 27897 -and $response.ExitCode -eq 35 -and $peers.Count -eq 1 -and
        $peers[0] -ceq 'peer=:-1 status=000' -and
        @($response.Lines -clike 'probe-details: CONNECT=200 *TLS=0.000000s *curl-error=schannel: failed to receive handshake,*').Count -eq 1
    if (!$transient) { return 'NonTransient' }
    if ($peers.Count -ne 1) { return 'PeerCount' }
    if (!$clearedPeer -and $peers[0] -cne "peer=127.0.0.1:$ProxyPort status=000") {
        if ($peers[0] -cmatch '^peer=:(?:-1|0) status=000$') { return 'PeerUnavailable' }
        return 'PeerOrStatusMismatch'
    }
    if (@($response.Lines -clike 'probe-details: CONNECT=200 *').Count -ne 1) { return 'TunnelUnverified' }
    'Eligible'
}

function Test-StrictTransportRetry($response, [uint16]$ProxyPort) {
    (Get-StrictRetryDecision $response $ProxyPort) -ceq 'Eligible'
}

# Diagnostic labels only. CONNECT can produce a first byte before origin TLS.
function Get-StrictProbePhase($response) {
    $details = @($response.Lines -clike 'probe-details:*')
    if ($details.Count -ne 1) { return 'Unknown' }
    if ($details[0] -cnotlike 'probe-details: CONNECT=200 *') { return 'BeforeTunnelVerified' }
    if ($details[0] -cmatch ' TLS=0(?:\.0+)?s ') { return 'TunnelWithoutTlsConfirmation' }
    if ($details[0] -cmatch ' TLS=[0-9]+(?:\.[0-9]+)?s ') { return 'AfterTls' }
    'Unknown'
}

function Assert-StrictPeer($Response, [uint16]$ProxyPort, $Check) {
    $peers=@($Response.Lines -clike 'peer=*')
    if (!$peers.Count) { return } # Missing proof can never satisfy ConvertFrom-StrictProxyHttps.
    if ($peers.Count -eq 1) {
        if ($Response.ExitCode -ne 0 -and $peers[0] -cmatch '^peer=:(?:-1|0) status=000$') { return }
        if ($peers[0] -cmatch "^peer=127\.0\.0\.1:$ProxyPort status=[0-9]{3}$") { return }
    }
    if ($Check -like '* ASN retry') { throw 'Unexpected proxy peer in ASN retry.' }
    $why=if ($peers.Count -gt 1) { 'PeerCount' } else { 'PeerOrStatusMismatch' }
    throw "Unexpected proxy peer in $Check. retry=$why"
}

function Start-StrictProbeChild($Path, $Arguments, $Cancellation) {
    $info=[Diagnostics.ProcessStartInfo]::new($Path)
    # Only fixed options, parsed addresses and fixed headers are accepted here.
    if (@($Arguments | Where-Object { $_ -match '["\r\n]' }).Count) { throw 'Invalid probe argument.' }
    $info.Arguments=($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $Cancellation.ThrowIfCancellationRequested()
    $process=[Diagnostics.Process]::Start($info)
    try {
        $output=$process.StandardOutput.ReadToEndAsync()
        $null=$process.StandardError.ReadToEndAsync()
        @{Process=$process; Output=$output; Inspected=$false}
    } catch {
        try { if (!$process.HasExited) { $process.Kill() } } finally { $process.Dispose() }
        throw
    }
}

function Read-StrictProbeChild($Probe,$ProxyPort,$Check) {
    $response=@{ExitCode=$Probe.Process.ExitCode; Lines=@($Probe.Output.GetAwaiter().GetResult() -split '\r?\n' | Where-Object { $_ })}
    $Probe.Inspected=$true
    Assert-StrictPeer $response $ProxyPort $Check
    $response
}

function Close-StrictProbeChildren($Probes,$ProxyPort,$Failure) {
    $cleanupError=$null
    $conflict=$null
    foreach ($probe in $Probes.Values) {
        try { if (!$probe.Process.HasExited) { $probe.Process.Kill() } }
        catch {
            $killFailure=$_
            # A natural exit between HasExited and Kill is benign. Still drain and inspect its output.
            try { if (!$probe.Process -or !$probe.Process.HasExited) { $cleanupError=$killFailure } }
            catch { $cleanupError=$killFailure }
        }
    }
    $drain=[Diagnostics.Stopwatch]::StartNew()
    foreach ($name in $Probes.Keys) {
        $probe=$Probes[$name]
        try {
            $ms=[Math]::Max(0L,500L-$drain.ElapsedMilliseconds)
            if (!$probe.Process.WaitForExit([int]$ms)) { throw 'Probe cleanup timed out.' }
            if (!$probe.Inspected) {
                $ms=[Math]::Max(0L,500L-$drain.ElapsedMilliseconds)
                if (!$probe.Output.Wait([int]$ms)) { throw 'Probe output drain timed out.' }
                $null=Read-StrictProbeChild $probe $ProxyPort $name
            }
        } catch {
            if ($_.Exception.Message -like 'Unexpected proxy peer*') { $conflict=$_ } else { $cleanupError=$_ }
        } finally {
            try { $probe.Process.Dispose() } catch { $cleanupError=$_ }
        }
    }
    # Surface completed wrong-peer evidence even when another child was cancelled.
    if ($conflict -and (!$Failure -or $Failure.Exception.Message -notlike 'Unexpected proxy peer*')) {
        if ($Failure) { $conflict.Exception.Data['PrimaryFailure']=$Failure.Exception.Message }
        $Failure=$conflict
    }
    if ($cleanupError) {
        if (!$Failure) { throw $cleanupError }
        $Failure.Exception.Data['CleanupFailure']=$cleanupError.Exception.Message
        Write-Warning 'Additional probe cleanup failure.' -WarningAction Continue
    }
    if ($Failure) { throw $Failure }
}

function Invoke-StrictProxyHttps([string]$ProbePath, [string]$Url, [string[]]$Headers, [uint16]$ProxyPort, [double]$TimeoutSeconds, [string]$Check, [switch]$RetryTransient, [Threading.CancellationToken]$Cancellation = [Threading.CancellationToken]::None, [hashtable]$Timings) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    # Reserve part of the existing deadline for one verified transport retry.
    $remaining = if ($RetryTransient -and $TimeoutSeconds -ge 10) { $TimeoutSeconds - 3 } else { $TimeoutSeconds }
    $firstFailure = $null
    do {
        $Cancellation.ThrowIfCancellationRequested()
        $attemptMs = [int][Math]::Round($remaining * 1000)
        $curlArguments = Get-StrictProxyHttpsArguments $Url $Headers $ProxyPort $remaining
        $attemptStart = $timer.ElapsedMilliseconds
        if ([IO.Path]::IsPathRooted($ProbePath)) {
            $child=Start-StrictProbeChild $ProbePath $curlArguments $Cancellation
            $failure=$null
            try {
                while (!$child.Process.WaitForExit(100)) { $Cancellation.ThrowIfCancellationRequested() }
                $response=Read-StrictProbeChild $child $ProxyPort $Check
            } catch { $failure=$_ }
            finally { Close-StrictProbeChildren @{$Check=$child} $ProxyPort $failure }
        } else {
            # In-process test adapters use the same peer checks as the native worker.
            $response = & {
                $ErrorActionPreference = 'Continue'
                $lines = & $ProbePath @curlArguments 2>$null
                [pscustomobject]@{ ExitCode = $LASTEXITCODE; Lines = @($lines) }
            }
            Assert-StrictPeer $response $ProxyPort $Check
        }
        if ($firstFailure -and $Timings) { $Timings.ExitRetryMs = $timer.ElapsedMilliseconds - $attemptStart }
        $Cancellation.ThrowIfCancellationRequested()
        try {
            $verified = ConvertFrom-StrictProxyHttps $response $ProxyPort $TimeoutSeconds $Check
            if ($RetryTransient -and $timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                throw "Proxy HTTPS $Check probe exceeded the shared deadline of $TimeoutSeconds seconds. $($verified.Details)"
            }
            if ($firstFailure) {
                $verified | Add-Member -NotePropertyName RetryDetails -NotePropertyValue @($firstFailure, $verified.Details)
            }
            return $verified
        } catch {
            if (!$RetryTransient) { throw }
            $message = $_.Exception.Message
            $phase = Get-StrictProbePhase $response
            $decision = Get-StrictRetryDecision $response $ProxyPort
            $leftMs = [Math]::Max(0.0,[Math]::Floor($TimeoutSeconds * 1000 - $timer.Elapsed.TotalMilliseconds))
            $reason = if ($firstFailure) { 'LimitReached' } elseif (!$leftMs) { 'BudgetExhausted' } else { $decision }
            $message += " phase=$phase attemptMs=$attemptMs remainingMs=$leftMs transport=$decision retry=$reason"
            if ($firstFailure) { throw "First attempt: $firstFailure Retry: $message" }
            if ($reason -cne 'Eligible') { throw $message }
            $firstFailure = $message
            $remaining = $leftMs / 1000
        }
    } while ($true)
}

function Get-StrictAsnReplies([string]$ProbePath, [uint16]$ProxyPort, [int]$TimeoutSeconds, [Net.IPAddress]$Address, [string]$Query, [Threading.CancellationToken]$Cancellation = [Threading.CancellationToken]::None, [hashtable]$Timings) {
    $urls = [ordered]@{
        'Team Cymru' = "https://1.1.1.1/dns-query?name=$Query&type=TXT"
        RIPEstat = "https://stat.ripe.net/data/bgp-state/data.json?resource=$Address"
        RouteViews = "https://api.routeviews.org/guest/prefix/$Address/32"
        'RouteViews metadata' = 'https://api.routeviews.org/guest/meta/collectors'
    }
    $stageNames = @{ 'Team Cymru'='CymruMs'; RIPEstat='RipeMs'; RouteViews='RouteViewsMs'; 'RouteViews metadata'='MetadataMs' }
    $failure=$null
    $probes = [ordered]@{}
    $replies = @{}
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($source in $urls.Keys) {
            $Cancellation.ThrowIfCancellationRequested()
            $headers = @('--max-filesize', '2097152')
            if ($source -eq 'Team Cymru') { $headers += '--header', 'Accept: application/dns-json' }
            if ($source -like 'RouteViews*') { $headers += '--header', 'Cache-Control: no-cache' }
            if ($source -eq 'RouteViews metadata') {
                # The two RouteViews guest calls share a one-request-per-second limit.
                if ($Cancellation.WaitHandle.WaitOne(1100)) { $Cancellation.ThrowIfCancellationRequested() }
            }
            $budget = $TimeoutSeconds - $timer.Elapsed.TotalSeconds
            if ($source -notlike 'RouteViews*' -and $TimeoutSeconds -ge 10) { $budget -= 3 }
            if ($budget -lt 0.01) {
                $replies[$source] = @{ Error = "No time left in the shared ASN deadline." }
                continue
            }
            $arguments = Get-StrictProxyHttpsArguments $urls[$source] $headers $ProxyPort $budget
            $probes[$source]=Start-StrictProbeChild $ProbePath $arguments $Cancellation
            $probes[$source].Headers=$headers
        }
        foreach ($source in $probes.Keys) {
            $probe = $probes[$source]
            $remaining = [Math]::Max(0, $TimeoutSeconds * 1000 - $timer.ElapsedMilliseconds)
            # Only poll the existing child. Never start a replacement on cancellation.
            while (!$probe.Process.WaitForExit([int][Math]::Min([long]200,[long]$remaining))) {
                $Cancellation.ThrowIfCancellationRequested()
                $remaining = $TimeoutSeconds * 1000 - $timer.ElapsedMilliseconds
                if ($remaining -le 0) { break }
            }
            $Cancellation.ThrowIfCancellationRequested()
            if (!$probe.Process.HasExited -or $probe.Process.ExitTime.ToUniversalTime() -gt $deadline) {
                $replies[$source] = @{ Error = "timed out within the shared ${TimeoutSeconds}s ASN deadline" }
                continue
            }
            if ($null -ne $Timings) {
                # Elapsed time for each completed child, independent of collection order.
                try {
                    $span = $probe.Process.ExitTime.ToUniversalTime() - $probe.Process.StartTime.ToUniversalTime()
                    if ($span.Ticks -ge 0) { $Timings[$stageNames[$source]] = [long]$span.TotalMilliseconds }
                } catch { $Timings.Unavailable = $true }
            }
            $response=Read-StrictProbeChild $probe $ProxyPort "$source ASN probe"
            $canRetry = Test-StrictTransportRetry $response $ProxyPort
            try {
                $replies[$source] = ConvertFrom-StrictProxyHttps $response $ProxyPort $TimeoutSeconds "$source ASN"
            } catch {
                $replies[$source] = @{ Error = $_.Exception.Message }
                # Retry at most once for a verified tunnel. Do not repeat rate-limited RouteViews calls.
                $left = ($TimeoutSeconds * 1000 - $timer.ElapsedMilliseconds) / 1000.0
                if ($left -ge 0.1 -and $source -notlike 'RouteViews*' -and $canRetry) {
                    $retryStart = $timer.ElapsedMilliseconds
                    try {
                        $retry = Invoke-StrictProxyHttps $ProbePath $urls[$source] $probe.Headers $ProxyPort $left "$source ASN retry" -Cancellation $Cancellation
                        if ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds) { $replies[$source] = $retry }
                    } catch {
                        if ($_.Exception.GetBaseException() -is [OperationCanceledException]) { throw }
                        if ($_.Exception.Message -eq 'Unexpected proxy peer in ASN retry.') { throw }
                        $replies[$source].Error += " Retry: $($_.Exception.Message)"
                    } finally {
                        if ($null -ne $Timings) {
                            $Timings.AsnRetryMs = [long]$Timings.AsnRetryMs + ($timer.ElapsedMilliseconds - $retryStart)
                        }
                    }
                }
            }
        }
        $Cancellation.ThrowIfCancellationRequested()
        return $replies
    } catch { $failure=$_ }
    finally { Close-StrictProbeChildren $probes $ProxyPort $failure }
}

function ConvertFrom-TeamCymruAsn($Answer, [string]$Query, [string]$Phase, [switch]$IncludeConflicts) {
    try { $dns = ($Answer.Body -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Proxy ASN probe returned invalid DNS JSON. phase=$Phase $($Answer.Details)" }
    $txt = @($dns.Answer | Where-Object { $_.type -eq 16 -and $_.name.TrimEnd('.') -ceq $Query })
    if ($IncludeConflicts -and $dns.Status -eq 0 -and $txt.Count -gt 1) {
        $origins = @($txt | ForEach-Object {
            if ($_.data -cmatch '^"?([1-9][0-9]*)\s*\|') { 'AS' + $Matches[1] }
        } | Sort-Object -Unique)
        if ($origins.Count -gt 1) { return $origins }
    }
    if ($null -eq $dns.Status -or $dns.Status -ne 0 -or $txt.Count -ne 1 -or
        $txt[0].data -cnotmatch '^"?([1-9][0-9]*)\s*\|') {
        $status = if ([string]$dns.Status -match '^\d{1,5}$') { [string]$dns.Status } else { 'missing/invalid' }
        $extended = [regex]::Matches(($dns.Comment -join ' '), '\bEDE\((\d{1,5})\)') |
            ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $codes = if ($extended) { $extended -join ',' } else { 'none' }
        throw "Proxy IPv4 evidence did not include a unique BGP origin ASN. phase=$Phase dns-status=$status matching-txt=$($txt.Count) ede=$codes $($Answer.Details)"
    }
    'AS' + $Matches[1]
}

function Select-StrictOriginRoutes($Routes, [string]$PrefixField, [Net.IPAddress]$Address) {
    $target = [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($Address.GetAddressBytes(), 0))
    $longest = 0
    $matching = @()
    foreach ($route in $Routes) {
        if ($route.$PrefixField -cnotmatch '^((?:\d{1,3}\.){3}\d{1,3})/([1-9]|[12]\d|3[0-2])$') { continue }
        $length = [int]$Matches[2]
        $network = $null
        if ($length -lt $longest -or ![Net.IPAddress]::TryParse($Matches[1], [ref]$network)) { continue }
        $networkBits = [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($network.GetAddressBytes(), 0))
        if (($target -shr (32 - $length)) -ne ($networkBits -shr (32 - $length))) { continue }
        if ($length -gt $longest) { $matching = @(); $longest = $length }
        $matching += $route
    }
    if (!$matching.Count) { throw 'No BGP route covers the observed exit IPv4.' }
    $matching
}

function Get-StrictAsnJson($Reply) {
    if ($Reply.Error) { throw $Reply.Error }
    try { ($Reply.Body -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Invalid JSON in BGP evidence.' }
}

function Resolve-StrictAsn($Replies, [Net.IPAddress]$Address, [string]$Query, [string]$Phase) {
    $now = [DateTimeOffset]::UtcNow
    $observations = [ordered]@{}
    $report = [ordered]@{}
    foreach ($source in 'Team Cymru','RIPEstat','RouteViews') {
        try {
            $reply = $Replies[$source]
            if ($reply.Error) { throw $reply.Error }
            $origins = switch ($source) {
                'Team Cymru' { ConvertFrom-TeamCymruAsn $reply $Query $Phase -IncludeConflicts }
                'RIPEstat' {
                    $json = Get-StrictAsnJson $reply
                    $time = [DateTimeOffset]::MinValue
                    if ($json.status -cne 'ok' -or $json.status_code -ne 200 -or
                        ![DateTimeOffset]::TryParse([string]$json.data.timestamp, [Globalization.CultureInfo]::InvariantCulture,
                            [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$time) -or
                        $time -lt $now.AddHours(-4) -or $time -gt $now.AddMinutes(2)) {
                        throw 'BGP State has no usable snapshot within four hours.'
                    }
                    foreach ($route in (Select-StrictOriginRoutes $json.data.bgp_state 'target_prefix' $Address)) {
                        $origin = [string](@($route.path)[-1])
                        if ($origin -notmatch '^[1-9][0-9]*$') { throw 'Invalid BGP origin.' }
                        'AS' + $origin
                    }
                }
                'RouteViews' {
                    $routes = @(Select-StrictOriginRoutes (Get-StrictAsnJson $reply) 'prefix' $Address)
                    $metadata = Get-StrictAsnJson $Replies['RouteViews metadata']
                    if ($metadata.error -or $metadata.type -cne 'meta') { throw 'No collector metadata.' }
                    $collectors = @($routes.reporting_peers | ForEach-Object collector | Sort-Object -Unique)
                    $active = @($collectors | Where-Object {
                        $collector = $metadata.data.collectors.PSObject.Properties[$_]
                        [long]$latest = 0
                        $collector -and [long]::TryParse([string]$collector.Value.dataTypes.updates.latestDumpTime, [ref]$latest) -and
                            $latest -ge $now.AddMinutes(-45).ToUnixTimeSeconds() -and $latest -le $now.AddMinutes(2).ToUnixTimeSeconds()
                    })
                    if ($active.Count -lt 2) { throw 'Fewer than two reporting collectors have recent BGP updates.' }
                    foreach ($route in $routes) {
                        if ([string]$route.origin_asn -notmatch '^[1-9][0-9]*$') { throw 'Invalid BGP origin.' }
                        'AS' + $route.origin_asn
                    }
                }
            }
            $observations[$source] = @($origins | Sort-Object -Unique)
            $report[$source] = $observations[$source] -join ','
        } catch {
            $report[$source] = $_.Exception.Message
        }
    }
    $values = @($observations.Values | ForEach-Object { $_ } | Sort-Object -Unique)
    $details = ($report.Keys | ForEach-Object { '{0}: {1}' -f $_, $report[$_] }) -join ' | '
    if ($values.Count -gt 1) { throw "Conflicting BGP origin ASN evidence. $details" }
    if ($values.Count -ne 1) { throw "Insufficient independent ASN evidence. $details" }
    @{ ASN = $values[0]; Sources = $report }
}

function Close-StrictProbeLease($Lease, $ProbeFailure) {
    try { $Lease.Dispose() }
    catch {
        # Never let cancellation classify a failed release as a successful worker join.
        if ($ProbeFailure) { throw "$($_.Exception.Message) | Probe: $($ProbeFailure.Exception.Message)" }
        throw
    }
}

function Get-ClaudeGuardProxyIPv4Evidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ProbePath,
        [Parameter(Mandatory)][guid]$ProbePolicy,
        [ValidateSet(17897,27897)][int]$ProxyPort = 17897,
        [switch]$VerifyHostname,
        [switch]$CrossCheckIPv4,
        [switch]$Monitoring,
        [scriptblock]$ReportCheck = {},
        [Threading.CancellationToken]$Cancellation = [Threading.CancellationToken]::None
    )
    $ErrorActionPreference = 'Stop'
    $Cancellation.ThrowIfCancellationRequested()
    $lease = [ClaudeGuardWfpPaths]::OpenPinnedIPv4Lease($ProbePolicy, [string[]]@($ProbePath), [Net.IPAddress]::Loopback, [uint16]$ProxyPort)
    $probeFailure = $null
    try {
        $url = if ($VerifyHostname) { 'https://one.one.one.one/cdn-cgi/trace' } else { 'https://1.1.1.1/cdn-cgi/trace' }
        $timeout = 10
        $phase = if ($Monitoring) { 'Monitor' } else { 'Preflight/Unlock' }
        & $ReportCheck '正在通过隔离代理检查出口 IPv4 和国家。'
        $timings = @{}
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $trace = Invoke-StrictProxyHttps $ProbePath $url @() $ProxyPort $timeout 'exit-IP/country' -RetryTransient:($ProxyPort -eq 27897) -Cancellation $Cancellation -Timings $timings
        $timings.ExitMs = $clock.ElapsedMilliseconds
        $Cancellation.ThrowIfCancellationRequested()
        $addresses = @($trace.Body | Where-Object { $_ -cmatch '^ip=' })
        $countries = @($trace.Body | Where-Object { $_ -cmatch '^loc=' })
        $address = $null
        if ($addresses.Count -ne 1 -or $countries.Count -ne 1 -or $countries[0] -cnotmatch '^loc=[A-Z]{2}$' -or
            ![Net.IPAddress]::TryParse($addresses[0].Substring(3), [ref]$address) -or
            $address.AddressFamily -ne 'InterNetwork') {
            throw "Proxy IPv4 probe did not return a valid address and country. phase=$phase ip-fields=$($addresses.Count) country-fields=$($countries.Count) $($trace.Details)"
        }
        & $ReportCheck "通过 · 已取得出口 IPv4 $address，国家 $($countries[0].Substring(4))。"
        $octets = $address.GetAddressBytes()
        [Array]::Reverse($octets)
        $query = ($octets -join '.') + '.origin.asn.cymru.com'
        # This lookup identifies the public exit's BGP origin. It does not certify Claude's DNS route.
        if ($ProxyPort -eq 27897) {
            & $ReportCheck '正在通过隔离代理并行查询 Team Cymru、RIPEstat 和 RouteViews 的出口 ASN。'
            $clock.Restart()
            $replies = Get-StrictAsnReplies $ProbePath $ProxyPort $timeout $address $query -Cancellation $Cancellation -Timings $timings
            $timings.AsnMs = $clock.ElapsedMilliseconds
            $Cancellation.ThrowIfCancellationRequested()
            $result = Resolve-StrictAsn $replies $address $query $phase
            $sources = ($result.Sources.Keys | Where-Object { $result.Sources[$_] -ceq $result.ASN }) -join '、'
            & $ReportCheck "通过 · $sources 查到出口 ASN $($result.ASN)。"
            $secondary = $null
            if ($CrossCheckIPv4) {
                $other = Invoke-StrictProxyHttps $ProbePath 'https://ipinfo.io/ip' @() $ProxyPort 6 'secondary exit IPv4' -Cancellation $Cancellation
                if (@($other.Body | Where-Object { $_.Trim() }).Count -ne 1 -or ($other.Body -join '').Trim() -cne $address.ToString()) { throw 'IPv4 sources disagree.' }
                $secondary = $address.ToString()
            }
            return @{ ProbeStages=$timings; SecondaryIPv4=$secondary; ProxyPublicIPv4 = $address.ToString(); ASN = $result.ASN; Country = $countries[0].Substring(4); AsnSources = $result.Sources; ExitProbeRetry = $trace.RetryDetails }
        }
        & $ReportCheck '正在通过代理查询出口 ASN（网络归属）。'
        $answer = Invoke-StrictProxyHttps $ProbePath "https://1.1.1.1/dns-query?name=$query&type=TXT" @(
            '--header', 'Accept: application/dns-json'
        ) $ProxyPort $timeout 'ASN'
        $asn = ConvertFrom-TeamCymruAsn $answer $query $phase
        & $ReportCheck "通过 · 查到出口 ASN $asn。"
        return @{ ProxyPublicIPv4 = $address.ToString(); ASN = $asn; Country = $countries[0].Substring(4) }
    } catch { $probeFailure=$_; throw }
    finally { Close-StrictProbeLease $lease $probeFailure }
}

function Assert-StrictMihomoRoute([string]$ProbePath, [guid]$ProbePolicy, [string]$Node, [scriptblock]$ReadMihomo) {
    $lease = [ClaudeGuardWfpPaths]::OpenProxyLease($ProbePolicy, [string[]]@($ProbePath))
    $process = $null
    $probeFailure = $null
    try {
        # Throttle the test response so the tunnel can be matched by its local source port.
        $arguments = '--disable --silent --max-time 8 --noproxy never-bypass.invalid --proxy http://127.0.0.1:17897 --proto =https --limit-rate 24 --output NUL https://1.1.1.1/cdn-cgi/trace'
        $start = [Diagnostics.ProcessStartInfo]::new($ProbePath, $arguments)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $process = [Diagnostics.Process]::Start($start)
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while (!$process.HasExited -and $watch.ElapsedMilliseconds -lt 6000) {
            $sockets = @(Get-NetTCPConnection -OwningProcess $process.Id -State Established -RemoteAddress 127.0.0.1 -RemotePort 17897 -ErrorAction SilentlyContinue)
            if ($sockets.Count) {
                $connections = (& $ReadMihomo '/connections').connections
                $tunnels = @($connections | Where-Object {
                    $_.metadata.sourceIP -eq '127.0.0.1' -and [int]$_.metadata.sourcePort -in $sockets.LocalPort -and
                    $_.metadata.destinationIP -eq '1.1.1.1' -and [int]$_.metadata.destinationPort -eq 443
                })
                if ($tunnels.Count) {
                    if ($tunnels.Count -ne 1 -or $tunnels[0].metadata.inboundName -cne 'claude-only' -or
                        @($tunnels[0].chains).Count -ne 1 -or $tunnels[0].chains[0] -cne $Node) {
                        throw 'The dedicated proxy used an unapproved Mihomo route.'
                    }
                    return
                }
            }
            Start-Sleep -Milliseconds 100
        }
        throw 'The dedicated proxy route could not be verified.'
    } catch { $probeFailure=$_; throw }
    finally {
        try {
            if ($process) {
                if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
                $process.Dispose()
            }
        } finally { Close-StrictProbeLease $lease $probeFailure }
    }
}

function Get-ClaudeGuardNetworkEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Node,
        [Parameter(Mandatory)][string]$MihomoConfigPath,
        [Parameter(Mandatory)][scriptblock]$ReadMihomo,
        [Parameter(Mandatory)][scriptblock]$ReadDnsEvidence,
        [Parameter(Mandatory)][string]$ProbePath,
        [Parameter(Mandatory)][guid]$ProbePolicy
    )
    $ErrorActionPreference = 'Stop'
    $hash = (Get-FileHash -LiteralPath $MihomoConfigPath -Algorithm SHA256).Hash
    $listener = @(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 17897 -State Listen)
    if ($listener.Count -ne 1 -or (Get-Process -Id $listener[0].OwningProcess).ProcessName -cne 'verge-mihomo') {
        throw 'The dedicated listener is not owned by Mihomo.'
    }
    $mode = & $ReadMihomo '/configs'
    if ($mode.mode -cne 'global' -or (& $ReadMihomo '/proxies/GLOBAL').now -cne $Node) {
        throw 'The approved Mihomo global node is not selected.'
    }

    $evidence = Get-ClaudeGuardIPv6Evidence -MihomoIPv6 $mode.ipv6
    $evidence.MihomoConfigHash = $hash
    $evidence.ClashMode = $mode.mode
    $evidence.ClashNode = $Node
    $evidence.ProxyEndpoint = '127.0.0.1:17897'
    $dns = & $ReadDnsEvidence
    $evidence.DnsVerified = ($dns.Verified -is [bool] -and $dns.Verified -and $dns.Route -is [string] -and $dns.Route.Trim().Length -gt 0)
    $evidence.DnsRoute = if ($evidence.DnsVerified) { $dns.Route } else { '' }
    $evidence.ProxyVerified = $false
    if (!$evidence.DnsVerified) { return $evidence }

    Assert-StrictMihomoRoute $ProbePath $ProbePolicy $Node $ReadMihomo
    foreach ($entry in (Get-ClaudeGuardProxyIPv4Evidence $ProbePath $ProbePolicy).GetEnumerator()) {
        $evidence[$entry.Key] = $entry.Value
    }
    $active = & $ReadMihomo '/configs'
    $current = @(Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 17897 -State Listen)
    if ($current.Count -ne 1 -or $current[0].OwningProcess -ne $listener[0].OwningProcess -or
        $active.mode -cne $mode.mode -or $active.ipv6 -isnot [bool] -or $active.ipv6 -ne $mode.ipv6 -or
        (& $ReadMihomo '/proxies/GLOBAL').now -cne $Node -or
        (Get-FileHash -LiteralPath $MihomoConfigPath -Algorithm SHA256).Hash -cne $hash) {
        throw 'Mihomo listener, settings or configuration changed during the observation.'
    }
    $evidence.ProxyVerified = $true
    return $evidence
}

Export-ModuleMember -Function Confirm-GuardIPv4Migration, Confirm-ClaudeGuardStrictState, Invoke-ClaudeGuardStrictSession, Get-ClaudeGuardProxyIPv4Evidence, Get-ClaudeGuardIPv6Evidence, Get-ClaudeGuardNetworkEvidence
