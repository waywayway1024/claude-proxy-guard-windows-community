$ErrorActionPreference = 'Stop'
$skill = Join-Path $PSScriptRoot '..\skill'
. (Join-Path $skill 'Start-ClaudeGuardStrictBroker.ps1')
. (Join-Path $skill 'ClaudeGuardEvidence.ps1')
Import-Module (Join-Path $skill 'ClaudeGuardIsolated04.psm1') -Force
$directory = Join-Path ([IO.Path]::GetTempPath()) ('GuardCoverage-' + [guid]::NewGuid().ToString('N'))
$version = Join-Path $directory '2.1.345'
$build = Join-Path $version 'a93061786b48'
$exe = Join-Path $build 'claude.exe'
try {
    Assert-GuardCodePaths $directory @()
    $null = [IO.Directory]::CreateDirectory($build)
    [IO.File]::WriteAllText($exe, 'unsigned fixture')
    try { Assert-GuardCodePaths $directory @(); throw 'Update missed' }
    catch { if ($_.Exception.Message -notlike 'Claude Code installation changed*') { throw } }
    Assert-GuardCodePaths $directory @($exe)
    try { Assert-GuardCodePublisher $exe; throw 'Unsigned executable accepted' }
    catch { if ($_.Exception.Message -notlike '*publisher verification failed*') { throw } }

    $code = '\device\harddiskvolume3\Users\fixture\AppData\Local\Claude-Data\anthropicpbc.claude_fixture\claude-code\2.1.345\a93061786b48\claude.exe'
    $fields = @{ Application = $code; ProcessID = '22'; Direction = '%%14593'; DestAddress = '192.0.2.33' }
    if ((Get-GuardConnectionFinding 5156 $fields 'fixture' @{} (Get-Date)) -ne 'ClaudeDirectConnection') { throw 'Code connection missed' }
    $fields.DestAddress = '127.0.0.1'
    if (Get-GuardConnectionFinding 5156 $fields 'fixture' @{} (Get-Date)) { throw 'Local proxy was locked' }

    & (Get-Module ClaudeGuardIsolated04) {
        param($image)
        $event = [pscustomobject]@{ Id = 1; Image = $image }
        $event | Add-Member ScriptMethod ToXml {
            '<Event><EventData><Data Name="ProcessID">22</Data><Data Name="CreateTime">2026-01-01T00:00:00Z</Data><Data Name="ImageName">' + $this.Image + '</Data></EventData></Event>'
        }
        $known = @{}
        Update-IsolatedDnsProcesses $known @($event) 'C:\WindowsApps\Claude_fixture'
        if (!(Find-IsolatedDnsProcess $known @{} '22' ([DateTimeOffset]'2026-01-02T00:00:00Z'))) { throw 'Code DNS identity missed' }
        function Invoke-StopFixture { Set-Variable LASTEXITCODE 7 -Scope 1; 'fixture stop failure' }
        $session = @{ DnsTrace = @{ Tool = 'Invoke-StopFixture'; Name = 'fixture'; Started = [DateTimeOffset]::UtcNow; Path = 'absent.etl' } }
        try { Stop-IsolatedDnsTrace $session; throw 'Stop failure ignored' }
        catch { if ($_.Exception.Message -notlike '*attempt=2 exit=7 output=fixture stop failure*' -or !$session.DnsTrace) { throw } }
        function Invoke-StopFixture { Set-Variable LASTEXITCODE 0 -Scope 1 }
        Stop-IsolatedDnsTrace $session -PreserveFile
        if ($session.DnsTrace) { throw 'Trace not released' }
    } $code

    # Exercise the production worker and DNS scheduling without starting a real proxy.
    $modulePath = Join-Path $directory 'ClaudeGuardIsolated04.psm1'
    $probePath = Join-Path $directory 'ClaudeGuardStrict.psm1'
    Copy-Item -LiteralPath (Join-Path $skill 'ClaudeGuardIsolated04.psm1') -Destination $modulePath
    $probeText = 'function Get-ClaudeGuardProxyIPv4Evidence {
    param($ProbePath, $ProbePolicy, $ProxyPort, [switch]$VerifyHostname, [switch]$Monitoring, $Cancellation)
    if ($ProbePath -eq "token") { return @{Token=$Cancellation} }
    if ($ProbePath -eq "cancel-peer") {
        Start-Sleep -Milliseconds 600
        throw "Unexpected proxy peer in ASN retry."
    }
    if ($Monitoring) { Start-Sleep -Milliseconds 4500 } else { Start-Sleep -Milliseconds 500 }
    @{ Phase = [bool]$Monitoring }
}'
    [IO.File]::WriteAllText($probePath, $probeText)
    $module = Import-Module $modulePath -Force -PassThru
    & $module {
        function script:Get-IsolatedLocalEvidence($Session) { @{} }
        function script:Assert-IsolatedDnsTrace($Session, $InstallPath) { $Session.Checks++ }
    }
    $reuse=@{ Process=@{HasExited=$false}; ListenPort=27897; DnsTrace=@{} }
    $first=[Threading.CancellationTokenSource]::new()
    $second=[Threading.CancellationTokenSource]::new()
    try {
        foreach ($source in $first,$second) {
            $obs=Get-ClaudeGuardIsolatedEvidence -Session $reuse -Node fixture -ProbePath token -ProbePolicy ([guid]::NewGuid()) -Monitoring -Cancellation $source.Token
            if (!$source.Token.Equals($obs.Token)) {throw 'Stale worker token'}
            $source.Cancel()
        }
    } finally {if ($reuse.ProbeWorker) {$reuse.ProbeWorker.Dispose()};$first.Dispose();$second.Dispose()}
    $cancelSession=@{ Process=@{HasExited=$false}; ListenPort=27897; DnsTrace=@{} }
    $cts=[Threading.CancellationTokenSource]::new()
    try {
        $cts.CancelAfter(180)
        $null=Get-ClaudeGuardIsolatedEvidence -Session $cancelSession -Node fixture -ProbePath cancel-peer -ProbePolicy ([guid]::NewGuid()) -Monitoring -Cancellation $cts.Token
        throw 'Unexpected peer was accepted'
    } catch {
        if ($_.Exception.Message -notmatch 'Unexpected proxy peer in ASN retry') { throw }
        'PASS nested worker preserves wrong-peer evidence across cancellation'
    } finally {
        if ($cancelSession.ProbeWorker) { $cancelSession.ProbeWorker.Dispose() }
        $cts.Dispose()
    }
    $s = @{ Process = @{ HasExited = $false }; Checks = 0; ListenPort = 27897; DnsTrace = @{}; Selection = 0 }
    $argsFixture = @{ Session = $s; Node = 'fixture'; ProbePath = 'fixture'; ProbePolicy = [guid]::NewGuid() }
    try {
        $before = Get-ClaudeGuardIsolatedEvidence @argsFixture -MonitorLocal { $s.Selection++ }
        if ($before.Phase -or !$s.Selection -or $s.Checks -ne 1) { throw 'Preflight checks incomplete' }
        $during = Get-ClaudeGuardIsolatedEvidence @argsFixture -Monitoring
        if (!$during.Phase -or $s.Checks -lt 3) { throw 'DNS was blocked by the slow probe' }
        $s.Process = [pscustomobject]@{ Timer = [Diagnostics.Stopwatch]::StartNew() }
        $s.Process | Add-Member ScriptProperty HasExited { $this.Timer.ElapsedMilliseconds -ge 400 }
        try { $null = Get-ClaudeGuardIsolatedEvidence @argsFixture -Monitoring; throw 'Proxy failure ignored' }
        catch {
            if ($_.Exception.Message -notlike '*isolated proxy or its pinned ingress lease*') { throw }
            $delay = $s.Process.Timer.ElapsedMilliseconds - 400
            if ($delay -lt 0 -or $delay -gt 1200) { throw "Slow proxy crash detection: $delay ms" }
            "PASS: proxy failure detected after $delay ms during a slow probe."
        }
    } finally {
        if ($s.ProbeWorker) { $s.ProbeWorker.Dispose() }
        Remove-Module $module
    }
    'PASS: preflight selection, monitoring worker and DNS rotation during a pending probe.'
    $ranges = [Collections.Generic.List[string]]::new()
    function Get-GuardSecurityBoundary { param([switch]$Oldest)
        @{ RecordId = $(if ($Oldest) { 1 } else { 5001 }); TimeCreated = Get-Date }
    }
    function New-GuardEventReader($Query) {
        if ($Query -notmatch 'EventRecordID > (\d+) and EventRecordID <= (\d+)') { throw 'Invalid range' }
        $ranges.Add($Matches[1] + '-' + $Matches[2])
        $reader = [pscustomobject]@{ Last = $Matches[2] -eq '5001' }
        $reader | Add-Member ScriptMethod Dispose {}
        $reader | Add-Member ScriptMethod ReadEvent {
            if (!$this.Last) { return }
            $this.Last = $false
            $item = [pscustomobject]@{ RecordId = 5001; TimeCreated = Get-Date; Id = 5156 }
            $item | Add-Member ScriptMethod Dispose {}
            $item | Add-Member ScriptMethod ToXml {
                '<Event><EventData><Data Name="Application">' + $code + '</Data><Data Name="Direction">%%14593</Data><Data Name="DestAddress">192.0.2.33</Data></EventData></Event>'
            }
            $item
        }
        $reader
    }
    $cursor = @{ RecordId = 1 }
    Save-GuardConnectionAudit -Directory $directory -Session fixture -Cursor $cursor -Package fixture
    if (($ranges -join ',') -ne '1-2049,2049-4097,4097-5001' -or $cursor.DirectConnection.RecordId -ne 5001 -or $cursor.RecordId -ne 5001) {
        throw 'Incomplete or overlapping audit ranges'
    }
    $records = Get-Content (Join-Path $directory 'Evidence\session-evidence.jsonl') | ConvertFrom-Json
    if ($records.Type -notcontains 'WfpConnection' -or $records.Type -notcontains 'AuditCoverage') { throw 'Buffered evidence missing' }
    'PASS: Code identity, update, DNS, stop diagnostics, three audit batches and durable evidence.'
} finally {
    [IO.File]::Delete($exe)
    [IO.File]::Delete((Join-Path $directory 'ClaudeGuardStrict.psm1'))
    [IO.File]::Delete((Join-Path $directory 'ClaudeGuardIsolated04.psm1'))
    $folder = Join-Path $directory 'Evidence'
    [IO.File]::Delete((Join-Path $folder 'session-evidence.jsonl'))
    foreach ($path in $folder,$build,$version,$directory) {
        if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path) }
    }
}
