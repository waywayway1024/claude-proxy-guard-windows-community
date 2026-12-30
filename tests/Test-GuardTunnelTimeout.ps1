# Local-only transport reproduction. Use stock Windows curl, never the protected probe or its WFP rules.
param([switch]$MatchInstalledVersion,[switch]$RequireRetry,[switch]$IsolatedWfp)
$ErrorActionPreference='Stop'
$curl="$env:SystemRoot\System32\curl.exe"
if ($MatchInstalledVersion) {
    $hash=(Get-FileHash "$env:ProgramFiles\ClaudeProxyGuardCommunity\Strict\ProbeCurl.exe").Hash
    $stock=Get-ChildItem "$env:SystemRoot\WinSxS\amd64_*curl*\curl.exe" |
        Where-Object { (Get-FileHash -LiteralPath $_.FullName).Hash -eq $hash } | Select-Object -First 1
    if (!$stock) { throw 'No hash-matching Windows component available' }
    $curl=$stock.FullName
}
Import-Module "$PSScriptRoot\..\skill\ClaudeGuardStrict.psm1" -Force
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$job=[PowerShell]::Create()
function Assert-GuardFixtureBlocked {
    $result=& {
        $ErrorActionPreference='Continue'
        & $curl --disable --silent --noproxy '*' --max-time 1 --write-out '%{exitcode}' "http://127.0.0.1:$port/" 2>$null
    }
    if ($result -ne '7' -or $listener.Pending()) { throw 'Fixture was not blocked' }
}
$lease=$null
$installed=$false
$created=$false
try {
    $listener.Start()
    $port=$listener.LocalEndpoint.Port
    if ($IsolatedWfp) {
        if ($MatchInstalledVersion -or !$RequireRetry) { throw 'Use -IsolatedWfp with -RequireRetry only' }
        if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevation required' }
        Add-Type -Path "$PSScriptRoot\..\skill\ClaudeGuardWfpPaths.cs"
        $policy=[guid]::NewGuid()
        $dir="$env:ProgramFiles\ClaudeProxyGuardCommunity\Strict\check-$policy"
        $null=New-Item -ItemType Directory -Path $dir
        $created=$true
        $fixture="$dir\TunnelFixture.exe"
        [IO.File]::Copy($curl,$fixture)
        if ((Get-FileHash $curl).Hash -ne (Get-FileHash $fixture).Hash) { throw 'Copy mismatch' }
        $curl=$fixture
        $paths=[string[]]@($fixture)
        [ClaudeGuardWfpPaths]::Replace($policy,[string[]]@(),$paths)
        $installed=$true
        Assert-GuardFixtureBlocked
        $lease=[ClaudeGuardWfpPaths]::OpenPinnedIPv4Lease($policy,$paths,[Net.IPAddress]::Loopback,$port)
    }
    $null=$job.AddScript({
        param($server)
        $ErrorActionPreference='Stop'
        foreach ($attempt in 1,2) {
        $client=$server.AcceptTcpClient()
        try {
            $client.ReceiveTimeout=10000
            $stream=$client.GetStream()
            $reader=[IO.StreamReader]::new($stream)
            if ($reader.ReadLine() -notmatch '^CONNECT fixture\.invalid:443 HTTP/1\.[01]$') { throw 'Unexpected request' }
            while ($reader.ReadLine()) {}
            $ok=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 Connection established" + [Environment]::NewLine + [Environment]::NewLine)
            $stream.Write($ok,0,$ok.Length)
            if ($stream.ReadByte() -ne 22) { throw 'No TLS client hello' }
            while ($stream.ReadByte() -ge 0) {}
        } finally { $client.Dispose() }
        }
    }).AddArgument($listener)
    $pending=$job.BeginInvoke()
    & (Get-Module ClaudeGuardStrict) {
        param($port,$curl,$requireRetry)
        try {
            $null=Invoke-StrictProxyHttps $curl 'https://fixture.invalid/' @() $port 10 'exit-IP/country' -RetryTransient
            throw 'Stalled TLS was accepted'
        } catch {
            $message=$_.Exception.Message
            if ($message -notmatch 'curl exit 28.*phase=TunnelWithoutTlsConfirmation attemptMs=7000 remainingMs=(\d+) transport=(\w+)') { throw }
            $left=[int]$Matches[1]
            $decision=$Matches[2]
            $retried=$message -match 'retry=Eligible Retry: .*curl exit 28.*retry=LimitReached'
            if ($retried -ne ($decision -eq 'Eligible') -or ($requireRetry -and !$retried)) { throw }
            if ($retried -and ($message -notmatch "Retry: .*attemptMs=$left " -or $left -gt 3000)) { throw 'Retry exceeded original budget' }
            "Windows curl $((Get-Item $curl).VersionInfo.FileVersion): exit 28, CONNECT=200, TLS incomplete, transport=$decision remainingMs=$left retried=$retried"
            $retried
        }
    } $port $curl $RequireRetry | ForEach-Object {
        if ($_ -is [bool]) { $second=$_ } else { $_ }
    }
    if ($second) {
        if (!$pending.AsyncWaitHandle.WaitOne(3000)) { throw 'Second request not received' }
        $null=$job.EndInvoke($pending)
        if ($job.HadErrors) { throw 'Local proxy fixture failed' }
    }
    if ($IsolatedWfp) {
        $lease.Dispose()
        $lease=$null
        Assert-GuardFixtureBlocked
        'PASS isolated probe blocked, pinned retry, revoked'
    }
} finally {
    try {
        $listener.Stop()
        $job.Dispose()
    } finally {
        if ($lease) { $lease.Dispose() }
        if ($installed) { [ClaudeGuardWfpPaths]::Replace($policy,$paths,[string[]]@()) }
        if ($created) { [IO.File]::Delete($fixture); [IO.Directory]::Delete($dir) }
    }
}
