$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\skill\ClaudeGuardMihomo.ps1')

$prefix = '\\.\pipe\'
$hash = 'a' * 64
$valid = @('verge-mihomo', "verge-mihomo-production-$hash", "verge-mihomo-sidecar-release-$hash")
$invalid = @('clash-verge-service', "verge-mihomo-service-$hash", "verge-mihomo-production-$($hash)x",
    'verge-mihomo-sidecar-test', 'other\verge-mihomo')
$entries = ($valid + $invalid | ForEach-Object { $prefix + $_ }) + 'C:\temp\verge-mihomo'
if (@(Compare-Object $valid @(Get-GuardMihomoPipeNames $entries)).Count) {
    throw 'The supported pipe names did not match the allowlist.'
}

function Assert-PipeDenied([string]$Message) {
    $client = $null
    try {
        $client = Open-GuardMihomoPipe
        throw 'A pipe was unexpectedly accepted.'
    } catch {
        if ($_.Exception.Message -ne $Message) { throw }
    } finally {
        if ($client) { $client.Dispose() }
    }
}

$first = 'ClaudeGuard-Test-' + [guid]::NewGuid().ToString('N')
$second = $first + '-second'
$server1 = [IO.Pipes.NamedPipeServerStream]::new($first, 'InOut', 1, 'Byte', 'Asynchronous')
$server2 = [IO.Pipes.NamedPipeServerStream]::new($second, 'InOut', 1, 'Byte', 'Asynchronous')
try {
    Get-GuardMihomoPipeNames | Out-Null
    & {
        function Get-GuardMihomoPipeNames {}
        Assert-PipeDenied 'No supported Mihomo control pipe is active.'
    }
    & {
        function Get-GuardMihomoPipeNames { $first }
        $pending = $server1.BeginWaitForConnection($null, $null)
        Assert-PipeDenied 'Could not connect to a Mihomo control pipe with a trusted server path.'
        if (!$pending.AsyncWaitHandle.WaitOne(3000)) { throw 'Pipe connection timed out' }
        $server1.EndWaitForConnection($pending)
        $server1.Disconnect()
    }
    & {
        function Get-GuardMihomoPipeNames { $first }
        function Test-GuardMihomoServer($Pipe) { return $Pipe.IsConnected }
        $pending = $server1.BeginWaitForConnection($null, $null)
        $client = Open-GuardMihomoPipe
        try {
            if (!$client.IsConnected) { throw 'The sole trusted pipe was closed before it could be used.' }
        } finally { $client.Dispose() }
        if (!$pending.AsyncWaitHandle.WaitOne(3000)) { throw 'Trusted pipe timed out' }
        $server1.EndWaitForConnection($pending)
        $server1.Disconnect()
    }
    & {
        function Get-GuardMihomoPipeNames { $first; $second }
        function Test-GuardMihomoServer($Pipe) { return $Pipe.IsConnected }
        $pending1 = $server1.BeginWaitForConnection($null, $null)
        $pending2 = $server2.BeginWaitForConnection($null, $null)
        Assert-PipeDenied 'Multiple trusted Mihomo control pipes are active.'
        if (!$pending1.AsyncWaitHandle.WaitOne(3000) -or !$pending2.AsyncWaitHandle.WaitOne(3000)) { throw 'Multiple pipes timed out' }
        $server1.EndWaitForConnection($pending1)
        $server2.EndWaitForConnection($pending2)
    }
} finally {
    $server1.Dispose()
    $server2.Dispose()
}
Write-Output 'Mihomo pipe checks passed.'
