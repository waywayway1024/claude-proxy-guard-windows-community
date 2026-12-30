#Requires -RunAsAdministrator
param([string]$Source=(Join-Path $PSScriptRoot '..\skill'))
$ErrorActionPreference='Stop'
$base=Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
if(Get-Process Claude,MihomoStrict,ProbeCurl -ErrorAction SilentlyContinue){throw 'Close the active protection session first.'}
. (Join-Path $Source 'Start-ClaudeGuardStrictBroker.ps1')
Initialize-GuardSupervisor
# A new private policy and a unique local-only client, never Claude's filters.
$policy=[guid]::NewGuid()
$dir=Join-Path $base ('check-'+$policy.ToString('N'))
$null=New-Item -Type Directory -Path $dir
$checkExe=Join-Path $dir 'LoopbackFixture.exe'
$files=[string[]]@($checkExe)
$listener=$null
$proxy=$null
$client=$null
$blocked=$false
function Confirm-LocalResult([int]$expected) {
    & $checkExe
    if($LASTEXITCODE -ne $expected) {throw "Loopback expected $expected, got $LASTEXITCODE"}
    if($expected -eq 0) {
        if(!$listener.Pending()){throw 'Missing connection'}
        $peer=$listener.AcceptTcpClient()
        try {
            $peer.ReceiveTimeout=1000
            if ($peer.GetStream().ReadByte() -ne 42){throw 'Missing test payload'}
        } finally {$peer.Dispose()}
    } elseif($listener.Pending()){throw 'Unexpected connection'}
}
try {
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,27897)
    $listener.ExclusiveAddressUse=$true
    $listener.Start()
    Add-Type -OutputAssembly $checkExe -OutputType ConsoleApplication -TypeDefinition @'
using System.Net;
using System.Net.Sockets;
public static class LocalFixture {
    public static int Main(){
        try {using(var c=new TcpClient()){
            c.Connect(IPAddress.Loopback,27897); c.GetStream().WriteByte(42); return 0;
        }} catch(SocketException e){return e.ErrorCode;}
    }
}
'@
    Confirm-LocalResult 0
    [ClaudeGuardWfpPaths]::Replace($policy,[string[]]@(),$files)
    $blocked=$true
    Confirm-LocalResult 10013
    # Exercise the guarded entry with a synthetic manifest, a dedicated policy
    # and an inert executable. No production path or policy can be granted.
    $null=New-Item -ItemType Directory "$dir\State","$dir\Isolated04"
    $helper=Join-Path $dir 'Start-ClaudeGuardStrictBroker.ps1'
    $entry=[IO.File]::ReadAllText("$Source\Start-ClaudeGuardStrictBroker.ps1")
    $entry=$entry.Replace("Join-Path `$env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'","Join-Path `$env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict\check-$($policy.ToString('N'))'")
    if(!$entry.Contains("check-$($policy.ToString('N'))")){throw 'Unexpected guard directory'}
    [IO.File]::WriteAllText($helper,$entry,[Text.UTF8Encoding]::new($true))
    $code=[IO.File]::ReadAllText("$Source\ClaudeGuardSupervisor.cs").Replace('171682d6-b15d-48ec-bac8-58c6976ce5f6',$policy.ToString('D'))
    if(!$code.Contains($policy.ToString('D'))){throw 'Missing test policy'}
    [IO.File]::WriteAllText("$dir\ClaudeGuardSupervisor.cs",$code)
    foreach($f in 'ClaudeGuardWfpPaths.cs','ClaudeGuardMihomo.ps1'){[IO.File]::Copy("$Source\$f","$dir\$f")}
    $stub="$dir\Isolated04\MihomoStrict.exe"
    # A second, independent listener models a newly installed executable
    # reaching the proxy without being covered by the old application's policy.
    Add-Type -OutputAssembly $stub -OutputType ConsoleApplication -TypeDefinition @'
using System.Net;
using System.Net.Sockets;
public static class GuardStub {
    public static void Main(string[] args) {
        var server=new TcpListener(IPAddress.Loopback,0);
        server.Start();
        System.IO.File.WriteAllText(args[0],((IPEndPoint)server.LocalEndpoint).Port.ToString());
        using(var peer=server.AcceptTcpClient()) {
            var stream=peer.GetStream();
            while(stream.ReadByte()==42) stream.WriteByte(43);
        }
        System.Threading.Thread.Sleep(90000);
    }
}
'@
    [IO.File]::WriteAllBytes("$dir\State\strict-version.lock",[byte[]]@())
    $portFile="$dir\State\fixture.port"
    $proxy=Start-Process $stub -ArgumentList ('"'+$portFile+'"') -WindowStyle Hidden -PassThru
    $ready=[Diagnostics.Stopwatch]::StartNew()
    while (![IO.File]::Exists($portFile) -and $ready.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 25 }
    $extraPort=[int][IO.File]::ReadAllText($portFile)
    $sample=@{ProxyPublicIPv4='192.0.2.10';HostIPv6State='Disabled';ProxyIPv6State='Disabled';ProxyPublicIPv6=''
        ASN='AS64501';Country='US';ClashMode='isolated';ClashNode='fixture';ProxyEndpoint='127.0.0.1:27897';DnsRoute='fixture';MihomoConfigHash='A'*64}
    [IO.File]::WriteAllText("$dir\State\strict-state.json",(@{Version=1;Status='Monitoring';Baseline=$sample}|ConvertTo-Json -Depth 4))
    [IO.File]::WriteAllText("$dir\install-manifest.json",(@{ProgramPaths=$files}|ConvertTo-Json))
    $digest=Get-GuardWatchDigest $sample $files
    $client=[GuardWatch.Client]::new($helper,$proxy)
    . (Join-Path $Source 'ClaudeGuardEvidence.ps1')
    $targets=@{ ResourceTargets=@(@{Role='Supervisor';Id=$client.SupervisorId;Created=$client.SupervisorCreated}) }
    $observation=Get-GuardResourceSample $targets
    if (!$observation.Handles -or !$observation.PrivateBytes -or $observation.Unavailable) { throw 'Could not identify supervisor resource sample.' }
    'PASS supervisor PID, creation timestamp and resource counters'
    $client.BeginSample()
    $client.Accept($digest)
    Confirm-LocalResult 0
    $client.BeginSample()
    $client.Accept($digest)
    Confirm-LocalResult 0
    $client.BeginSample()
    $extra=[Net.Sockets.TcpClient]::new()
    $extra.ReceiveTimeout=1500
    $extra.Connect([Net.IPAddress]::Loopback,$extraPort)
    $stream=$extra.GetStream()
    $stream.WriteByte(42)
    if ($stream.ReadByte() -ne 43) { throw 'Missing fixture echo' }
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $client.Dispose()
    if (!$proxy.HasExited) { throw 'Original proxy survived supervised shutdown' }
    if($timer.ElapsedMilliseconds -ge 2500){throw 'Mid-sample revocation delayed'}
    Confirm-LocalResult 10013
    try {
        if ($stream.ReadByte() -ne -1) { throw 'Existing proxy stream survived cutoff' }
    } catch [IO.IOException] {
        if ($_.Exception.GetBaseException().SocketErrorCode -notin 'ConnectionReset','ConnectionAborted') { throw }
    }
    $fresh=[Net.Sockets.TcpClient]::new()
    try {
        try { $fresh.Connect([Net.IPAddress]::Loopback,$extraPort); throw 'New connection survived cutoff' }
        catch [Net.Sockets.SocketException] { if ($_.Exception.GetBaseException().SocketErrorCode -ne 'ConnectionRefused') { throw } }
    } finally { $fresh.Dispose() }
    'PASS held connection ended and fresh connection refused outside the old client policy'
    'PASS independent WFP owner: blocked / granted / renewed / mid-sample revoked'
} finally {
    try {
        if ($client){$client.Dispose()}
    } finally {
        if ($extra) { $extra.Dispose() }
        if ($portFile) { [IO.File]::Delete($portFile) }
        if ($proxy) {if(!$proxy.HasExited){$proxy.Kill();$proxy.WaitForExit()};$proxy.Dispose()}
        if ($listener){$listener.Stop()}
        if ($blocked){[ClaudeGuardWfpPaths]::Replace($policy,$files,[string[]]@())}
        foreach($f in 'LoopbackFixture.exe','Start-ClaudeGuardStrictBroker.ps1','ClaudeGuardSupervisor.cs','ClaudeGuardWfpPaths.cs','ClaudeGuardMihomo.ps1','install-manifest.json','Isolated04\MihomoStrict.exe','State\strict-state.json','State\strict-version.lock'){[IO.File]::Delete((Join-Path $dir $f))}
        foreach($part in 'State','Isolated04'){
            $sub=Join-Path $dir $part
            if([IO.Directory]::Exists($sub)){[IO.Directory]::Delete($sub)}
        }
        [IO.Directory]::Delete($dir)
    }
}
