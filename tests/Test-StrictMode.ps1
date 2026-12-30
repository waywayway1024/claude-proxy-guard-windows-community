#Requires -RunAsAdministrator

$ErrorActionPreference='Stop'
$id='ClaudeGuard-Integration-'+[guid]::NewGuid().ToString('N')
$skill=Join-Path (Split-Path -Parent $PSScriptRoot) 'skill'
$dir=Join-Path $env:ProgramData $id
$out=[Collections.Generic.List[string]]::new()
$policy=[guid]::NewGuid()
$old=Join-Path $dir 'Old.exe'
$new=Join-Path $dir 'New.exe'
$extra=Join-Path $dir 'Extra.exe'
$files=[string[]]@($old,$new,$extra)
$ips=@([Net.IPAddress]::Loopback,[Net.IPAddress]::IPv6Loopback)
$listeners=@()
$loaded=$false
function Expect($file,$expected) {
 for($i=0;$i -lt $listeners.Count;$i++){
  $server=$listeners[$i]
  $got=& $file ($ips[$i].ToString()) ([string]$server.LocalEndpoint.Port)
  if($got -ne $expected){throw "$file / $($ips[$i]): expected $expected, got $got"}
  if($expected -eq 'connected'){
   if(!$server.Pending()){throw 'No incoming connection'}
   $peer=$server.AcceptTcpClient()
   try{$peer.ReceiveTimeout=1500; if($peer.GetStream().ReadByte() -ne 42){throw 'Test byte missing'}}finally{$peer.Dispose()}
  }elseif($server.Pending()){throw 'Unexpected connection'}
 }
}
try {
 New-Item -ItemType Directory -Path $dir | Out-Null
 Add-Type -Path (Join-Path $skill 'ClaudeGuardWfpPaths.cs')
 $loaded=$true

 . (Join-Path $skill 'Start-ClaudeGuardStrictBroker.ps1')

 . (Join-Path $skill 'Read-DnsEvidence.ps1') -LibraryOnly
 $now=[DateTimeOffset]::UtcNow
 $context=@{MihomoPid=1234;MihomoStart='1212';ConfigHash=('A'*64);BootTime='1200'}
 $dnsSnapshot=@{
     Version=1;ObservedUtc=$now.ToString('o');MihomoPid=1234;MihomoStart='1212';ConfigHash=('A'*64);BootTime='1200';
     TraceHealthy=$true;BootstrapVerified=$true;DestinationVerified=$true;Route='verified-fixture';
     BypassCount=0;UnattributedRelatedCount=0
 }
 if(!(Test-GuardDnsEvidence $dnsSnapshot $context $now).Verified){throw 'Complete DNS evidence was rejected'}
 foreach($case in @(
    @{Field='ObservedUtc';Value=$now.AddSeconds(-31).ToString('o')},
    @{Field='TraceHealthy';Value=$false},
    @{Field='BootstrapVerified';Value=$false},
    @{Field='DestinationVerified';Value=$false},
    @{Field='BypassCount';Value=1},
    @{Field='UnattributedRelatedCount';Value=1},
    @{Field='MihomoStart';Value='1213'},
    @{Field='ConfigHash';Value=('B'*64)},
    @{Field='BootTime';Value='1201'}
 )){
     $changed=$dnsSnapshot.Clone()
     $changed[$case.Field]=$case.Value
     if((Test-GuardDnsEvidence $changed $context $now).Verified){throw "Invalid DNS evidence accepted: $($case.Field)"}
 }
 if((Test-GuardDnsEvidence $null $context $now).Verified){throw 'Missing DNS evidence accepted'}
 $out.Add('DNS reader accepted fresh matching evidence and rejected loss, bypass, expiry or identity changes')
 $isolatedModule=Import-Module (Join-Path $skill 'ClaudeGuardIsolated04.psm1') -Force -PassThru
 & $isolatedModule {
     $local=@{QueryName='localhost';QueryType='1';IsNetworkQuery='0';ServerList=''}
     if(!(Test-ClaudeLocalhostDnsEvent 3006 $local)){throw 'Local address lookup was rejected'}
     $completion=@{QueryName='LOCALHOST.';QueryType='28';QueryResults='::1;'}
     if(!(Test-ClaudeLocalhostDnsEvent 3008 $completion)){throw 'Loopback answer was rejected'}
     foreach($eventId in 3009,3010,3011,3019,3020){
         if(Test-ClaudeLocalhostDnsEvent $eventId $local){throw "Wire DNS event $eventId was accepted"}
     }
     foreach($case in @(
         @{QueryName='localhost.example';QueryType='1';IsNetworkQuery='0'},
         @{QueryName='localhost';QueryType='16';IsNetworkQuery='0'},
         @{QueryName='localhost';QueryType='1';IsNetworkQuery='1'},
         @{QueryName='localhost';QueryType='1';IsNetworkQuery='0';ServerList='192.0.2.1'}
     )){
         if(Test-ClaudeLocalhostDnsEvent 3006 $case){throw 'Out-of-scope DNS lookup was accepted'}
     }
     $completion.QueryResults='::1;::ffff:127.0.0.1;'
     if(!(Test-ClaudeLocalhostDnsEvent 3008 $completion)){throw 'Windows mixed loopback completion was rejected'}
     if(Test-ClaudeLocalhostDnsEvent 3018 $completion){throw 'Cache handling changed for mapped answers'}
     foreach($address in '192.0.2.1','::ffff:192.0.2.1','::ffff:127.0.0.2'){
         $completion.QueryResults="::1;$address;"
         if(Test-ClaudeLocalhostDnsEvent 3008 $completion){throw "Unexpected answer was accepted: $address"}
     }
 }
 $out.Add('Localhost DNS checks accepted local address events and rejected external names, answers and wire events')
 & $isolatedModule {
     param($fixtureDirectory)
     $fixture=Join-Path $fixtureDirectory 'GuardDnsProcessFixture.exe'
     Add-Type -OutputAssembly $fixture -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class GuardDnsProcessFixture {
    [DllImport("dnsapi.dll", CharSet=CharSet.Unicode)]
    private static extern int DnsQuery_W(string name, ushort type, uint options, IntPtr servers, out IntPtr records, IntPtr reserved);
    public static void Main(string[] args) {
        IntPtr records;
        DnsQuery_W(args[0], 1, 0x10, IntPtr.Zero, out records, IntPtr.Zero);
    }
}
'@
     $session=@{ ConfigPath=(Join-Path $fixtureDirectory 'dns-fixture.json'); Process=(Get-Process -Id $PID) }
     try {
         $session.DnsTrace=New-IsolatedDnsTrace $session
         Assert-IsolatedDnsTrace $session $fixtureDirectory
         $domain='claudeguard-process-fixture.invalid'
         $child=Start-Process -FilePath $fixture -ArgumentList $domain -WindowStyle Hidden -Wait -PassThru
         try {
             if(!$child.HasExited -or $child.ExitCode){throw 'DNS test process did not exit normally'}
             $caught=$false
             try { Assert-IsolatedDnsTrace $session $fixtureDirectory }
             catch {
                 if($_.Exception.Message -notlike "*query=$domain*" -or $_.Exception.Message -notlike "*$($child.Id):GuardDnsProcessFixture.exe*"){throw}
                 $caught=$true
             }
             if(!$caught){throw 'The DNS query from an exited process was missed'}
             $known=$session.DnsProcesses[[string]$child.Id]
             $identity=$known.Values | Select-Object -First 1
             if(!$identity -or $identity.Until -eq [DateTimeOffset]::MaxValue){throw 'The real process exit was not recorded'}
             $none=@{}
             if(Find-IsolatedDnsProcess $session.DnsProcesses $none $child.Id ($identity.Until.AddTicks(1))){
                 throw 'A later query reusing the exited process PID was misattributed'
             }
         } finally { $child.Dispose() }
     } finally {
         try { Stop-IsolatedDnsTrace $session -TraceKey 'PreviousDnsTrace' }
         finally { Stop-IsolatedDnsTrace $session }
     }
 } $dir
 $out.Add('Windows DNS ETW attributed a cache-only query to an exited process and rejected its PID after exit')
 & $isolatedModule {
     $gate=[Threading.ManualResetEvent]::new($false)
     $worker=[PowerShell]::Create()
     try {
         $null=$worker.AddScript('param($gate) if (!$gate.WaitOne(5000)) { throw "Local check was blocked" }; @{ ASN = "AS5650" }').AddArgument($gate)
         foreach($round in 1..2){
             $null=$gate.Reset()
             $pending=$worker.BeginInvoke()
             $result=Wait-IsolatedExitProbe $worker $pending { $null=$gate.Set() }
             if($result.ASN -cne 'AS5650'){throw "Probe worker failed to return one result in round $round"}
         }

         $null=$gate.Reset()
         $pending=$worker.BeginInvoke()
         try {
             $null=Wait-IsolatedExitProbe $worker $pending { throw 'fixture local check failed' }
             throw 'A failed local check was ignored'
         } catch {
             if($_.Exception.Message -cne 'fixture local check failed' -or $pending.IsCompleted){throw}
         }
     } finally {
         $null=$gate.Set()
         $worker.Dispose()
         $gate.Dispose()
     }
 }
 $out.Add('Local monitoring ran during a pending external probe and rejected a local fault without waiting for the probe')
 Initialize-GuardPipe
 $pipeName='ClaudeGuard-PipeTest-'+[guid]::NewGuid().ToString('N')
 $server=[IO.Pipes.NamedPipeServerStream]::new($pipeName,'InOut',1,'Byte','Asynchronous')
 $client=[IO.Pipes.NamedPipeClientStream]::new('.',$pipeName,'InOut','Asynchronous')
 try {
     $waiting=$server.BeginWaitForConnection($null,$null)
     $client.Connect(1000)
     if(!$waiting.AsyncWaitHandle.WaitOne(1000)){throw 'Local handshake pipe failed'}
     $server.EndWaitForConnection($waiting)
     [uint32]$serverPid=0
     [uint32]$clientPid=0
     if(![GuardPipeIdentity]::GetNamedPipeClientProcessId($server.SafePipeHandle,[ref]$clientPid) -or
        ![GuardPipeIdentity]::GetNamedPipeServerProcessId($client.SafePipeHandle,[ref]$serverPid) -or
        $serverPid -ne $PID -or $clientPid -ne $PID){throw 'Named pipe process identity was not verified'}
 } finally { $client.Dispose(); $server.Dispose() }

 $script:FixtureLaunchCalls=0
 $rejected=$false
 try {
     $null=Start-GuardApplication ([IO.StringReader]::new("STATUS: checking ASN`nDENIED: fixture preflight failed")) ([IO.StringWriter]::new()) {
         $script:FixtureLaunchCalls++
         throw 'The process must not be started'
     }
 } catch {
     if($_.Exception.Message -notlike 'Strict startup denied:*'){throw}
     $rejected=$true
 }
 if(!$rejected -or $script:FixtureLaunchCalls){throw 'Denied broker handshake invoked the launch callback'}
 $out.Add('Broker handshake denied startup before READY; Windows pipe peers were verified')

 $endedApp=[pscustomobject]@{HasExited=$true;ExitCode=0}
 $endedBroker=[pscustomobject]@{HasExited=$true;ExitCode=1}
 $endedBroker | Add-Member ScriptMethod WaitForExit { $true }
 try {
     Wait-GuardApplication $endedApp $endedBroker ([IO.StringReader]::new('DENIED: fixture runtime ASN failure'))
     throw 'Missing broker failure'
 } catch {
     if($_.Exception.Message -notlike '*fixture runtime ASN failure'){throw}
 }
 $endedBroker.ExitCode=0
 $output=Wait-GuardApplication $endedApp $endedBroker ([IO.StringReader]::new('')) 6>&1
 if([string]$output -notlike '*0*'){throw 'Missing normal exit code'}
 $out.Add('Controller surfaced the runtime denial reason and reported a normal app exit')

 Add-Type -OutputAssembly $old -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
public class Fixture {
 public static void Main(string[] args) {
  if(args.Length==1 && (args[0]=="hold" || args[0]=="late")) {
   System.Threading.Thread.Sleep(args[0]=="hold" ? 30000 : 450);
   return;
  }
  var ip=IPAddress.Parse(args[0]);
  if(!IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Parse("192.0.2.1"))) throw new ArgumentException();
  using(var client=new TcpClient(ip.AddressFamily)) {
   try {
    if(!client.ConnectAsync(ip,int.Parse(args[1])).Wait(1500)) {Console.WriteLine("timeout");return;}
    client.GetStream().WriteByte(42);Console.WriteLine("connected");
   } catch(Exception e) {
    var sock=e.GetBaseException() as SocketException;
    Console.WriteLine(sock==null?e.GetBaseException().Message:sock.SocketErrorCode.ToString());
   }
  }
 }
}
'@
 Copy-Item -LiteralPath $old -Destination $new
 Copy-Item -LiteralPath $old -Destination $extra
 foreach($ip in $ips){$listener=[Net.Sockets.TcpListener]::new($ip,0);$listener.Start();$listeners+=$listener}

 $ack=[IO.StringWriter]::new()
 $portText=[string]$listeners[0].LocalEndpoint.Port
 $process=Start-GuardApplication ([IO.StringReader]::new("STATUS: checking ASN`nSTATUS: ASN passed`nREADY")) $ack {
     $script:FixtureLaunchCalls++
     Start-Process -FilePath $extra -ArgumentList '127.0.0.1',$portText -WindowStyle Hidden -PassThru
 }
 try {
     if(!$process.WaitForExit(3000) -or $process.ExitCode -ne 0 -or $ack.ToString().Trim() -ne [string]$process.Id -or $script:FixtureLaunchCalls -ne 1){
         throw 'Ready broker handshake did not acknowledge the launched fixture'
     }
     if(!$listeners[0].Pending()){throw 'Launched fixture did not open its local test connection'}
     $peer=$listeners[0].AcceptTcpClient()
     try {$peer.ReceiveTimeout=1500;if($peer.GetStream().ReadByte() -ne 42){throw 'No fixture payload after READY'}}
     finally {$peer.Dispose()}
 } finally {
     if(!$process.HasExited){$process.Kill();$process.WaitForExit()}
     $process.Dispose()
     $ack.Dispose()
 }
 $out.Add('READY launched exactly one fixture and returned its actual PID')


 $strictModule=Import-Module (Join-Path $skill 'ClaudeGuardStrict.psm1') -Force -PassThru
 & $strictModule {
     $ip=[Net.IPAddress]::Parse('192.0.2.17')
     $query='17.2.0.192.origin.asn.cymru.com'
     $time=[DateTimeOffset]::UtcNow
     $ripe=@{status='ok';status_code=200;data=@{timestamp=$time.ToString('o');bgp_state=@(
         @{target_prefix='192.0.0.0/8';path=@(123,4444)},
         @{target_prefix='192.0.2.0/24';path=@(123,5650)},
         @{target_prefix='203.0.113.0/24';path=@(123,5555)}
     )}}
     $route=@{prefix='192.0.2.0/24';origin_asn=5650;reporting_peers=@(@{collector='peer-a'},@{collector='peer-b'})}
     $recent=@{dataTypes=@{updates=@{latestDumpTime=$time.ToUnixTimeSeconds()}}}
     $metadata=@{type='meta';data=@{collectors=@{'peer-a'=$recent;'peer-b'=$recent}}}
     $replies=@{
         'Team Cymru'=@{Body=@('{"Status":2,"Comment":"EDE(22)"}')}
         RIPEstat=@{Body=($ripe | ConvertTo-Json -Depth 8 -Compress)}
         RouteViews=@{Body=($route | ConvertTo-Json -Depth 8 -Compress)}
         'RouteViews metadata'=@{Body=($metadata | ConvertTo-Json -Depth 8 -Compress)}
     }
     if((Resolve-StrictAsn $replies $ip $query 'fixture').ASN -ne 'AS5650'){
         throw 'The two independent BGP feeds did not confirm ASN after Team Cymru SERVFAIL'
     }
     $route.origin_asn=64496
     $replies.RouteViews.Body=($route | ConvertTo-Json -Depth 8 -Compress)
     $replies['Team Cymru'].Body='{"Status":0,"Answer":[{"name":"17.2.0.192.origin.asn.cymru.com.","type":16,"data":"5650 | 192.0.2.0/24"}]}'
     try { $null=Resolve-StrictAsn $replies $ip $query 'fixture'; throw 'Conflicting origin was accepted' }
     catch { if($_.Exception.Message -notlike 'Conflicting BGP origin ASN evidence.*'){throw} }
     $replies.RouteViews=@{Error='fixture timeout'}
     $ripe.data.timestamp=$time.AddHours(-5).ToString('o')
     $replies.RIPEstat.Body=($ripe | ConvertTo-Json -Depth 8 -Compress)
     $single=Resolve-StrictAsn $replies $ip $query 'fixture'
     if($single.ASN -ne 'AS5650' -or $single.Sources.RIPEstat -eq 'AS5650'){
         throw 'A single valid origin was rejected or stale evidence was counted'
     }
     $replies['Team Cymru'].Body='{"Status":2,"Comment":"EDE(22)"}'
     try { $null=Resolve-StrictAsn $replies $ip $query 'fixture'; throw 'No valid origin was accepted' }
     catch { if($_.Exception.Message -notlike 'Insufficient independent ASN evidence.*'){throw} }
     $replies.RouteViews=@{Body=($route | ConvertTo-Json -Depth 8 -Compress)}
     $wrong=Resolve-StrictAsn $replies $ip $query 'fixture'
     try { Assert-TrustedEvidence @{ASN='AS5650'} @{ASN=$wrong.ASN}; throw 'A single wrong origin matched the baseline' }
     catch { if($_.Exception.Message -cne 'Trusted network evidence changed: ASN.'){throw} }
 }
 $out.Add('ASN accepted one valid origin and rejected conflicting, missing, and baseline-mismatching evidence')
 & $strictModule {
     $requests=[Collections.Generic.List[object]]::new()
     $replies=[Collections.Generic.Queue[object]]::new()
     function Invoke-ExitProbeFixture {
         $requests.Add(@($args))
         $reply=$replies.Dequeue()
         Start-Sleep -Milliseconds $reply.Delay
         Set-Variable -Name LASTEXITCODE -Value $reply.Code -Scope 1
         $reply.Lines
     }
     $interrupted=@{Code=56;Delay=100;Lines=@('peer=127.0.0.1:27897 status=000','probe-details: CONNECT=200 curl-error=server closed abruptly')}
     $schannelDetails='probe-details: CONNECT=200 local-TCP=0.000560s TLS=0.000000s total=5.030859s curl-error=schannel: failed to receive handshake, SSL/TLS connection failed'
     $clearedPeer=@{Code=35;Delay=100;Lines=@('peer=:-1 status=000',$schannelDetails)}
     $success=@{Code=0;Delay=0;Lines=@('ip=192.0.2.17','loc=US','peer=127.0.0.1:27897 status=200','probe-details: CONNECT=200 total=0.1s')}
     $certificate=@{Code=60;Delay=0;Lines=$interrupted.Lines}
     $wrongPeer=@{Code=56;Delay=0;Lines=@('peer=127.0.0.1:17897 status=000','probe-details: CONNECT=200')}
     $wrongSchannelPeer=@{Code=35;Delay=0;Lines=@('peer=127.0.0.1:17897 status=000',$schannelDetails)}
     $noTunnel=@{Code=35;Delay=0;Lines=@('peer=:-1 status=000',($schannelDetails -replace 'CONNECT=200','CONNECT=407'))}
     $unverifiedRetry=@{Code=0;Delay=0;Lines=@('peer=:-1 status=200','probe-details: CONNECT=200 total=0.1s')}
     $httpError=@{Code=0;Delay=0;Lines=@('peer=127.0.0.1:27897 status=503','probe-details: CONNECT=200')}
     $tooSlow=@{Code=28;Delay=1050;Lines=$interrupted.Lines}
     $probe=@{ProbePath='Invoke-ExitProbeFixture';Url='https://one.one.one.one/cdn-cgi/trace';Headers=@();ProxyPort=27897;TimeoutSeconds=10;Check='exit-IP/country';RetryTransient=$true}
     foreach($failure in $interrupted,$clearedPeer){
         $requests.Clear()
         $replies.Enqueue($failure)
         $replies.Enqueue($success)
         $verified=Invoke-StrictProxyHttps @probe
         $limit=[double]::Parse($requests[1][4],[Globalization.CultureInfo]::InvariantCulture)
         if($requests.Count -ne 2 -or $limit -le 0 -or $limit -ge 10 -or $verified.RetryDetails.Count -ne 2 -or
            $verified.Body -cnotcontains 'ip=192.0.2.17'){
             throw 'Exit probe did not recover with one retry within the original budget'
         }
         foreach($request in $requests){
             if($request -cnotcontains 'http://127.0.0.1:27897' -or $request[-1] -cne $probe.Url){
                 throw 'Exit probe changed the pinned proxy or target'
             }
         }
     }
     foreach($case in @(
         @{Replies=@($interrupted,$interrupted);Timeout=10;Expected='First attempt:*Retry:*'},
         @{Replies=@($clearedPeer,$unverifiedRetry);Timeout=10;Expected='Unexpected proxy peer in exit-IP/country. retry=PeerOrStatusMismatch'},
         @{Replies=@($tooSlow);Timeout=1;Expected='Proxy HTTPS*curl exit 28*'},
         @{Replies=@($certificate);Timeout=10;Expected='Proxy HTTPS*curl exit 60*'},
         @{Replies=@($wrongPeer);Timeout=10;Expected='Unexpected proxy peer in exit-IP/country. retry=PeerOrStatusMismatch'},
         @{Replies=@($wrongSchannelPeer);Timeout=10;Expected='Unexpected proxy peer in exit-IP/country. retry=PeerOrStatusMismatch'},
         @{Replies=@($noTunnel);Timeout=10;Expected='Proxy HTTPS*curl exit 35*'},
         @{Replies=@($httpError);Timeout=10;Expected='Proxy HTTPS*curl exit 0*'}
     )){
         $requests.Clear()
         $probe.TimeoutSeconds=$case.Timeout
         foreach($reply in $case.Replies){$replies.Enqueue($reply)}
         try { $null=Invoke-StrictProxyHttps @probe; throw 'An invalid exit probe was accepted' }
         catch { if($_.Exception.Message -notlike $case.Expected){throw} }
         if($requests.Count -ne $case.Replies.Count){throw 'Unexpected number of exit probe attempts'}
     }
 }
 $out.Add('Exit probe retried only eligible transport failures through the same proxy within the shared deadline')
 . (Join-Path $skill 'ClaudeGuardEvidence.ps1')
 $auditState=Join-Path $dir 'Audit'
 $auditFolder=Join-Path $auditState 'Evidence'
 [IO.Directory]::CreateDirectory($auditFolder) | Out-Null
 try {
     $connectionAudit=New-GuardProxyAudit
     $trace=Start-GuardProcessAudit $auditState 'fixture'
     if(!$trace){throw 'Process audit fixture could not start'}
     try {
         $startInfo=[Diagnostics.ProcessStartInfo]::new("$env:SystemRoot\System32\cmd.exe",'/d /c echo [TCP] 127.0.0.1:51300 --^> example.test:443 using strict-04 & echo [TCP] dial strict-04 127.0.0.1:51301 --^> other.test:443 error: fixture-secret')
         $startInfo.UseShellExecute=$false
         $startInfo.RedirectStandardOutput=$true
         $startInfo.RedirectStandardError=$true
         $fixtureProcess=[Diagnostics.Process]::Start($startInfo)
         try {
             $connectionAudit.Attach($fixtureProcess)
             $fixtureProcess.WaitForExit()
         } finally { $fixtureProcess.Dispose() }
         $child=Start-Process -FilePath $extra -ArgumentList '127.0.0.1','1' -WindowStyle Hidden -PassThru -Wait
         $child.Dispose()
     } finally { Save-GuardProcessAudit $auditState 'fixture' $trace (Split-Path -Leaf $dir) $null }
     Save-GuardProxyAudit $auditState 'fixture' $connectionAudit
     $auditLog=Join-Path $auditFolder 'session-evidence.jsonl'
     $records=Get-Content -LiteralPath $auditLog | ForEach-Object {$_|ConvertFrom-Json}
     $routes=@($records|Where-Object Type -eq 'ProxyRoute')
     $summary=$records|Where-Object Type -eq 'ProcessAuditSummary'
     if($routes.Count -ne 2 -or 'example.test:443' -notin $routes.Data.Target -or
         'DialFailed' -notin $routes.Data.Result -or (Select-String -LiteralPath $auditLog -SimpleMatch 'fixture-secret' -Quiet)){
         throw 'Proxy audit did not preserve only the expected connection metadata'
     }
     if(!$summary -or $summary.Data.Starts -lt 1 -or $summary.Data.Stops -lt 1 -or
         @($summary.Data.WithoutObservedExit).Count){
         throw ('Windows process trace missed fixture lifecycle: ' + (($records|Where-Object Type -eq 'ProcessAuditGap'|ForEach-Object {$_.Data.Error}) -join '; '))
     }
     $out.Add('Connection metadata excluded raw errors and the Windows trace recorded a real process start and exit')
     # Keep one instance alive across trace stop. Another exits during the extra observation.
     $trace=Start-GuardProcessAudit $auditState 'boundary'
     if(!$trace){throw 'Could not start process boundary trace'}
     $held=$late=$null
     try {
         try {
             $held=Start-Process -FilePath $extra -ArgumentList 'hold' -WindowStyle Hidden -PassThru
             $late=Start-Process -FilePath $extra -ArgumentList 'late' -WindowStyle Hidden -PassThru
         } finally {
             Save-GuardProcessAudit $auditState 'boundary' $trace (Split-Path -Leaf $dir) $null -AfterRelease
         }
         $records=@(Get-Content -LiteralPath $auditLog -Encoding UTF8 | ConvertFrom-Json | Where-Object Session -eq 'boundary')
         $result=($records | Where-Object Type -eq ProcessAuditSummary).Data
         $finding=@($records | Where-Object { $_.Type -eq 'ProcessBoundary' -and $_.Data.PID -eq $held.Id })
         $lateExit=@($records | Where-Object { $_.Type -eq 'ProcessExited' -and $_.Data.PID -eq $late.Id })
         if($held.HasExited -or !$late.HasExited -or $lateExit.Count -ne 1 -or !$result.LateExits -or
            $result.SnapshotError -or $finding.Count -ne 1 -or $finding[0].Data.Reason -ne 'Alive' -or
            $finding[0].Data.Name -ne 'Extra.exe' -or $held.Id -notin $result.WithoutObservedExit -or
            $late.Id -in $result.WithoutObservedExit -or !($records | Where-Object Type -eq ProcessAuditGap)){
             throw "Process boundary mismatch: held=$($finding.Data.Reason) late=$($result.LateExits) error=$($result.SnapshotError) unresolved=$($result.Unresolved)"
         }
         $out.Add("PASS real ETW: late exit paired, live PID and native image verified, incomplete status retained, observation $($result.ObservationMs) ms")
     } finally {
         foreach($fixtureChild in $held,$late){
             if($fixtureChild){
                 try { if(!$fixtureChild.HasExited){$fixtureChild.Kill();$fixtureChild.WaitForExit()} }
                 finally { $fixtureChild.Dispose() }
             }
         }
     }
 } finally {
     foreach($auditFile in (Get-ChildItem -LiteralPath $auditFolder -File)){ [IO.File]::Delete($auditFile.FullName) }
     [IO.Directory]::Delete($auditFolder)
     [IO.Directory]::Delete($auditState)
 }
 [ClaudeGuardWfpPaths]::Replace($policy,[string[]]@(),[string[]]@($new))
 Expect $new AccessDenied
 Expect $extra connected
 $previewListeners=@()
 try {
     foreach($allowedPort in 8001,27897){
         $server=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$allowedPort)
         $previewListeners+=$server
         $server.Start()
     }
     if((& $new '127.0.0.1' '8001') -ne 'AccessDenied'){throw 'Preview opened before the lease'}
     $desktopLease=[ClaudeGuardWfpPaths]::OpenClaudeDesktopLease($policy,[string[]]@($new))
     try {
         if ((& $new '127.0.0.1' '8001') -ne 'AccessDenied') {throw 'Unexpected preview permit'}
         foreach($server in $previewListeners){
             if ($server.LocalEndpoint.Port -eq 8001) {continue}
             if((& $new '127.0.0.1' ([string]$server.LocalEndpoint.Port)) -ne 'connected' -or !$server.Pending()){
                 throw "Desktop lease did not open port $($server.LocalEndpoint.Port)"
             }
             $peer=$server.AcceptTcpClient()
             try{$peer.ReceiveTimeout=1500;if($peer.GetStream().ReadByte() -ne 42){throw 'Test byte missing'}}finally{$peer.Dispose()}
         }
         Expect $new AccessDenied
         foreach($destination in '::1','127.0.0.2','192.0.2.1'){
             if((& $new $destination '8001') -ne 'AccessDenied'){throw "Desktop lease permitted $destination on port 8001"}
         }
         if((& $new '192.0.2.1' '443') -ne 'AccessDenied'){throw 'Desktop lease permitted direct HTTPS'}
     } finally {$desktopLease.Dispose()}
     if((& $new '127.0.0.1' '8001') -ne 'AccessDenied'){throw 'Preview remained open after the lease closed'}
 } finally {foreach($server in $previewListeners){$server.Stop()}}
 $out.Add('Desktop lease opened only the strict IPv4 loopback port and denied direct IPv4, IPv6 and unrelated loopback connections')
 $port=[UInt16]$listeners[0].LocalEndpoint.Port
 if($port -eq 17897){throw 'Unexpected production port'}
 $method=[ClaudeGuardWfpPaths].GetMethod('OpenProxyLease',[Reflection.BindingFlags]'NonPublic,Static',$null,[type[]]@([guid],[string[]],[UInt16]),$null)
 $sample={
  @{
      ProxyPublicIPv4='192.0.2.17';HostIPv6State='Disabled';ProxyIPv6State='Unavailable';ProxyPublicIPv6='';
      ASN='AS5650';Country='US';ClashMode='global';ClashNode=('Fixture '+[char]0x5BB6);ProxyEndpoint='127.0.0.1:17897';
      DnsRoute='Fixture';DnsVerified=$true;ProxyVerified=$true;MihomoConfigHash=('A'*64)
  }
 }
 $acquire={ $method.Invoke($null,[object[]]@($policy,[string[]]@($new),$port)) }
 $open={
     for($index=0;$index -lt 2;$index++){
         $expected=if($index -eq 0){'connected'}else{'AccessDenied'}
         $got=& $new ($ips[$index].ToString()) ([string]$listeners[$index].LocalEndpoint.Port)
         if($got -ne $expected){throw "Unexpected opening result $got for IP family $index"}
         if($index -eq 0){
             if(!$listeners[0].Pending()){throw 'No normal connection during lease'}
             $peer=$listeners[0].AcceptTcpClient()
             try{$peer.ReceiveTimeout=1500;if($peer.GetStream().ReadByte() -ne 42){throw 'No normal data during lease'}}finally{$peer.Dispose()}
         }elseif($listeners[1].Pending()){throw 'Unexpected IPv6 connection during lease'}
     }
 }
 $stopMarker=Join-Path $dir 'stop-called.txt'
 $stop={
     Expect $new AccessDenied
     Set-Content -LiteralPath $stopMarker -Value 'Network block was already active'
 }
 $options=@{
     StateDirectory=$dir; AcquireProxyLease=$acquire; StartClaude=$open; StopClaude=$stop
 }
 Confirm-ClaudeGuardStrictState -StateDirectory $dir -Observe $sample -AcceptNewBaseline
 Invoke-ClaudeGuardStrictSession @options -Observe $sample -TestRunning {$false}
 Expect $new AccessDenied
 $out.Add('Normal verified session opened only the IPv4 fixture endpoint and returned to network block on exit')
 $script:readings=0
 $trigger={
     $script:readings++
     $observed=& $sample
     if($script:readings -gt 1){$observed.ProxyPublicIPv4='192.0.2.18'}
     $observed
 }
 $mismatch=$false
 try {Invoke-ClaudeGuardStrictSession @options -Observe $trigger -TestRunning {$true}}
 catch {if($_.Exception.Message -notlike '*ProxyPublicIPv4*'){throw}; $mismatch=$true}
 if(!$mismatch -or !(Test-Path -LiteralPath $stopMarker)){throw 'Proxy drift did not revoke before stop'}
 Expect $new AccessDenied
 $locked=$false
 try {Invoke-ClaudeGuardStrictSession @options -Observe $sample -TestRunning {$false}}
 catch {if($_.Exception.Message -notlike '*manual confirmation*'){throw}; $locked=$true}
 if(!$locked){throw 'Healthy network reopened the lease without approval'}
 Expect $new AccessDenied
 Confirm-ClaudeGuardStrictState -StateDirectory $dir -Observe $sample
 Invoke-ClaudeGuardStrictSession @options -Observe $sample -TestRunning {$false}
 Expect $new AccessDenied
 Expect $extra connected
 $out.Add('Simulated drift caused real WFP rejection before stop callback; healthy network did not unlock; explicit approval restored guarded startup')


 $changedConfig=$false
 try {
     Invoke-ClaudeGuardStrictSession @options -Observe {
         $observed=& $sample
         $observed.MihomoConfigHash='B'*64
         $observed
     } -TestRunning {$false}
 } catch {
     if($_.Exception.Message -notlike '*MihomoConfigHash*'){throw}
     $changedConfig=$true
 }
 if(!$changedConfig){throw 'Changed Mihomo configuration did not deny startup'}
 Expect $new AccessDenied
 Confirm-ClaudeGuardStrictState -StateDirectory $dir -Observe $sample
 $out.Add('Changed Mihomo fingerprint denied startup while WFP remained enabled')
 $dnsDenied=$false
 try {
     Invoke-ClaudeGuardStrictSession @options -Observe {
         $observed=& $sample
         $observed.DnsVerified=$false
         $observed
     } -TestRunning {$false}
 } catch {
     if($_.Exception.Message -notlike '*DNS route is unverified*'){throw}
     $dnsDenied=$true
 }
 if(!$dnsDenied){throw 'Unverified DNS did not deny startup'}
 Expect $new AccessDenied
 $out.Add('Missing DNS evidence denied startup while the real WFP block stayed enabled')
 $out.Add('RESULT: PASS')
}catch{$out.Add("RESULT: ERROR $($_.Exception.ToString())");$failed=$true}
finally{
 try{
  if($loaded){[ClaudeGuardWfpPaths]::Replace($policy,$files,[string[]]@())}
  if($listeners.Count -eq 2){foreach($file in $files){Expect $file connected};$out.Add('Cleanup: all fixture paths restored on both IP families')}
 }catch{$out.Add("CLEANUP ERROR $($_.Exception.ToString())");$failed=$true}
 foreach($listener in $listeners){$listener.Stop()}
 foreach($file in $files){if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file}}
 foreach($name in 'strict-state.json','strict-events.jsonl','strict-session.lock','stop-called.txt','GuardDnsProcessFixture.exe'){$file=Join-Path $dir $name;if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file}}
 if(Test-Path -LiteralPath $dir){Remove-Item -LiteralPath $dir}
 $out
}
if($failed){exit 1}
