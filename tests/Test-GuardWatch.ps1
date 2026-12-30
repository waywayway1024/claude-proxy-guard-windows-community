param([string]$Source=(Join-Path $PSScriptRoot '..\skill'))
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$tempRoot=if($admin){$env:ProgramFiles}else{[IO.Path]::GetTempPath()}
$ErrorActionPreference='Stop'
$dir=Join-Path $tempRoot ('GuardWatch-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory("$dir\State")
[IO.File]::WriteAllBytes("$dir\State\strict-version.lock",[byte[]]@())
$enc=[Text.UTF8Encoding]::new($true)
$brokerFile='Start-ClaudeGuardStrictBroker.ps1'
$csFile='ClaudeGuardSupervisor.cs'
$watch=$null
$proxy=$null
try {
    $sourceText=[IO.File]::ReadAllText((Join-Path $Source $brokerFile))
    $from=$sourceText.IndexOf('        if ($Broker -or $Trial -or $PipeId')
    # Remove only the installation/admin check. Keep the runtime version gate and script identity check.
    $to=$sourceText.IndexOf('        $versionHandle=',$from)
    if($from -lt 0 -or $to -le $from){throw 'No supervisor entry'}
    [IO.File]::WriteAllText("$dir\$brokerFile",$sourceText.Remove($from,$to-$from),$enc)
    $cs=[IO.File]::ReadAllText("$Source\$csFile").Replace('Path.Combine(directory,@"Isolated04\MihomoStrict.exe")','Process.GetCurrentProcess().MainModule.FileName')
    if(!$admin){
        # Only the disposable memory-backed fixture can admit the non-admin test user.
        $cs=$cs.Replace('new SecurityIdentifier(sid,null), PipeAccessRights.ReadWrite','WindowsIdentity.GetCurrent().User, PipeAccessRights.ReadWrite')
    }
    [IO.File]::WriteAllText("$dir\$csFile",$cs,$enc)
    [IO.File]::WriteAllText("$dir\ClaudeGuardWfpPaths.cs",@"
public static class ClaudeGuardWfpPaths {
    public static System.IDisposable OpenClaudeDesktopLease(System.Guid policy, string[] paths) {
        if(paths.Length!=1 || paths[0]!="fixture.exe") throw new System.Exception();
        return new System.IO.MemoryStream();
    }
}
"@,$enc)
    [IO.File]::WriteAllText("$dir\ClaudeGuardMihomo.ps1",'',$enc)
    . "$dir\$brokerFile"
    Initialize-GuardSupervisor
    Import-Module "$Source\ClaudeGuardStrict.psm1" -Force
    . "$Source\ClaudeGuardEvidence.ps1"
    $sample=@{ ProxyPublicIPv4='192.0.2.10';HostIPv6State='Disabled'; ProxyIPv6State='Disabled'; ProxyPublicIPv6=''
        ASN='AS64501';Country='US';ClashMode='isolated';ClashNode='fixture';ProxyEndpoint='127.0.0.1:27897';DnsRoute='fixture';MihomoConfigHash='A'*64 }
    $programs=[string[]]@('fixture.exe')
    $expected=Get-GuardWatchDigest $sample $programs
    [IO.File]::WriteAllText("$dir\State\strict-state.json",(@{Version=1;Status='Monitoring';Baseline=$sample}|ConvertTo-Json -Depth 4),$enc)
    [IO.File]::WriteAllText("$dir\install-manifest.json",(@{ProgramPaths=$programs}|ConvertTo-Json),$enc)
    foreach($case in 'Normal','MidSample','Mismatch','Disconnect','AlreadyExited','ConsecutiveSlow','Late','Expired'){
        $proxy=Start-Process "$PSHOME\powershell.exe" -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 300' -WindowStyle Hidden -PassThru
        $watch=[GuardWatch.Client]::new("$dir\$brokerFile",$proxy)
        try {
            $watch.BeginSample()
            if($case -eq 'Disconnect'){
                # Simulate broker channel loss before the first accepted sample.
                $channel=$watch.GetType().GetField('pipe',[Reflection.BindingFlags]'Instance,NonPublic').GetValue($watch)
                $channel.Dispose()
                if (!$proxy.WaitForExit(3000)) { throw 'Unauthorised orphan proxy' }
            } elseif($case -eq 'AlreadyExited'){
                $proxy.Kill()
                if (!$proxy.WaitForExit(2500)) { throw 'Test proxy failed to exit' }
                $watchProcess=Get-Process -Id $watch.SupervisorId -ErrorAction SilentlyContinue
                if ($watchProcess) {
                    try {
                        if ($watchProcess.StartTime.ToUniversalTime().Ticks -eq $watch.SupervisorCreated -and !$watchProcess.WaitForExit(2500)) { throw 'Supervisor survived proxy exit' }
                    } finally { $watchProcess.Dispose() }
                }
            } elseif($case -eq 'Late'){
                Start-Sleep -Milliseconds 45100
                $denied=$false
                try {$watch.Accept($expected)} catch {$denied=$true}
                if(!$denied){throw 'Accepted stale sample before the 60 second lease expired'}
            } elseif($case -eq 'MidSample'){
                $watch.Accept($expected)
                $watch.BeginSample()
                $timer=[Diagnostics.Stopwatch]::StartNew()
                $watch.Dispose()
                if($timer.ElapsedMilliseconds -ge 2500){throw 'Delayed mid-sample revoke'}
            } elseif($case -eq 'ConsecutiveSlow'){
                $watch.Accept($expected)
                foreach($seconds in 29,39){
                    $watch.BeginSample()
                    Start-Sleep -Seconds $seconds
                    $watch.Accept($expected)
                    $watch.Check()
                }
            } elseif($case -eq 'Mismatch'){
                $denied=$false
                try {$watch.Accept('0'*64)} catch {$denied=$true}
                if(!$denied){throw 'Wrong baseline accepted'}
            } else {
                $watch.Accept($expected)
                $watch.BeginSample()
                $watch.Accept($expected)
                $watch.Check()
                if($case -eq 'Expired'){
                    if(!$proxy.WaitForExit(66000)){throw 'Lost supervision did not stop fixture'}
                    $denied=$false
                    try {$watch.Check()} catch {$denied=$true}
                    if(!$denied){throw 'Stale lease remained valid'}
                }
            }
        } finally {
            if ($case -in 'Expired','AlreadyExited','Disconnect','Mismatch','Late') {
                $baseline=$sample.Clone()
                $baseline.DnsVerified=$true
                $baseline.ProxyVerified=$true
                $capture=@{}
                $stats=New-GuardSummary '' 0
                $fixture="$dir\Session"
                $null=[IO.Directory]::CreateDirectory($fixture)
                Confirm-ClaudeGuardStrictState $fixture { $baseline } -AcceptNewBaseline
                try {
                    Invoke-ClaudeGuardStrictSession -StateDirectory $fixture -Observe {$baseline} -AcquireProxyLease {$watch} -StartClaude {} -TestRunning {throw 'synthetic proxy loss'} -StopClaude {} -StopForwarding {
                        param($mark)
                        $capture.Mark=$mark.LeaseReleasedUtc
                    } -RecordEvidence {
                        param($kind,$data)
                        if ($kind -eq 'Lockdown') {$capture.Result=$data}
                    }
                    throw 'Accepted failed supervisor'
                } catch {if ($_.Exception.Message -ne 'synthetic proxy loss') {throw}}
                if (!$watch.ReleaseConfirmedUtc -or $capture.Mark -ne $watch.ReleaseConfirmedUtc -or $capture.Result.Lease -ne 'Released') {throw "Missing cutoff $case"}
                Update-GuardSummary $stats Lockdown $capture.Result
                Update-GuardSummary $stats ProxyRoute @{ObservedUtc=$capture.Mark;Result='Forwarded';Chain='strict-04'}
                foreach ($dest in '127.0.0.1','192.0.2.123') {
                    Update-GuardSummary $stats WfpConnection @{EventId=5156;Time=$capture.Mark;Fields=@{
                        Application='\AnthropicPBC.Claude_fixture\app\Claude.exe';Direction='%%14593'
                        Protocol=6;DestAddress=$dest;DestPort=27897
                    }}
                }
                if ($stats.AfterLocal -ne 1 -or $stats.AfterExternal -ne 1 -or $stats.AfterForwarded -ne 1) {throw 'Post-release audit blind'}
            } elseif ($case -eq 'Normal') { $watch.CloseClean() }
            $watch.Dispose()
            if (!$watch.ReleaseConfirmedUtc) {throw "Missing supervisor release $case"}
            $watch=$null
        }
        if ($case -in 'Normal','MidSample','ConsecutiveSlow','Expired','Mismatch','Late' -and !$proxy.WaitForExit(2500)) { throw 'Proxy survived lease shutdown' }
        if (!$proxy.HasExited) { $proxy.Kill(); $proxy.WaitForExit() }
        $proxy.Dispose()
        $proxy=$null
        "PASS $case"
    }
} finally {
    if ($proxy) {if(!$proxy.HasExited){$proxy.Kill();$proxy.WaitForExit()};$proxy.Dispose()}
    if ([IO.Directory]::Exists("$dir\Session")) {
        foreach ($name in 'strict-state.json','strict-session.lock','strict-events.jsonl') {[IO.File]::Delete("$dir\Session\$name")}
        [IO.Directory]::Delete("$dir\Session")
    }
    foreach($name in $brokerFile,$csFile,'ClaudeGuardWfpPaths.cs','ClaudeGuardMihomo.ps1','install-manifest.json','State\strict-state.json','State\strict-version.lock'){[IO.File]::Delete((Join-Path $dir $name))}
    foreach($log in [IO.Directory]::GetFiles("$dir\State",'supervisor-*.log')){[IO.File]::Delete($log)}
    [IO.Directory]::Delete("$dir\State")
    [IO.Directory]::Delete($dir)
}
