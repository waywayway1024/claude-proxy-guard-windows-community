param([string]$ChildRoot)
$ErrorActionPreference='Stop'
$skill=(Resolve-Path "$PSScriptRoot\..\skill").Path
. "$skill\Start-ClaudeGuardStrictBroker.ps1"
. "$skill\ClaudeGuardEvidence.ps1"
Import-Module "$skill\ClaudeGuardStrict.psm1" -Force
$sample = @{
    ProxyPublicIPv4 = '192.0.2.11'; ProxyPublicIPv6 = ''; HostIPv6State = 'Disabled'; ProxyIPv6State = 'Disabled'
    ASN = 'AS64500'; Country = 'US'; ClashMode = 'isolated'; ClashNode = 'fixture'; ProxyEndpoint = '127.0.0.1:27897'
    DnsRoute = 'fixture'; DnsVerified = $true; ProxyVerified = $true; MihomoConfigHash = 'A' * 64
}



# Load only the orchestration function, never execute the elevated entry point.
Import-Module "$skill\ClaudeGuardIsolated04.psm1" -Force
$ast=[Management.Automation.Language.Parser]::ParseFile("$skill\Unlock-ClaudeGuardStrict.ps1",[ref]$null,[ref]$null)
$fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-GuardUnlockProbe'},$false)
. ([scriptblock]::Create($fn.Extent.Text))
function Assert-Exclusive {
    try{$other=[IO.File]::Open($lockPath,'Open','ReadWrite','None');$other.Dispose();throw 'lock lost'}
    catch [IO.IOException]{$cap.Locks++}
}
function Get-Process {
    param($Name,$ErrorAction)
    if(!$Name){
        Assert-Exclusive
        if($mode -eq 'Interrupt' -and $ChildRoot){[Environment]::Exit(74)}
        if($mode -eq 'Busy'){[pscustomobject]@{ProcessName='ProbeCurl'}}
        if($mode -eq 'Enumeration'){throw 'idle-check-fault'}
    }
}
$start={
    Assert-Exclusive
    $cap.Start++
    $lease=[pscustomobject]@{Cap=$cap;Mode=$mode}
    $lease|Add-Member ScriptMethod Dispose {
        $this.Cap.Closed++
        if($this.Mode -match 'Lease|Combined'){throw 'lease-fault'}
    }
    $proc=[pscustomobject]@{HasExited=$false;Cap=$cap;Mode=$mode}
    $proc|Add-Member ScriptMethod Kill {
        $this.Cap.Kill++
        if($this.Mode -match 'Kill|Combined'){throw 'kill-fault'}
        $this.HasExited=$true
    }
    $proc|Add-Member ScriptMethod WaitForExit {
        $this.Cap.Wait++
        if($this.Mode -eq 'Wait'){throw 'wait-fault'}
        return $true
    }
    $proc|Add-Member ScriptMethod Dispose {$this.Cap.Disposed++}
    [IO.File]::WriteAllText($config,'fixture')
    if($mode -in 'Config','Combined'){$cap.Block=[IO.File]::OpenRead($config)}
    @{Lease=$lease;Process=$proc;ConfigPath=$config}
}
$check={
    param($session)
    Assert-Exclusive
    if($mode -in 'Combined','Primary'){throw 'verify-fault'}
    if($mode -eq 'State'){$cap.Block=[IO.File]::OpenRead($statePath)}
    if($mode -eq 'Event'){$cap.Block=[IO.File]::OpenRead($events)}
    $probe=$sample.Clone()
    if($mode -eq 'Drift'){$probe.Country='CA'}
    if($mode -like 'Migration*'){
        $probe.ProxyPublicIPv4=$probe.SecondaryIPv4='192.0.2.12'
        $probe.AsnSources=@{RIPEstat=$probe.ASN;RouteViews=$probe.ASN}
    }
    $probe
}
$cases='Clean','MarkerSuccess','Drift','Lease','MarkerLease','Kill','Wait','Config','Primary','Combined','Busy','Enumeration','State','Event','Interrupt','MigrationDry','MigrationLease','MigrationApply'
if($ChildRoot){
    if([IO.Path]::GetDirectoryName($ChildRoot).TrimEnd('\') -ine [IO.Path]::GetTempPath().TrimEnd('\') -or [IO.Path]::GetFileName($ChildRoot) -notmatch '^GuardB04-[0-9a-f]{32}$'){throw 'fixture only'}
    $cases=@('Interrupt')
}
foreach($mode in $cases){
    $dir=if($ChildRoot){$ChildRoot}else{Join-Path ([IO.Path]::GetTempPath()) ('GuardB04-'+[guid]::NewGuid().ToString('N'))}
    $lockPath="$dir\strict-session.lock"
    $statePath="$dir\strict-state.json"
    $events="$dir\strict-events.jsonl"
    $config="$dir\session.json"
    $cap=@{Start=0;Locks=0;Closed=0;Disposed=0;Kill=0;Wait=0}
    $handle=$null
    $errorText=''
    if(!$ChildRoot){$null=[IO.Directory]::CreateDirectory($dir)}
    try{
        if(!$ChildRoot){
            Confirm-ClaudeGuardStrictState $dir {$sample} -AcceptNewBaseline
            if($mode -notlike 'Marker*'){
                & (Get-Module ClaudeGuardStrict) {param($d) $record=Read-StrictState $d;Write-StrictState $d LOCKDOWN $record.Baseline} $dir
            }else{[IO.File]::WriteAllBytes($lockPath,[byte[]]@(0))}
        }
        if($mode -eq 'Interrupt' -and !$ChildRoot){
            & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -File $PSCommandPath -ChildRoot $dir
            if($LASTEXITCODE -ne 74 -or (Test-Path $config)){throw 'missing post-cleanup interruption'}
        }else{
            try{
                if($mode -like 'Migration*'){
                    $migration=Confirm-GuardIPv4Migration $dir $sample.ProxyPublicIPv4 '192.0.2.12' -Apply:($mode -ne 'MigrationDry') -Observe {
                        Invoke-GuardUnlockProbe -Migration -StartProxy $start -CheckRoute $check
                    }
                }else{
                    $handle=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
                    $resolved=Resolve-GuardInterruptedSession $dir $dir -SessionLock $handle
                    if($resolved.Status -ne 'LOCKDOWN'){throw 'not locked'}
                    Invoke-GuardUnlockProbe -StateDirectory $dir -SessionLock $handle -StartProxy $start -CheckRoute $check
                }
            }catch{$errorText=$_.Exception.Message}
            finally{if($cap.Block){$cap.Block.Dispose()}}
            if($handle){
                if(!$handle.CanWrite){throw 'lock released by borrower'}
                Assert-Exclusive
                $handle.Dispose()
            }
            if($cap.Start -ne 1 -or $cap.Closed -ne 1 -or $cap.Kill -ne 1 -or $cap.Disposed -ne 1 -or $cap.Locks -lt 2){throw "$mode lifecycle $errorText"}
            $expected=@{Drift='Trusted network evidence';Lease='lease-fault';MarkerLease='lease-fault';Kill='kill-fault';Wait='wait-fault';Config='Delete';Primary='verify-fault';Combined='verify-fault.*lease-fault.*kill-fault.*Delete';Busy='no longer idle';Enumeration='idle-check-fault';State='Replace';Event='Open';MigrationLease='lease-fault'}
            if($expected[$mode]){if($errorText -notmatch $expected[$mode]){throw "$mode missing fault $errorText"}}
            elseif($errorText){throw "$mode unexpected $errorText"}
        }
        $ready=$mode -in 'Clean','MarkerSuccess','MigrationApply'
        $record=Get-GuardStartupState $dir
        $want=if($ready){'Ready'}else{'LOCKDOWN'}
        if($record.Status -cne $want){throw "$mode wrong state"}
        $success=@(Get-Content $events|ForEach-Object {$_|ConvertFrom-Json}|Where-Object Type -eq 'ManuallyUnlocked')
        $verified=@(Get-Content $events|ForEach-Object {$_|ConvertFrom-Json}|Where-Object Type -eq 'ManualUnlockVerified')
        if($verified.Count -ne $success.Count){throw "$mode verification record mismatch"}
        if($success.Count -ne [int]($mode -in 'Clean','MarkerSuccess')){throw "$mode false success event"}
        if($mode -eq 'MarkerLease' -and (Get-Item $lockPath).Length -ne 1){throw 'marker cleared'}
        $ip=if($mode -eq 'MigrationApply'){'192.0.2.12'}else{$sample.ProxyPublicIPv4}
        if($record.Baseline.ProxyPublicIPv4 -cne $ip){throw 'unexpected baseline'}
        "PASS B04 $mode state=$want unlockEvents=$($success.Count)"
    }finally{
        if($handle){$handle.Dispose()}
        if(!$ChildRoot){
            foreach($name in $lockPath,$statePath,$config,$events){[IO.File]::Delete($name)}
            foreach($file in [IO.Directory]::GetFiles($dir,'before-ipv4-*.json')){[IO.File]::Delete($file)}
            [IO.Directory]::Delete($dir)
        }
    }
}
