param([string]$ChildRoot,[switch]$Early)
$ErrorActionPreference='Stop'
$skill=(Resolve-Path "$PSScriptRoot\..\skill").Path
. "$skill\Start-ClaudeGuardStrictBroker.ps1"
. "$skill\ClaudeGuardEvidence.ps1"
Import-Module "$skill\ClaudeGuardStrict.psm1" -Force
function Get-Process {param($Name,$ErrorAction) if($script:live){return $true}}
$sample = @{
    ProxyPublicIPv4 = '192.0.2.11'; ProxyPublicIPv6 = ''; HostIPv6State = 'Disabled'; ProxyIPv6State = 'Disabled'
    ASN = 'AS64500'; Country = 'US'; ClashMode = 'isolated'; ClashNode = 'fixture'; ProxyEndpoint = '127.0.0.1:27897'
    DnsRoute = 'fixture'; DnsVerified = $true; ProxyVerified = $true; MihomoConfigHash = 'A' * 64
}


if($ChildRoot){
    if([IO.Path]::GetDirectoryName($ChildRoot).TrimEnd('\') -ine [IO.Path]::GetTempPath().TrimEnd('\') -or
       [IO.Path]::GetFileName($ChildRoot) -notmatch '^GuardB03-[0-9a-f]{32}$'){throw 'Unexpected child root'}
    $lock=[IO.File]::Open("$ChildRoot\strict-session.lock",'Open','ReadWrite','None')
    if($lock.Length){throw 'blocked'}
    $stream=[IO.File]::Open("$ChildRoot\Isolated04\session.json",'CreateNew','Write','None')
    try{$stream.WriteByte(123);$stream.Flush($true)}finally{$stream.Dispose()}
    if($Early){[Environment]::Exit(72)}
    Invoke-ClaudeGuardStrictSession -StateDirectory $ChildRoot -SessionLock $lock -Observe {
        [Environment]::Exit(73)
    } -AcquireProxyLease {throw 'grant reached'} -StartClaude {throw 'start reached'} -StopClaude {} -TestRunning {$false}
    throw 'unexpected completion'
}

function Assert-State($Expected){
    $record=Get-Content "$dir\strict-state.json" -Raw|ConvertFrom-Json
    if($record.Status -cne $Expected){throw "Expected $Expected got $($record.Status)"}
    foreach($key in $record.Baseline.PSObject.Properties.Name){
        if($sample[$key] -cne $record.Baseline.$key){throw 'Baseline changed'}
    }
}
function Assert-Denied([scriptblock]$Action,[string]$Pattern){
    try{& $Action}catch{if($_.Exception.Message -notmatch $Pattern){throw};return}
    throw "Missing rejection $Pattern"
}
foreach($case in 'Observe','Early','Manual','Busy','BadPath','WriteBlocked','Clean'){
    $dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardB03-'+[guid]::NewGuid().ToString('N'))
    $iso="$dir\Isolated04"
    $null=[IO.Directory]::CreateDirectory($iso)
    $file="$iso\session.json"
    $script:live=$false
    try{
        Confirm-ClaudeGuardStrictState $dir {$sample} -AcceptNewBaseline
        if($case -in 'Early','Observe'){
            $extra=if($case -eq 'Early'){'-Early'}
            $arguments=@('-NoProfile','-NonInteractive','-File',$PSCommandPath,'-ChildRoot',$dir)
            if($extra){$arguments+=$extra}
            & "$PSHOME\powershell.exe" @arguments
            $expected=if($case -eq 'Early'){72}else{73}
            if($LASTEXITCODE -ne $expected){throw "Child $case exit $LASTEXITCODE"}
            if($case -eq 'Observe'){Assert-State Monitoring}else{Assert-State Ready}
        }elseif($case -eq 'Clean'){
            if((Resolve-GuardInterruptedSession $dir $iso).Status -cne 'Ready'){throw 'Clean idle locked'}
            $seen=@{}
            Invoke-ClaudeGuardStrictSession -StateDirectory $dir -Observe {Assert-State Monitoring;$seen.Checked=$true;$sample} -AcquireProxyLease {
                if(!$seen.Checked){throw 'premature grant'}
                [IO.MemoryStream]::new()
            } -StartClaude {} -TestRunning {$false} -StopClaude {}
            Assert-State Ready
            'PASS Clean: idle preserved, Monitoring before Observe, grant only after check'
            continue
        }elseif($case -eq 'WriteBlocked'){
            $seen=@{}
            $block=[IO.File]::OpenRead("$dir\strict-state.json")
            try{
                Assert-Denied {Invoke-ClaudeGuardStrictSession -StateDirectory $dir -Observe {$seen.Checked=$true;$sample} -AcquireProxyLease {$seen.Granted=$true;[IO.MemoryStream]::new()} -StartClaude {} -TestRunning {$false} -StopClaude {}} 'Replace'
            }finally{$block.Dispose()}
            if($seen.Count -or (Get-Item "$dir\strict-session.lock").Length -ne 1 -or (Get-GuardStartupState $dir).Status -ne 'LOCKDOWN'){throw 'Write failure bypass'}
            'PASS WriteBlocked: marker, no probe or grant'
            continue
        }elseif($case -eq 'BadPath'){
            $null=[IO.Directory]::CreateDirectory($file)
            Assert-Denied {Resolve-GuardInterruptedSession $dir $iso} 'link or directory'
            Assert-State LOCKDOWN
            'PASS BadPath: directory never archived as config'
            continue
        }else{[IO.File]::WriteAllText($file,'untrusted fixture')}
        $hash=(Get-FileHash $file).Hash
        $handle=[IO.File]::Open("$dir\strict-session.lock",'Open','ReadWrite','None')
        try{
            try{Resolve-GuardInterruptedSession $dir $iso;throw 'Live owner bypassed'}catch{if($_.Exception.GetBaseException() -isnot [IO.IOException]){throw}}
            if($case -in 'Observe','Early'){
                if((Read-GuardOwnedState $dir $iso).Status -cne 'LOCKDOWN'){throw 'Startup accepted stale state'}
                Assert-State LOCKDOWN
                if(!(Test-Path $file)){throw 'Startup moved file'}
            }
        }finally{$handle.Dispose()}
        if($case -eq 'Busy'){
            $script:live=$true
            Assert-Denied {Resolve-GuardInterruptedSession $dir $iso} 'Close Claude'
            Assert-State LOCKDOWN
            if(!(Test-Path $file)){throw 'Moved active file'}
            $script:live=$false
        }
        foreach($n in 1,2){
            if((Resolve-GuardInterruptedSession $dir $iso).Status -cne 'LOCKDOWN'){throw 'Recovery skipped verification'}
            Assert-State LOCKDOWN
            $archives=@(Get-ChildItem $iso -Filter 'interrupted-*.json')
            if((Test-Path $file) -or $archives.Count -ne 1 -or (Get-FileHash $archives[0].FullName).Hash -ne $hash){throw 'Archive mismatch'}
        }
        $drift=$sample.Clone();$drift.ASN='AS64599'
        Assert-Denied {Confirm-ClaudeGuardStrictState $dir {$drift}} 'Trusted network evidence changed'
        Assert-State LOCKDOWN
        Confirm-ClaudeGuardStrictState $dir {$sample}
        Assert-State Ready
        "PASS $case locked, archived once, drift refused, original fixture verified"
    }finally{
        if([IO.Directory]::Exists($file)){[IO.Directory]::Delete($file)}
        foreach($name in 'strict-state.json','strict-session.lock','strict-events.jsonl','Isolated04\session.json'){[IO.File]::Delete("$dir\$name")}
        foreach($item in [IO.Directory]::GetFiles($iso,'interrupted-*.json')){[IO.File]::Delete($item)}
        [IO.Directory]::Delete($iso)
        [IO.Directory]::Delete($dir)
    }
}
