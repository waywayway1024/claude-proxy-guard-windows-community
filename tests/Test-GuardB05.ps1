param([string]$ChildBox)
. "$PSScriptRoot\GuardB05Fixture.ps1"
. "$src\Guard-Update.ps1"
function Set-EventFault($mode){
    & (Get-Module ClaudeGuardStrict) {
        param($m)
        $script:scenario=$m
        if(!$script:oldEvent){$script:oldEvent=(Get-Command Write-StrictEvent).ScriptBlock}
        function script:Write-StrictEvent($Directory,$Type,$Baseline,$Observed,$Result){
            if($Type -eq 'ManuallyUnlocked'){
                if($script:scenario -eq 'Exit'){[Environment]::Exit(77)}
                if($script:scenario -like '*State*'){$script:held=[IO.File]::OpenRead("$Directory\strict-state.json")}
                if($script:scenario -ne 'None'){throw 'last-fault'}
            }
            & $script:oldEvent $Directory $Type $Baseline $Observed $Result
        }
        if(!$script:normal){$script:normal=(Get-Command Confirm-ClaudeGuardStrictState).ScriptBlock}
        $text=$script:normal.ToString()
        if($m -like '*Marker*'){
            $target='try { $lock.SetLength(1); $lock.Flush($true) } catch'
            if(!$text.Contains($target)){throw 'injection site'}
            $text=$text.Replace($target,"try { throw 'fallback-fault' } catch")
        }
        $script:probe=$ExecutionContext.InvokeCommand.NewScriptBlock($text)
    } $mode
    $script:injected=(Get-Module ClaudeGuardStrict).NewBoundScriptBlock((& (Get-Module ClaudeGuardStrict) {$script:probe}))
    Set-Item Function:script:Confirm-ClaudeGuardStrictState $script:injected
}
if($ChildBox){Set-Fixture $ChildBox;Set-EventFault Exit;Invoke-Recovery;throw 'missing exit'}
foreach($case in 'Combined','Exit','Half','State','Marker','MarkerState'){
    New-Fixture
    try{
        Set-Locked
        if($case -eq 'Combined'){
            try{Invoke-Recovery Combined;throw 'accepted'}catch{Assert-Test ($_.Exception.Message -match 'verify-fault.*lease-fault.*kill-fault.*Delete') 'primary + cleanup'}
            Assert-Test ((Read-Status) -eq 'LOCKDOWN' -and (Read-Success) -eq 0 -and (Test-Path $config)) 'multi-failure'
            Invoke-Recovery
            Assert-Test ((Read-Status) -eq 'Ready' -and (Read-Success) -eq 1 -and @(Get-ChildItem $iso -Filter 'interrupted-*').Count -eq 1) 'archive retry'
            'PASS Combined: verification + lease + kill + delete; LOCKDOWN, archive and verified retry'
        }elseif($case -eq 'Exit'){
            & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -File $PSCommandPath -ChildBox $box
            Assert-Test ($LASTEXITCODE -eq 77 -and (Read-Status) -eq 'LOCKDOWN' -and (Read-Marker) -eq 0 -and (Read-Success) -eq 0 -and [IO.File]::ReadAllText($events).Contains('PendingCommit')) 'exit after commit'
            'PASS Exit 77 after marker clear: LOCKDOWN, pending only, no success'
        }elseif($case -eq 'Half'){
            [IO.File]::AppendAllText($events,'{"Type":"Broken')
            Invoke-Recovery
            $bad=0;$valid=@()
            foreach($line in [IO.File]::ReadAllLines($events)){try{$valid+=($line|ConvertFrom-Json -ErrorAction Stop).Type}catch{$bad++}}
            Assert-Test ($bad -eq 1 -and 'ManuallyUnlocked' -in $valid -and 'ManualUnlockVerified' -in $valid) 'parse'
            "PASS Half: bad=$bad valid=$($valid -join ',')"
        }else{
            Set-EventFault $case
            try{Invoke-Recovery;throw 'accepted'}catch{if($_.Exception.Message -notmatch 'last-fault'){throw}}
            finally{& (Get-Module ClaudeGuardStrict) {if($script:held){$script:held.Dispose();$script:held=$null}};Set-EventFault None}
            Assert-Test ((Read-Success) -eq 0) 'false success'
            Assert-Test ((Read-Status) -eq 'LOCKDOWN') 'multiple failures'
            Assert-Test ((Read-Marker) -eq [int]($case -eq 'State')) 'marker injection'
            "PASS last-event+$case failure: raw=$(Read-Raw) marker=$(Read-Marker) effective=$(Read-Status) success=0"
        }
        if($case -in 'Exit','MarkerState'){
            Assert-Test ((Read-GuardOwnedState $dir $iso).Status -eq 'LOCKDOWN') 'broker must deny'
            try{$u=Open-GuardUpdateLock $box;$u.Dispose();throw 'update accepted'}catch{if($_.Exception.Message -notmatch 'receipt'){throw}}
            Invoke-Recovery
            Assert-Test ((Read-Status) -eq 'Ready') 'receipt retry'
            $u=Open-GuardUpdateLock $box;$u.Dispose()
            'PASS broker and updater denied, verified retry allowed'
        }
    }finally{Clear-Fixture}
}


New-Fixture
try {
    Set-Locked
    Invoke-Recovery
    Set-Locked
    Invoke-Recovery
    $original=[IO.File]::ReadAllText($events)
    $ref=([IO.File]::ReadAllText($statePath)|ConvertFrom-Json).UnlockReceipt
    foreach($bad in $original.TrimEnd(),$original.Replace($ref.Id,('f'*32)),($original.Substring(0,$original.LastIndexOf('ManuallyUnlocked')))){
        [IO.File]::WriteAllText($events,$bad)
        Assert-Test ((Read-Status) -eq 'LOCKDOWN') 'receipt replay or truncation'
    }
    [IO.File]::WriteAllText($events,$original+'{"tail":')
    Assert-Test ((Read-Status) -eq 'Ready') 'unrelated tail'
    'PASS full-line receipt, previous unlock replay denied, unrelated tail ignored'
} finally {Clear-Fixture}

foreach($failure in 'ExitTimeout','StreamTimeout'){
    New-Fixture
    try{
        Set-Locked
        $owner=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
        $trace=@{}
        $fake={
            $proc=[pscustomobject]@{HasExited=$false}
            $proc|Add-Member ScriptMethod Kill {$trace.kill=$true}
            $proc|Add-Member ScriptMethod WaitForExit {$trace.timeout=$args[0];return ($failure -ne 'ExitTimeout')}
            $proc|Add-Member ScriptMethod Dispose {$trace.dispose=$true}
            $audit=[pscustomobject]@{}
            $audit|Add-Member ScriptMethod WaitForStreams {$trace.stream=$args[0];return $false}
            $lease=[pscustomobject]@{}
            $lease|Add-Member ScriptMethod Dispose {$trace.lease=$true}
            @{Process=$proc;ConnectionAudit=$audit;Lease=$lease}
        }
        try{Invoke-GuardUnlockProbe $dir $owner $fake {$sample};throw 'accepted'}
        catch{if($_.Exception.Message -notmatch 'exit not confirmed|streams did not finish'){throw}}
        finally{$owner.Dispose()}
        Assert-Test ($trace.timeout -eq 5000 -and $trace.dispose -and $trace.kill -and $trace.lease -and (Read-Status) -eq 'LOCKDOWN' -and (Read-Success) -eq 0) $failure
        if($failure -eq 'StreamTimeout'){Assert-Test ($trace.stream -eq 5000) 'no stream wait'}
        "PASS $failure locked and disposed"
    }finally{Clear-Fixture}
}
# Verify asynchronous stream EOF with an offline child that only writes synthetic text.
$audit=New-GuardProxyAudit
$info=[Diagnostics.ProcessStartInfo]::new("$PSHOME\powershell.exe",'-NoProfile -NonInteractive -Command "[Console]::Out.WriteLine(''[TCP] 127.0.0.1:1234 --> fixture.invalid:443 using Fixture'');[Console]::Error.WriteLine(''[TCP] 127.0.0.1:1235 --> fixture.invalid:443 using Fixture'')"')
$info.UseShellExecute=$false;$info.CreateNoWindow=$true
$info.RedirectStandardOutput=$info.RedirectStandardError=$true
$child=[Diagnostics.Process]::Start($info)
try{
    $audit.Attach($child)
    Assert-Test ($child.WaitForExit(15000) -and $audit.WaitForStreams(5000)) 'EOF'
    $gaps=0
    Assert-Test ($audit.Drain([ref]$gaps).Length -eq 2 -and !$gaps) 'lost stream output'
    'PASS both real fixture streams drained'
}finally{$child.Dispose()}
