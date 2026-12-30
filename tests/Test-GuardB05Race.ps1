param([string]$ChildBox,[string]$Scenario)
. "$PSScriptRoot\GuardB05Fixture.ps1"
function Wait-Signal($name){
    $sw=[Diagnostics.Stopwatch]::StartNew()
    while(![IO.File]::Exists("$box\$name")){
        if($sw.Elapsed.TotalSeconds -gt 15){throw "timeout $name"}
        Start-Sleep -Milliseconds 20
    }
}
function Send-Signal($name){[IO.File]::WriteAllText("$box\$name",'1')}

$code=[IO.File]::ReadAllText("$skill\Start-ClaudeGuardStrictBroker.ps1")
$a=$code.IndexOf('        # Both modes own')
$b=$code.IndexOf('        if ([IO.Directory]::GetFiles',$a)
$c=$code.IndexOf('        if ($Trial -and (Read-GuardOwnedState',$b)
$d=$code.IndexOf('        Initialize-GuardSupervisor',$c)
$e=$code.LastIndexOf('        try { if ($pathLock)')
$f=$code.IndexOf('    if ($outcome -ne',$e)
$openGate=[scriptblock]::Create($code.Substring($a,$b-$a)+$code.Substring($c,$d-$c))
$closeGate=[scriptblock]::Create($code.Substring($e,$f-$e).TrimEnd().TrimEnd('}'))
if($ChildBox){
    Set-Fixture $ChildBox
    $script:StrictDirectory=$box
    $Trial=$true
    $formalLock=$pathLock=$null
    try {
        try{. $openGate}
        catch{
            if($Scenario -eq 'StateFirst' -and ($_.Exception.GetBaseException().HResult -band 65535) -eq 32){exit 61}
            if($Scenario -eq 'Locked' -and $_.Exception.Message -match 'idle Ready'){exit 62}
            if($Scenario -eq 'Marker' -and $_.Exception.Message -match 'manual recovery'){exit 63}
            throw
        }
        if($Scenario -ne 'TrialFirst'){throw 'unexpected trial access'}
        [IO.File]::WriteAllText($config,'trial')
        Send-Signal created
        Wait-Signal release
        Assert-Test ([IO.File]::ReadAllText($config) -eq 'trial') 'trial config lost'
        Stop-ClaudeGuardIsolated04 @{ConfigPath=$config}
    } finally {. $closeGate}
    exit 0
}
foreach($case in 'TrialFirst','StateFirst','Locked','Marker'){
    New-Fixture
    $owner=$proc=$null
    try{
        if($case -eq 'StateFirst'){
            $owner=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
            [IO.File]::WriteAllText($config,'formal')
        }
        if($case -eq 'Locked'){Set-Locked}
        if($case -eq 'Marker'){[IO.File]::WriteAllBytes($lockPath,[byte[]]@(1))}
        $info=[Diagnostics.ProcessStartInfo]::new("$PSHOME\powershell.exe",('-NoProfile -NonInteractive -File "' + $PSCommandPath + '" -ChildBox "' + $box + '" -Scenario '+$case))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true
        $proc=[Diagnostics.Process]::Start($info)
        if($case -eq 'TrialFirst'){
            Wait-Signal created
            try{Resolve-GuardInterruptedSession $dir $iso;throw 'recovery accepted'}catch [IO.IOException]{}
            try{$t=[IO.File]::Open("$trialDir\strict-session.lock",'Open','ReadWrite','None');$t.Dispose();throw 'trial accepted'}catch [IO.IOException]{}
            Assert-Test ((Read-Raw) -eq 'Ready' -and [IO.File]::ReadAllText($config) -eq 'trial') 'false lockdown'
            Send-Signal release
        }
        Assert-Test ($proc.WaitForExit(20000)) 'child exit'
        $expected=@{TrialFirst=0;StateFirst=61;Locked=62;Marker=63}
        Assert-Test ($proc.ExitCode -eq $expected[$case]) "$case child $($proc.ExitCode)"
        if($owner){Assert-Test ([IO.File]::ReadAllText($config) -eq 'formal') 'state config lost';$owner.Dispose()}
        foreach($folder in $dir,$trialDir){
            $t=[IO.File]::Open("$folder\strict-session.lock",'OpenOrCreate','ReadWrite','None');$t.Dispose()
        }
        Assert-Test (@(Get-ChildItem $iso -Filter 'interrupted-*').Count -eq 0) 'false archive'
        "PASS $case independent child, no foreign archive; locks released"
    }finally{
        if($owner){$owner.Dispose()}
        if($proc){if(!$proc.HasExited){Send-Signal release;$null=$proc.WaitForExit(20000)};$proc.Dispose()}
        Clear-Fixture
    }
}
