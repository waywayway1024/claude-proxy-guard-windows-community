$ErrorActionPreference='Stop'
if([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')){throw 'non-admin only'}
$src="$PSScriptRoot\.."
$skill="$src\skill"
$test=[IO.File]::ReadAllText("$src\tests\Test-GuardB04.ps1")
$i=$test.IndexOf('. "$skill\Start-')
$j=$test.IndexOf('$cases=')
if($i -lt 0 -or $j -lt $i){throw 'wrong fixture'}
. ([scriptblock]::Create($test.Substring($i,$j-$i)))
function Assert-Test($ok,$why){if(!$ok){throw "FAIL $why"}}
function Set-Fixture([string]$temp){
    $temp=[IO.Path]::GetFullPath($temp)
    if([IO.Path]::GetDirectoryName($temp).TrimEnd('\') -ine [IO.Path]::GetTempPath().TrimEnd('\') -or [IO.Path]::GetFileName($temp) -cnotmatch '^CPGOffline-[a-f0-9]{32}$'){throw 'temp only'}
    $script:box=$temp
    $script:dir="$box\State"
    $script:trialDir="$box\TrialState"
    $script:iso="$box\Isolated04"
    $script:config="$iso\session.json"
    $script:lockPath="$dir\strict-session.lock"
    $script:statePath="$dir\strict-state.json"
    $script:events="$dir\strict-events.jsonl"
}
function New-Fixture {
    Set-Fixture (Join-Path ([IO.Path]::GetTempPath()) ('CPGOffline-'+[guid]::NewGuid().ToString('N')))
    foreach($d in $dir,$trialDir,$iso){$null=[IO.Directory]::CreateDirectory($d)}
    foreach($d in $dir,$trialDir){Confirm-ClaudeGuardStrictState $d {$sample} -AcceptNewBaseline}
}
function Clear-Fixture {
    Set-Fixture $box
    foreach($d in $dir,$trialDir,$iso,$box){
        if([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint){throw 'unexpected link'}
        foreach($f in [IO.Directory]::GetFiles($d)){[IO.File]::Delete($f)}
        [IO.Directory]::Delete($d)
    }
}
function Set-Locked {
    & (Get-Module ClaudeGuardStrict) {param($d) Write-StrictState $d LOCKDOWN (Read-StrictState $d).Baseline} $dir
}
function Invoke-Recovery([string]$mode='Clean'){
    $cap=@{Start=0;Closed=0;Disposed=0;Kill=0;Wait=0;Locks=0}
    $owner=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
    try{
        $resolved=Resolve-GuardInterruptedSession $dir $iso -SessionLock $owner
        Assert-Test ($resolved.Status -eq 'LOCKDOWN') 'precondition'
        Invoke-GuardUnlockProbe $dir $owner $start $check
        Assert-Test ($cap.Closed -eq 1 -and $cap.Disposed -eq 1 -and $cap.Wait -eq 1) 'lifecycle'
    }finally{if($cap.Block){$cap.Block.Dispose()};$owner.Dispose()}
}
function Read-Status {(Get-GuardStartupState $dir).Status}
function Read-Raw {([IO.File]::ReadAllText($statePath)|ConvertFrom-Json).Status}
function Read-Marker {([IO.FileInfo]$lockPath).Length}
function Read-Success {@(Select-String -LiteralPath $events -Pattern 'ManuallyUnlocked').Count}


