# Only temporary directories. No installer, policy, or real process operations.
$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\Guard-Update.ps1"
$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$dir=Join-Path $base ('GuardTxn-'+[guid]::NewGuid().ToString('N'))
$fixtureRoot="$dir\live"
$incoming="$dir\incoming"
$broker='Start-ClaudeGuardStrictBroker.ps1'
$names=@(Get-GuardUpdateFiles)
function Assert-Generation($generation) {
    foreach ($name in $names) {
        if ([IO.File]::ReadAllText("$fixtureRoot\$name") -cne "$generation-$name") {throw "Mixed generation $name"}
    }
}
function Assert-Denied($action,$pattern) {
    try {$null=& $action} catch {if ($_.Exception.Message -notmatch $pattern) {throw};return}
    throw "Expected denial $pattern"
}
$realWrite=(Get-Command Set-GuardUpdateFile).ScriptBlock
$script:fault=@{}
function Set-GuardUpdateFile($From,$To,$Expected) {
    if ($From.StartsWith($incoming)) {
        if ([IO.File]::Exists("$fixtureRoot\$broker")) {throw 'Broker available during update'}
        Assert-Denied { [IO.File]::OpenRead("$fixtureRoot\State\strict-session.lock") } 'used by another process|正在使用|另一个进程|占用|sharing'
        & $realWrite $From $To $Expected
        $script:fault.Count++
        if ($script:fault.Count -eq $names.Count) {
            if ($script:fault.Torn) { [IO.File]::WriteAllText($To,'damaged broker') }
            if ($script:fault.Drift) { [IO.File]::WriteAllText("$incoming\$($names[0])",'drift') }
        }
        if ($script:fault.Count -eq $script:fault.At) {throw 'simulated update error'}
    } else {
        if ($script:fault.Recovery) {throw 'simulated restoration failure'}
        & $realWrite $From $To $Expected
    }
}
try {
    foreach ($path in "$fixtureRoot\State","$fixtureRoot\TrialState",$incoming) {$null=[IO.Directory]::CreateDirectory($path)}
    [IO.File]::WriteAllText("$fixtureRoot\State\strict-state.json",'{"Version":1,"Status":"Ready","Baseline":{"Test":true}}')
    foreach ($name in $names) {
        [IO.File]::WriteAllText("$fixtureRoot\$name","old-$name")
        [IO.File]::WriteAllText("$incoming\$name","new-$name")
    }
    $apply={Invoke-GuardFileUpdate -Root $fixtureRoot -Source $incoming}
    $marker="$fixtureRoot\State\strict-session.lock"
    [IO.File]::WriteAllBytes($marker,[byte[]]@(0))
    Assert-Denied $apply 'fallback marker'
    [IO.File]::WriteAllBytes($marker,[byte[]]@())
    foreach ($role in 'State','TrialState') {
        $busy=[IO.File]::Open("$fixtureRoot\$role\strict-session.lock",'OpenOrCreate','ReadWrite','None')
        try {Assert-Denied $apply 'used by another process|正在使用|另一个进程|占用|sharing'}
        finally {$busy.Dispose()}
    }
    Assert-Generation old
    $reader=[IO.File]::Open("$fixtureRoot\State\strict-version.lock",'Open','Read','Read')
    try { Assert-Denied $apply 'used by another process|正在使用|另一个进程|占用|sharing' }
    finally { $reader.Dispose() }
    $script:fault=@{Count=0;Drift=$true}
    Assert-Denied $apply 'Incomplete update'
    Assert-Generation old
    [IO.File]::WriteAllText("$incoming\$($names[0])","new-$($names[0])")
    'PASS shared startup lock blocks upgrade and terminal source drift rolls back'
    foreach ($i in 1..$names.Count) {
        $script:fault=@{Count=0;At=$i}
        Assert-Denied $apply 'simulated update error'
        Assert-Generation old
    }
    "PASS lock contention, marker and $($names.Count) automatic rollback points"
    foreach ($stopAt in 2,$names.Count) {
        $script:fault=@{Count=0;At=$stopAt;Recovery=$true;Torn=$true}
        Assert-Denied $apply 'Recovery incomplete'
        if ([IO.File]::Exists("$fixtureRoot\$broker")) {throw 'Failed recovery left broker active'}
        $id=(Get-ChildItem "$fixtureRoot\$broker.*.paused").Name.Split('.')[-2]
        $paused="$fixtureRoot\$broker.$id.paused"
        if ([IO.File]::ReadAllText($paused) -cne "old-$broker") {throw 'Clean paused broker overwritten'}
        Assert-Denied $apply "RestoreStrictMonitoring -RestoreId $id"
        Assert-Denied {Invoke-GuardFileUpdate -Root $fixtureRoot -RestoreId ('f'*32)} 'Pending update'
        [IO.File]::WriteAllText("$fixtureRoot\ClaudeGuardEvidence.ps1",'torn')
        [IO.File]::Delete("$fixtureRoot\ClaudeGuardMihomo.ps1")
        [IO.File]::WriteAllText($paused,'untrusted')
        Assert-Denied {Invoke-GuardFileUpdate -Root $fixtureRoot -RestoreId $id} 'Pending broker'
        [IO.File]::WriteAllText($paused,"old-$broker")
        $script:fault=@{}
        $null=Invoke-GuardFileUpdate -Root $fixtureRoot -RestoreId $id
        Assert-Generation old
    }
    'PASS damaged broker plus automatic recovery failure, torn and missing files, wrong ID, rejected invalid paused file'
    $out=& $apply
    Assert-Generation new
    $id=$out[-1].Split('=')[-1]
    $backup="$fixtureRoot\Updates\$id\$broker"
    [IO.File]::WriteAllText($backup,'broken')
    Assert-Denied {Invoke-GuardFileUpdate -Root $fixtureRoot -RestoreId $id} 'Backup verification failed'
    Assert-Generation new
    [IO.File]::WriteAllText($backup,"old-$broker")
    $null=Invoke-GuardFileUpdate -Root $fixtureRoot -RestoreId $id
    Assert-Generation old
    Assert-Denied {Invoke-GuardFileUpdate -Root $fixtureRoot -RestoreId $id} 'Unexpected live version'
    'PASS interrupted recovery, complete upgrade, backup corruption, manual restore and stale rollback refusal'
} finally {
    $resolved=(Resolve-Path -LiteralPath $dir).ProviderPath
    if ($resolved -ne $dir -or [IO.Path]::GetFileName($resolved) -notmatch '^GuardTxn-[a-f0-9]{32}$') {throw 'Unexpected fixture root'}
    [IO.Directory]::Delete($resolved,$true)
}
