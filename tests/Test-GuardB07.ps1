# Non-elevated only. Load definitions, never dispatch UAC, WFP or the installer.
$ErrorActionPreference='Stop'
if([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'non-admin only'}
$base=Split-Path $PSScriptRoot -Parent
. "$base\Guard-Update.ps1"
$ast=[Management.Automation.Language.Parser]::ParseFile("$base\Test-AndUpdateStrict.ps1",[ref]$null,[ref]$null)
foreach($fn in $ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]}){
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Denied($callback,$pattern){
    try{$null=& $callback}catch{if($_.Exception.Message -notmatch $pattern){throw};return}
    throw "Missing refusal $pattern"
}
Assert-Phase Prepare $false
Assert-Phase Elevated $true
Denied {Assert-Phase Apply $true} 'non-elevated'
Denied {Assert-Phase Elevated $false} 'non-elevated'
'PASS phase identity'
& {
    $target='fixture';$ps='fixture';$snapshot=@{}
    $trace=[Collections.Generic.List[string]]::new()
    function Invoke-OfflineGate {$trace.Add('test');if($fail -eq 'test'){throw 'offline failure'}}
    function Assert-InstalledBaseline {$trace.Add('baseline');if($fail -eq 'baseline'){throw 'baseline failure'}}
    function Confirm-Idle {$trace.Add('idle');if($fail -eq 'idle'){throw 'busy'}}
    function Start-ApprovedStage {$trace.Add('handoff')}
    foreach($mode in 'Inspect','Prepare','Apply'){
        $fail='';$trace.Clear()
        Invoke-OrdinaryStage
        $want=@{Inspect='idle';Prepare='test';Apply='test baseline idle handoff'}
        if(($trace -join ' ') -cne $want[$mode]){throw "bad sequence $mode"}
    }
    foreach($fail in 'test','baseline','idle'){
        $trace.Clear()
        Denied {Invoke-OrdinaryStage} 'failure|busy'
        if($trace.Contains('handoff')){throw 'elevation on failure'}
    }
    'PASS read-only and offline phases isolated, only verified apply requests handoff'
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('CPGStage-'+[guid]::NewGuid().ToString('N'))
$src="$dir\input";$manifest="$dir\snapshot.json";$file="$src\fixture.txt"
$holds=[Collections.Generic.List[IO.FileStream]]::new()
function Release-Fixture {foreach($h in $holds){$h.Dispose()};$holds.Clear()}
try{
    foreach($p in $src,"$dir\Isolated04","$dir\State"){$null=[IO.Directory]::CreateDirectory($p)}
    [IO.File]::WriteAllText($file,'v1')
    [IO.File]::WriteAllText("$src\second.txt",'v1')
    $row=@{path='fixture.txt';candidate=(Get-FileHash $file).Hash}
    [IO.File]::WriteAllText($manifest,(@($row,@{path='second.txt';candidate=$row.candidate})|ConvertTo-Json))
    $digest=(Get-FileHash $manifest).Hash
    $map=Open-CandidateSnapshot $src $manifest $digest $holds
    if($map.Count -ne 2){throw 'unverified'}
    foreach($p in $manifest,$file){
        try{$h=[IO.File]::OpenWrite($p);$h.Dispose();throw 'file not protected'}catch [IO.IOException]{}
    }
    Release-Fixture
    Denied {Open-CandidateSnapshot $src $manifest ('A'*64) $holds} 'manifest mismatch'
    Release-Fixture
    [IO.File]::WriteAllText("$src\extra",'x')
    Denied {Open-CandidateSnapshot $src $manifest $digest $holds} 'Unexpected candidate'
    Release-Fixture
    [IO.File]::Delete("$src\extra")
    [IO.File]::WriteAllText($file,'v2')
    Denied {Open-CandidateSnapshot $src $manifest $digest $holds} 'drift'
    Release-Fixture
    [IO.File]::Delete($file)
    Denied {Open-CandidateSnapshot $src $manifest $digest $holds} 'Unknown'
    Release-Fixture
    'PASS snapshot pinned, manifest mismatch, extra, altered and missing file refused'
    Assert-GuardCleanIsolation $dir
    [IO.File]::WriteAllText("$dir\Isolated04\session.json",'synthetic')
    Denied {Assert-GuardCleanIsolation $dir} 'Residual'
    try{$h=Open-GuardUpdateLock $dir -ReadOnly;$h.Dispose();throw 'missing lock allowed'}catch [IO.FileNotFoundException]{}
    if([IO.File]::Exists("$dir\State\strict-session.lock")){throw 'inspection created marker'}
    'PASS residue refused and no marker created by inspection'
    foreach($bad in 'exit 3',"'only partial output'","'PASS 32 isolated test scripts'"){
        [IO.File]::WriteAllText("$dir\fake.ps1",$bad)
        Denied {Invoke-OfflineGate "$PSHOME\powershell.exe" "$dir\fake.ps1"} 'regression incomplete'
    }
    'PASS failure, early success exit and wrong suite count refused'
}finally{
    Release-Fixture
    foreach($p in $file,$manifest,"$src\second.txt","$src\extra","$dir\fake.ps1","$dir\Isolated04\session.json"){[IO.File]::Delete($p)}
    foreach($p in $src,"$dir\Isolated04","$dir\State",$dir){[IO.Directory]::Delete($p)}
}
