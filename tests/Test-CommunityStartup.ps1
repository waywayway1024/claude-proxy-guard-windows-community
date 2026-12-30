# Test only function definitions with in-memory responses and a fake updater.
$ErrorActionPreference='Stop'
$path="$PSScriptRoot\..\skill\Start-ClaudeGuard.ps1"
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$null)
foreach ($f in $ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]}) {
    . ([scriptblock]::Create($f.Extent.Text))
}
function Deny($action,$match) {
    try {$null=& $action} catch {if ($_.Exception.Message -notmatch $match){throw};return}
    throw "Expected refusal: $match"
}
$version='v2.6.0-rc.9'
if ((Get-CommunityRank $version) -ge (Get-CommunityRank 'v2.6.0-rc.10') -or
    (Get-CommunityRank 'v2.6.0-rc.10') -ge (Get-CommunityRank 'v2.6.0') -or
    (Get-CommunityRank 'v2.6.0') -ge (Get-CommunityRank 'v2.6.1-rc.1')) {throw 'Version order'}
$channel=@{schema=1;product='ClaudeProxyGuardCommunity';updates=@()}
$item=@{from=$version;to='v2.6.0-rc.10';zip='A'*64;manifest='B'*64}
$offline=$false
function Read-CommunityBytes($Uri,$Limit,$Seconds){
    if($offline){throw 'simulated timeout'}
    if($Uri -like 'https://raw.githubusercontent.com/*/main/update-channel.json' -and $Seconds -eq 4){
        return ,([Text.Encoding]::UTF8.GetBytes(($channel|ConvertTo-Json -Depth 5)))
    }
    if($Uri -like '*/sha256.json'){return ,$jsonBytes}
    if($Uri -like '*/ClaudeProxyGuard-Community-v2.6.0-rc.10.zip'){return ,$zipBytes}
    throw 'unexpected URI'
}
if(Invoke-CommunityStartupUpdate 'fixture' $version){throw 'empty channel'}
$offline=$true
if(Invoke-CommunityStartupUpdate 'fixture' $version){throw 'timeout'}
$offline=$false
$channel.updates=@($item,$item)
Deny {Get-CommunityOffer $version} 'Ambiguous'
$channel.updates=@($item)
if(Get-CommunityOffer 'v2.5.0'){throw 'unrelated baseline'}
$item.to='v2.6.0-rc.8'
Deny {Get-CommunityOffer $version} 'Downgrade'
$item.to='../../unsafe'
Deny {Get-CommunityOffer $version} 'Invalid release'
$item.to='v2.6.0-rc.10'
'PASS offline, current, unrelated, duplicate, invalid, numeric RC order and rollback refusal'
Add-Type -AssemblyName System.IO.Compression
function Digest([byte[]]$bytes){
    $h=[Security.Cryptography.SHA256]::Create()
    try {[BitConverter]::ToString($h.ComputeHash($bytes)).Replace('-','')}finally{$h.Dispose()}
}
$previous=$env:LOCALAPPDATA
$box=Join-Path ([IO.Path]::GetTempPath()) ('UpdateTest-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($box)
$env:LOCALAPPDATA=$box
$driverCalls=0
function Invoke-CommunityDriver($Driver,$Digest) {
    $script:driverCalls++
    if ($Digest -cne $item.manifest -or !(Test-Path -LiteralPath $Driver)) {throw 'invalid driver'}
    if ($fail){throw 'simulated cancellation'}
    [IO.File]::WriteAllBytes("$box\Start-ClaudeGuard.ps1",$new)
}
try {
    $old=[byte[]]@(1,2,3)
    $new=[byte[]]@(4,5,6)
    [IO.File]::WriteAllBytes("$box\Start-ClaudeGuard.ps1",$old)
    $parts=@('Test-AndUpdateStrict.ps1','skill/Start-ClaudeGuard.ps1')
    $rows=@()
    $mem=[IO.MemoryStream]::new()
    $archive=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Create,$true)
    foreach($part in $parts){
        $stream=$archive.CreateEntry($part).Open()
        $stream.Write($new,0,3)
        $stream.Dispose()
        $rows+=@{path=$part;baseline=Digest $old;candidate=Digest $new}
    }
    $archive.Dispose()
    $zipBytes=$mem.ToArray()
    $mem.Dispose()
    $jsonBytes=[Text.Encoding]::UTF8.GetBytes(($rows|ConvertTo-Json))
    Deny {Invoke-CommunityStartupUpdate $box $version} 'hash mismatch'
    $item.manifest=Digest $jsonBytes
    Deny {Invoke-CommunityStartupUpdate $box $version} 'hash mismatch'
    if($driverCalls){throw 'unverified update'}
    $item.zip=Digest $zipBytes
    $fail=$true
    Deny {Invoke-CommunityStartupUpdate $box $version} 'simulated cancellation'
    $fail=$false
    if(!(Invoke-CommunityStartupUpdate $box $version) -or $driverCalls -ne 2){throw 'expected driver'}
    Deny {Invoke-CommunityStartupUpdate $box $version} 'baseline'
    'PASS manifest and ZIP pins, cancellation, successful replacement and stale baseline'
} finally {
    $env:LOCALAPPDATA=$previous
    if ((Split-Path $box -Leaf) -cmatch '^UpdateTest-[a-f0-9]{32}$' -and [IO.Path]::GetFullPath($box) -eq (Resolve-Path $box).Path) {
        [IO.Directory]::Delete($box,$true)
    }
}
. "$PSScriptRoot\..\Guard-Update.ps1"
& {
    $fixtureRoot='C:\Fixture\Community\Strict'
    $fakeId='b'*32
    $line='powershell.exe -NoExit -File "'+$fixtureRoot+'\Start-ClaudeGuard.ps1" -Strict -Node "'+$fakeId+'"'
    function Read-SetupManifest { @{InstallId=$fakeId} }
    function Get-CimInstance {
        param($ClassName,$Filter,$Property)
        if($Property -contains 'ParentProcessId'){return @{ParentProcessId=$PID}}
        [pscustomobject]@{ProcessId=$PID;CommandLine=$line}
    }
    $parent=Get-CommunityWaitingLauncher 42 $fixtureRoot
    $probe=@{ProcessId=$PID;CommandLine=$line}
    if (!$parent -or !(Test-CommunityWaitingLauncher $probe $parent)) {throw 'Exact waiting parent was rejected'}
    $parent.Ticks++
    if (Test-CommunityWaitingLauncher $probe $parent){throw 'Reused PID'}
    $line=$line.Replace('-Strict','-StrictTrial')
    if(Get-CommunityWaitingLauncher 42 $fixtureRoot){throw 'Trial shortcut excluded from idle check'}
    'PASS exact shortcut parent only, stale PID and trial refused'
}