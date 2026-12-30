# Read installed code only. All replacements and fault injection use temporary copies.
param([switch]$IncludeSystemCurl)
$ErrorActionPreference='Stop'
$installed=Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
$source=Join-Path $PSScriptRoot '..\skill'
$names=@('ClaudeGuardMihomo.ps1','ClaudeGuardEvidence.ps1','ClaudeGuardWfpPaths.cs',
    'ClaudeGuardSupervisor.cs','ClaudeGuardStrict.psm1','ClaudeGuardIsolated04.psm1',
    'Start-ClaudeGuard.ps1','Unlock-ClaudeGuardStrict.ps1','Start-ClaudeGuardStrictBroker.ps1')
if ($IncludeSystemCurl) { $names+='ProbeCurl.exe' }
function Get-IncomingFile($name) {
    if ($name -eq 'ProbeCurl.exe') { return "$env:SystemRoot\System32\curl.exe" }
    "$source\$name"
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardCopy-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $dir
$before=@{}
$after=@{}
function Assert-CopyHash($Path,$Expected) {
    if ((Get-FileHash -LiteralPath $Path).Hash -cne $Expected) { throw "Hash mismatch at $Path" }
}
try {
    $changed=@(foreach ($name in $names) {
        $before[$name]=(Get-FileHash -LiteralPath "$installed\$name").Hash
        $after[$name]=(Get-FileHash -LiteralPath (Get-IncomingFile $name)).Hash
        [IO.File]::Copy("$installed\$name","$dir\$name")
        [IO.File]::Copy("$dir\$name","$dir\$name.bak")
        Assert-CopyHash "$dir\$name.bak" $before[$name]
        if ($before[$name] -ne $after[$name]) { $name }
    })
    for ($limit=1; $limit -le $changed.Count; $limit++) {
        $done=[Collections.Generic.Stack[string]]::new()
        try {
            foreach ($name in $changed) {
                [IO.File]::Copy((Get-IncomingFile $name),"$dir\$name.tmp")
                Assert-CopyHash "$dir\$name.tmp" $after[$name]
                [IO.File]::Replace("$dir\$name.tmp","$dir\$name",[NullString]::Value)
                $done.Push($name)
                Assert-CopyHash "$dir\$name" $after[$name]
                if ($done.Count -eq $limit -and $limit -lt $changed.Count) { throw 'Simulated interruption' }
            }
            foreach ($name in $names) { Assert-CopyHash "$dir\$name" $after[$name] }
        } catch {
            if ($_.Exception.Message -cne 'Simulated interruption') { throw }
        } finally {
            while ($done.Count) {
                $name=$done.Pop()
                [IO.File]::Copy("$dir\$name.bak","$dir\$name.tmp")
                Assert-CopyHash "$dir\$name.tmp" $before[$name]
                [IO.File]::Replace("$dir\$name.tmp","$dir\$name",[NullString]::Value)
            }
        }
        foreach ($name in $names) { Assert-CopyHash "$dir\$name" $before[$name] }
    }
    if (!$IncludeSystemCurl -and $changed.Count) {
        . "$PSScriptRoot\..\Guard-Update.ps1"
        $null=[IO.Directory]::CreateDirectory("$dir\State")
        [IO.File]::WriteAllText("$dir\State\strict-state.json",'{"Version":1,"Status":"Ready","Baseline":{"Test":true}}')
        $result=@(Invoke-GuardFileUpdate -Root $dir -Source $source)
        foreach ($name in $names) { Assert-CopyHash "$dir\$name" $after[$name] }
        $id=$result[-1].Split('=')[-1]
        $null=Invoke-GuardFileUpdate -Root $dir -RestoreId $id
        foreach ($name in $names) { Assert-CopyHash "$dir\$name" $before[$name] }
        'PASS real file copies through the candidate update and restore functions'
    }
    foreach ($name in $names) { Assert-CopyHash "$installed\$name" $before[$name] }
    "PASS temporary copies: $($names.Count) files, $($changed.Count) changed, $($changed.Count) restore cycles"
} finally {
    foreach ($name in $names) {
        foreach ($suffix in '','.bak','.tmp') { [IO.File]::Delete("$dir\$name$suffix") }
    }
    $resolved=(Resolve-Path -LiteralPath $dir).ProviderPath
    if ($resolved -ne $dir -or [IO.Path]::GetFileName($resolved) -notmatch '^GuardCopy-[a-f0-9]{32}$') {throw 'Unexpected fixture root'}
    [IO.Directory]::Delete($resolved,$true)
}
