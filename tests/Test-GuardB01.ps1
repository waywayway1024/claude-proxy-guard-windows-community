$ErrorActionPreference='Stop'
$f="$PSScriptRoot\..\skill\ClaudeGuardWfpPaths.cs"
$s=[IO.File]::ReadAllText($f)
$i=$s.IndexOf('    [DllImport(')
$j=$s.IndexOf('    // The caller supplies')
if($i -lt 0 -or $j -lt $i -or [regex]::Matches($s,'DllImport').Count -ne 10){throw 'Unknown binding layout'}
$unit=$s.Substring(0,$i)+[IO.File]::ReadAllText("$PSScriptRoot\B01MemoryAdapter.cs")+$s.Substring($j)
if($unit -match 'DllImport|extern\s|fwpuclnt|LoadLibrary|NativeLibrary'){throw 'Native calls not allowed'}
Add-Type -TypeDefinition $unit
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardMemory-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $dir
try{
    foreach($n in 1,2){[IO.File]::WriteAllBytes("$dir\$n.exe",[byte[]]@())}
    [ClaudeGuardWfpPaths]::RunOffline("$dir\1.exe","$dir\2.exe")
}finally{
    foreach($n in 1,2){[IO.File]::Delete("$dir\$n.exe")}
    [IO.Directory]::Delete($dir)
}