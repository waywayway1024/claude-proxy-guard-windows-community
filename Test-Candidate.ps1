# Offline fixtures run in fresh Windows PowerShell processes. No installer and no live security rules.
[CmdletBinding()]
param([switch]$Full)
$ErrorActionPreference='Stop'
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$names=@('ReleaseSafety','Environment','ConfigIntegration','Setup','V240','V250','V260','RC2','RC3','RC4','B01','B02','B03','B04','B05','B05Race','B06','B07','B08','UpdateTransaction','ProcessAudit','Report','ConnectionAudit','Coverage','Edges','AuditHealth','Replay','ExitMessages','Recovery','SessionCleanup','PathSync','Mihomo','Self')
if ($Full) { $names+=@('ConcurrentEvidence','ResponsiveLockdown','Watch','ProbeCancellation') }
$files=@($names | ForEach-Object { "Test-Guard$_.ps1" }) + 'Test-GuardLifecycle.ps1','Test-CommunityFlow.ps1','Test-CommunityStartup.ps1'
foreach ($file in $files) {
    $path=Join-Path "$PSScriptRoot\tests" $file
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing fixture $file" }
    Write-Output "Running $file"
    & $ps -NoProfile -NonInteractive -File $path
    if ($LASTEXITCODE -ne 0) { throw "FAILED $file ($LASTEXITCODE)" }
}
"PASS $($files.Count) isolated test scripts"
