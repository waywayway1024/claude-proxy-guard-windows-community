# Read-only consistency checks on a target installation. No application launch.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
. "$PSScriptRoot\Guard-Update.ps1"
. "$PSScriptRoot\Guard-Setup.ps1"
if (Test-OtherGuard) {throw 'Another deployment detected. Stop.'}
$target=Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
Assert-StandaloneMaintenance $target
$m=Read-SetupManifest $target
$files=@(Get-GuardUpdateFiles)
foreach($file in $files) {
    if ((Get-GuardUpdateHash "$PSScriptRoot\skill\$file") -cne (Get-GuardUpdateHash "$target\$file")) {
        throw "Community runtime mismatch: $file"
    }
}
$linkPath=Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Claude（社区版代理保护）.lnk'
Assert-GuardUpdateItem $linkPath
$link=(New-Object -ComObject WScript.Shell).CreateShortcut($linkPath)
$argsExpected=Get-SetupArguments "$target\Start-ClaudeGuard.ps1" $m.InstallId
if ($link.TargetPath -ine "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -or
    $link.Arguments -cne $argsExpected -or $link.Description -cne "Claude Proxy Guard $($m.InstallId)") {throw 'Unexpected shortcut.'}
$pkg=@(Get-AppxPackage -Name AnthropicPBC.Claude -ErrorAction Stop)
if ($pkg.Count -ne 1) {throw 'Ambiguous package.'}
$desktop=@(Get-ChildItem -LiteralPath $pkg[0].InstallLocation -Filter '*.exe' -Recurse -File | ForEach-Object FullName)
if (!$desktop.Count -or ([IO.Path]::Combine($pkg[0].InstallLocation,'app\Claude.exe') -notin $desktop)) {throw 'Missing desktop application.'}
$codeRoot=Join-Path $env:LOCALAPPDATA ('Claude-Data\'+$pkg[0].PackageFamilyName+'\claude-code')
$code=@(foreach ($dir in $codeRoot,($codeRoot+'-spare')) {
    if (Test-Path -LiteralPath $dir) {
        Get-ChildItem -LiteralPath $dir -Filter 'claude.exe' -Recurse -Depth 2 -File | ForEach-Object FullName
    }
})
$missing=@(($desktop+$code) | Where-Object {$_ -notin $m.ProgramPaths})
$stale=@($m.ProgramPaths | Where-Object {![IO.File]::Exists($_)})
if ($missing.Count -or $stale.Count) {throw 'Installed path list needs review.'}
[pscustomobject]@{StaticCheck='Passed';RuntimeFiles=$files.Count;Shortcut='Matched';Desktop=$desktop.Count;Code=$code.Count;LiveSession='NotVerified';WFP='NotVerified'} | ConvertTo-Json -Compress
