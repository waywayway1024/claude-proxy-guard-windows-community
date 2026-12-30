# Public release downloader. Read before running. Requires ordinary Windows PowerShell 5.1.
[CmdletBinding()]
param([switch]$DownloadOnly)
$ErrorActionPreference='Stop'
if ($PSVersionTable.PSVersion.Major -ne 5 -or ![Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell 5.1.' }
$expected='612DEC4D76629E3826C64BF0056C58960EABCB645396722006C0A16F43A77FC3'
$base='https://github.com/waywayway1024/claude-proxy-guard-windows-community/releases/download/v2.6.0-rc.7'
$name='ClaudeProxyGuard-Community-v2.6.0-rc.7.zip'
$work=Join-Path $env:LOCALAPPDATA ('GuardCommunity-rc7-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
$zip=Join-Path $work $name
$package=Join-Path $work 'package'
$ProgressPreference='SilentlyContinue'
Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $zip
Invoke-WebRequest -UseBasicParsing -Uri "$base/$name.sha256" -OutFile "$zip.sha256"
$listed=((Get-Content -LiteralPath "$zip.sha256" -Raw).Trim() -split '\s+')[0]
if ($listed -ne $expected -or (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {throw 'SHA-256 mismatch. Stop.'}
Expand-Archive -LiteralPath $zip -DestinationPath $package
foreach ($file in 'AGENTS.md','CODEX-INSTALL.md','Install-Community.ps1','Start-Setup.ps1','Verify-Community.ps1') {
    if (!(Test-Path -LiteralPath (Join-Path $package $file) -PathType Leaf)) {throw 'Incomplete release.'}
}
if ($DownloadOnly) {Write-Output $package;return}
Write-Host "请保留安装和卸载目录 $package"
& (Join-Path $package 'Install-Community.ps1')

