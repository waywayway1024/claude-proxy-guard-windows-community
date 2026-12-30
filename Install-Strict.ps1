param(
    [Parameter(Mandatory)][ValidateSet('Inspect','Setup','Trial','Activate','Uninstall','UpdateStrictMonitoring','RestoreStrictMonitoring','SyncStrictPaths')][string]$Action,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$RestoreId,
    [hashtable]$ExpectedBaseline,
    [hashtable]$WaitingLauncher,
    [switch]$SyncBeforeUpdate
)

$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'skill'
. (Join-Path $PSScriptRoot 'Protect-GuardIsolation.ps1')
$target = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
$iso = Join-Path $target 'Isolated04'
$state = Join-Path $target 'State'
$trialState = Join-Path $target 'TrialState'
$manifestPath = Join-Path $target 'install-manifest.json'
$desktopLink = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Claude（社区版代理保护）.lnk'
$strictLauncher = Join-Path $target 'Start-ClaudeGuard.ps1'
$probePath = Join-Path $target 'ProbeCurl.exe'
$enginePath = Join-Path $iso 'MihomoStrict.exe'
$appPolicy = [guid]'171682d6-b15d-48ec-bac8-58c6976ce5f6'
$probePolicy = [guid]'fcf6b118-6e65-410a-9d9f-e50a99b24b4e'
$ingressPolicy = [guid]'daa3117c-6146-4c47-bf09-9d106194e262'

. (Join-Path $source 'Start-ClaudeGuardStrictBroker.ps1')

function Get-VerifiedCodePaths($Package) {
    foreach ($path in Get-GuardCodePaths (Get-GuardCodeRoot $Package)) {
        Assert-GuardCodePublisher $path
        $path
    }
}

function Remove-StrictTestInstallation {
    param([Parameter(Mandatory)][string[]]$ProgramPaths)
    [ClaudeGuardWfpPaths]::Replace($appPolicy, $ProgramPaths, [string[]]@())
    [ClaudeGuardWfpPaths]::Replace($probePolicy, [string[]]@($probePath), [string[]]@())
    [ClaudeGuardWfpPaths]::Replace($ingressPolicy, [string[]]@($enginePath), [string[]]@())

    $known = @(
        (Join-Path $target 'ClaudeGuardMihomo.ps1'), (Join-Path $target 'Start-ClaudeGuard.ps1'), (Join-Path $target 'Start-ClaudeGuardStrictBroker.ps1'),
        (Join-Path $target 'Unlock-ClaudeGuardStrict.ps1'),
        (Join-Path $target 'ClaudeGuardStrict.psm1'), (Join-Path $target 'ClaudeGuardIsolated04.psm1'), (Join-Path $target 'ClaudeGuardEvidence.ps1'),
        (Join-Path $target 'ClaudeGuardWfpPaths.cs'), (Join-Path $target 'ClaudeGuardSupervisor.cs'), $probePath, $enginePath, $manifestPath, (Join-Path $target 'setup.pending'),
        (Join-Path $iso 'approved-node.json'), (Join-Path $iso 'session.json'), (Join-Path $iso 'cache.db'),
        (Join-Path $state 'strict-version.lock'), (Join-Path $state 'strict-state.json'), (Join-Path $state 'strict-events.jsonl'), (Join-Path $state 'strict-session.lock'),
        (Join-Path $trialState 'strict-state.json'), (Join-Path $trialState 'strict-events.jsonl'), (Join-Path $trialState 'strict-session.lock')
    )
    foreach ($file in $known) { if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file } }
    foreach ($folder in $iso,$state,$trialState,$target) {
        if ((Test-Path -LiteralPath $folder) -and !@(Get-ChildItem -LiteralPath $folder -Force).Count) { Remove-Item -LiteralPath $folder }
    }
}

. "$PSScriptRoot\Guard-Update.ps1"
. "$PSScriptRoot\Guard-Setup.ps1"
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($Action -eq 'Inspect') { Show-SetupStatus; return }
if ($Action -ne 'Uninstall' -and (Test-OtherGuard)) {throw 'Another guard is installed. No changes made.'}
if ($Action -eq 'Trial') {
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Run Trial without elevation.'}
    $m=Read-SetupManifest $target
    if (!(Test-Path "$target\setup.pending") -or (Test-Path "$target\uninstall.pending")) {throw 'Trial unavailable.'}
    Assert-SetupNode $m.Node
    Write-Host 'Claude 打开后，将 Clash 从全局切换到规则模式，等待保护程序自动关闭 Claude。然后恢复原来的全局节点。'
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $strictLauncher -Strict -StrictTrial -Node $m.InstallId
    Write-Host '试运行结束。请运行 Inspect 确认是否为 TrialPassed。'
    return
}

if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this action as Windows administrator.' }
if (Get-Process Claude -ErrorAction SilentlyContinue) { throw 'Close Claude before installing or rolling back strict protection.' }
if ($Action -in 'SyncStrictPaths','UpdateStrictMonitoring','RestoreStrictMonitoring') {
    Assert-StandaloneMaintenance $target
}
if ($Action -eq 'SyncStrictPaths') {
    if (!(Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Install strict mode before synchronizing program paths.' }
    if (Get-Process MihomoStrict -ErrorAction SilentlyContinue) { throw 'Close the active protection or unlock window before synchronizing program paths.' }
    Add-Type -Path (Join-Path $target 'ClaudeGuardWfpPaths.cs')
    $lockPath = Join-Path $state 'strict-session.lock'
    $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $scan = Sync-GuardCurrentPaths $target
        Assert-GuardPathScan $scan
        Write-Output "Persistent block verified for $($scan.Package.PackageFullName) ($($scan.Paths.Count) executables)."
    } finally { $lock.Dispose() }
    return
}
if ($Action -in 'UpdateStrictMonitoring','RestoreStrictMonitoring') {
    if (!(Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Strict installation missing.' }
    . (Join-Path $PSScriptRoot 'Guard-Update.ps1')
    $idleCheck={ Assert-StandaloneMaintenance $target; Assert-GuardUpdateIdle $WaitingLauncher }
    if ($Action -eq 'RestoreStrictMonitoring') {
        if (!$RestoreId) { throw 'Specify the verified backup ID.' }
        Invoke-GuardFileUpdate -Root $target -RestoreId $RestoreId -CheckIdle $idleCheck
    } else {
        if ($RestoreId) {throw 'RestoreId requires RestoreStrictMonitoring.'}
        Invoke-GuardFileUpdate -Root $target -Source $source -CheckIdle $idleCheck -Prepare {
            Assert-GuardCleanIsolation $target
            if ($null -ne $ExpectedBaseline) {
                foreach ($name in Get-GuardUpdateFiles) {
                    if ((Get-GuardUpdateHash "$target\$name") -cne $ExpectedBaseline[$name]) {throw "Transaction baseline drift: $name"}
                }
            }
            Protect-GuardIsolation $iso
            if ($SyncBeforeUpdate) {
                Add-Type -Path (Join-Path $target 'ClaudeGuardWfpPaths.cs')
                $scan=Sync-GuardCurrentPaths $target
                Assert-GuardPathScan $scan
            }
        }
    }
    return
}

Add-Type -Path (Join-Path $source 'ClaudeGuardWfpPaths.cs')

if ($Action -in 'Activate','Uninstall') {
    . "$source\ClaudeGuardEvidence.ps1"
    Invoke-SetupMaintenance -Remove:($Action -eq 'Uninstall')
    return
}
if ($Action -ne 'Setup') {throw 'Unrecognized action.'}
if (Test-Path -LiteralPath $target) {throw 'Existing community installation.'}
if (Test-SetupPortBusy) { throw 'The strict loopback port is occupied.' }
$package = @(Get-AppxPackage -Name AnthropicPBC.Claude)
if ($package.Count -ne 1) { throw 'Could not identify the installed Claude package.' }
$paths = [string[]]@(Get-ChildItem -LiteralPath $package[0].InstallLocation -Filter '*.exe' -Recurse -File | ForEach-Object FullName)
$paths += @(Get-VerifiedCodePaths $package[0])
if (!(Join-Path $package[0].InstallLocation 'app\Claude.exe' | Where-Object { $_ -in $paths })) { throw 'The Claude executable is missing.' }

$record=@{ProgramPaths=$paths}
if ($PSVersionTable.PSVersion.Major -ne 5 -or ![Environment]::Is64BitProcess) {throw 'Use 64-bit Windows PowerShell 5.1.'}
Assert-GuardUpdateIdle
if (Test-Path -LiteralPath $desktopLink) {throw 'Existing shortcut. Do not overwrite another installation.'}
if (Test-SetupRuleConflict) {throw 'Existing guard firewall rule. Review the previous installation first.'}
. "$source\ClaudeGuardEvidence.ps1"
if (!(Test-GuardConnectionAuditPolicy)) {throw 'Enable successful Filtering Platform Connection auditing first.'}
if (!(Test-SetupRoute)) {throw 'No active physical IPv4 default route.'}
if (![IO.File]::Exists("$env:SystemRoot\System32\curl.exe")) {throw 'Missing Windows curl.'}
$selection=Get-SetupSelection
$coreHash=Get-GuardUpdateHash $selection.Core.Image
Write-Host "全局节点 $($selection.Node) ，服务器 $($selection.Server) ，端口 $($selection.Settings.port)"
if ($selection.Numeric) {
    $entry=$selection.Server
    Write-Host '已从节点配置读取数字入口。请核对上面显示的服务器地址。'
} else {
    $entry=Read-Host '请根据服务商信息独立核实并输入此节点的入口 IPv4（不是出口），不确定请取消'
}
$approved=Confirm-SetupIngress $selection $entry
$record.Setup='Community1'
$record.InstallId=[guid]::NewGuid().ToString('N')
$record.Owner=Get-SetupOwner
$record.Node=$approved.Node
if ((Read-Host '将安装隔离代理、保存节点凭据并创建持久 WFP 阻断。输入 INSTALL 继续') -cne 'INSTALL') {throw 'Cancelled.'}
Assert-GuardUpdateIdle
$current=Get-SetupSelection
Assert-SetupSelectionUnchanged $selection $current
Assert-SetupCoreIdentity $selection.Core $current.Core $coreHash
if ((Test-OtherGuard) -or (Test-SetupPortBusy) -or (Test-SetupRuleConflict) -or !(Test-SetupRoute)) {throw 'Environment changed during setup.'}
$approved=Confirm-SetupIngress $current $entry
$isolation = $null
$gate=$null
$created=$false
try {
    $parent=Split-Path -Parent $target
    if (Test-Path -LiteralPath $parent) {Assert-GuardUpdateItem $parent}
    New-Item -ItemType Directory -Path $target -ErrorAction Stop | Out-Null
    $created=$true
    New-Item -ItemType Directory -Path $state,$trialState,$iso | Out-Null
    [IO.File]::WriteAllText("$target\setup.pending",$record.InstallId)
    $gate=[IO.File]::Open((Join-Path $state 'strict-version.lock'),'CreateNew','ReadWrite','None')
    Protect-GuardIsolation $iso
    $record | ConvertTo-Json -Compress | Set-Content -Encoding UTF8 -LiteralPath $manifestPath
    foreach ($file in 'ClaudeGuardMihomo.ps1','Start-ClaudeGuard.ps1','Start-ClaudeGuardStrictBroker.ps1','Unlock-ClaudeGuardStrict.ps1','ClaudeGuardStrict.psm1','ClaudeGuardIsolated04.psm1','ClaudeGuardWfpPaths.cs','ClaudeGuardSupervisor.cs','ClaudeGuardEvidence.ps1') {
        Copy-Item -LiteralPath (Join-Path $source $file) -Destination $target
    }
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\curl.exe') -Destination $probePath
        Copy-Item -LiteralPath $current.Core.Image -Destination $enginePath
        Assert-SetupCoreCopy $enginePath $coreHash
    [IO.File]::WriteAllText((Join-Path $iso 'approved-node.json'), ($approved | ConvertTo-Json -Depth 8 -Compress))
    Protect-GuardIsolation $iso
    Import-Module (Join-Path $target 'ClaudeGuardStrict.psm1') -Force
    Import-Module (Join-Path $target 'ClaudeGuardIsolated04.psm1') -Force
    [ClaudeGuardWfpPaths]::Replace($ingressPolicy, [string[]]@(), [string[]]@($enginePath))
    [ClaudeGuardWfpPaths]::Replace($probePolicy, [string[]]@(), [string[]]@($probePath))
    # Use the same JSON round trip as the broker, including nested plugin settings.
    $saved=Get-Content "$iso\approved-node.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $approved.Settings=@{}
    foreach ($prop in $saved.Settings.PSObject.Properties) {$approved.Settings[$prop.Name]=$prop.Value}
    $isolation = Start-ClaudeGuardIsolated04 -ApprovedNode $approved.Settings -IngressAddress ([Net.IPAddress]::Parse($approved.IngressAddress)) -Policy $ingressPolicy -Directory $iso
    Confirm-ClaudeGuardStrictState -StateDirectory $state -AcceptNewBaseline -Observe {
        $sample = Get-ClaudeGuardIsolatedEvidence -Session $isolation -Node $approved.Node -ProbePath $probePath -ProbePolicy $probePolicy -CrossCheckIPv4
            if (!$sample.SecondaryIPv4 -or $sample.SecondaryIPv4 -cne $sample.ProxyPublicIPv4) {throw 'Exit mismatch.'}
            Write-Host "隔离出口 $($sample.ProxyPublicIPv4)  $($sample.ASN)  $($sample.Country)"
            if ((Read-Host '与独立确认的预期出口一致时，输入上面的 IPv4 批准基准，否则直接回车取消') -cne $sample.ProxyPublicIPv4) {throw 'Baseline declined.'}
            $sample
    }
    Copy-Item -LiteralPath (Join-Path $state 'strict-state.json') -Destination $trialState
    Stop-ClaudeGuardIsolated04 $isolation
    $isolation = $null

    # Applying these persistent blocks suspends network access via the original shortcut until rollback.
    [ClaudeGuardWfpPaths]::Replace($appPolicy, [string[]]@(), $paths)
    $gate.Dispose()
    Write-Output '已登记。下一步在非管理员窗口运行 Trial。'
} catch {
    try { if ($isolation) { Stop-ClaudeGuardIsolated04 $isolation } }
    finally { if ($gate) {$gate.Dispose()}; if ($created) { Remove-StrictTestInstallation $paths } }
    throw
}
