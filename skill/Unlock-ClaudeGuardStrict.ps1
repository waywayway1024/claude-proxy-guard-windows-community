#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Unlock')]
param(
    [Parameter(ParameterSetName='Unlock')][switch]$ForProtectedStartup,
    [Parameter(Mandatory,ParameterSetName='Migration')][string]$ExpectedIPv4,
    [Parameter(Mandatory,ParameterSetName='Migration')][string]$NewIPv4,
    [Parameter(ParameterSetName='Migration')][switch]$ApplyMigration
)
$migrate = $PSCmdlet.ParameterSetName -eq 'Migration'

$ErrorActionPreference = 'Stop'
# Called under the ordinary recovery lock, or from the migration's locked Observe.
function Invoke-GuardUnlockProbe {
    param($StateDirectory, [IO.FileStream]$SessionLock, [scriptblock]$StartProxy,
          [scriptblock]$CheckRoute, [switch]$Migration)
    $stop = @{ Attempted=$false }
    $failure = $null
    $session = & $StartProxy
    try {
        $finish = {
            $stop.Attempted = $true
            Stop-ClaudeGuardIsolated04 $session
            if (Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -in 'Claude','MihomoStrict','ProbeCurl' }) {
                throw 'Guard no longer idle.'
            }
        }
        if ($Migration) {
            $observed = & $CheckRoute $session
            $null = & $finish
            return $observed
        }
        if (!$SessionLock) { throw 'Missing recovery lock.' }
        Confirm-ClaudeGuardStrictState -StateDirectory $StateDirectory -SessionLock $SessionLock -Observe {
            & $CheckRoute $session
        } -BeforeCommit $finish
    } catch {
        $failure = $_
        throw
    } finally {
        if (!$stop.Attempted) {
            try { Stop-ClaudeGuardIsolated04 $session }
            catch {
                if (!$failure) { throw }
                throw "$($failure.Exception.Message) | Cleanup: $($_.Exception.Message)"
            }
        }
    }
}

$recoveryLock=$null
$versionHandle=$null
$guardLoaded=$false
try {
    $root = $PSScriptRoot
    if ($root -ine (Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict')) {throw 'Use the installed community launcher.'}
    $manifest=Get-Content -LiteralPath "$root\install-manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($manifest.Setup -cne 'Community1' -or $manifest.Owner -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {throw 'Community installation owner mismatch.'}
    $versionHandle=[IO.File]::Open((Join-Path $PSScriptRoot 'State\strict-version.lock'),'Open','Read','Read')
    if (![string]::Equals($MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text,[IO.File]::ReadAllText($PSCommandPath),[StringComparison]::Ordinal)) {
        throw 'Guard script changed before startup. Retry.'
    }
    if ([IO.Directory]::GetFiles($PSScriptRoot,'Start-ClaudeGuardStrictBroker.ps1.*.paused').Length) { throw 'Guard update recovery pending.' }
    $stateDirectory = Join-Path $root 'State'
    $iso = Join-Path $root 'Isolated04'
    . (Join-Path $root 'Start-ClaudeGuardStrictBroker.ps1')
    . (Join-Path $root 'ClaudeGuardEvidence.ps1')
    Import-Module (Join-Path $root 'ClaudeGuardStrict.psm1') -Force
    $guardLoaded=$true
    if ($migrate) {
        if ($root -ine (Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict')) { throw 'Use the installed protected script.' }
        $state=Get-GuardStartupState $stateDirectory
        if ($state.Status -cne 'LOCKDOWN' -or (Get-Process Claude,MihomoStrict -ErrorAction SilentlyContinue)) { throw 'Migration requires idle LOCKDOWN.' }
        if ($ApplyMigration -and (Read-Host "确认仅迁移 $ExpectedIPv4 到 $NewIPv4 并解除锁定，请重新输入新地址") -cne $NewIPv4) { throw 'Migration cancelled.' }
    } else {
        $recoveryLock = [IO.File]::Open((Join-Path $stateDirectory 'strict-session.lock'),'OpenOrCreate','ReadWrite','None')
        $state = Resolve-GuardInterruptedSession $stateDirectory $iso -SessionLock $recoveryLock
    }
    if ($state.Status -ceq 'Ready') {
        Write-Host '严格模式已就绪，可以使用原来的桌面保护快捷方式。'
        return
    }
    if ($state.Status -cne 'LOCKDOWN') {
        throw '严格模式尚未进入 LOCKDOWN，请先关闭正在运行的保护会话。'
    }

    Import-Module (Join-Path $root 'ClaudeGuardIsolated04.psm1') -Force
    if (-not ('ClaudeGuardWfpPaths' -as [type])) {
        Add-Type -Path (Join-Path $root 'ClaudeGuardWfpPaths.cs')
    }

    $approved = Get-Content -LiteralPath (Join-Path $iso 'approved-node.json') -Raw -Encoding UTF8 |
        ConvertFrom-Json
    $packages = @(Get-AppxPackage -Name AnthropicPBC.Claude)
    if ($packages.Count -ne 1 -or (Get-Process Claude -ErrorAction SilentlyContinue)) {
        throw '请先退出 Claude，并确认本机只有一个当前用户注册的 Claude 安装包。'
    }
    $settings = @{}
    foreach ($item in $approved.Settings.PSObject.Properties) {
        $settings[$item.Name] = $item.Value
    }
    $startProxy = {
        Write-Host '正在启动隔离代理以验证解锁条件。'
        Start-ClaudeGuardIsolated04 -ApprovedNode $settings `
            -IngressAddress ([Net.IPAddress]::Parse($approved.IngressAddress)) `
            -Policy 'daa3117c-6146-4c47-bf09-9d106194e262' -Directory $iso
    }
    $observeRoute = {
        param($session)
        Write-Host '通过 · 隔离代理已启动。'
        Write-Host '正在检查 Clash 全局模式和批准的节点。'
        if ((Invoke-GuardBrokerMihomo '/configs').mode -cne 'global' -or
            (Invoke-GuardBrokerMihomo '/proxies/GLOBAL').now -cne $approved.Node) {
            throw '请将 Clash 切回全局模式并选中已批准的节点。'
        }
        Write-Host '通过 · Clash 全局模式和节点正确。'
        $evidence = Get-ClaudeGuardIsolatedEvidence -Session $session -Node $approved.Node `
            -ProbePath (Join-Path $root 'ProbeCurl.exe') `
            -ProbePolicy 'fcf6b118-6e65-410a-9d9f-e50a99b24b4e' `
            -CrossCheckIPv4:$migrate -InstallPath $packages[0].InstallLocation -ReportCheck { param($message) Write-Host $message }
        if ($migrate -and !$ApplyMigration) { return $evidence }
        $scan = Sync-GuardCurrentPaths $root
        Assert-GuardPathScan $scan
        if ($scan.Package.PackageFullName -ine $packages[0].PackageFullName) { throw 'Claude changed during unlock. Retry verification.' }
        foreach ($path in $scan.Code) { Assert-GuardCodePublisher $path }
        Write-Host '正在核对已批准的出口基准。'
        if ((Invoke-GuardBrokerMihomo '/configs').mode -cne 'global' -or
            (Invoke-GuardBrokerMihomo '/proxies/GLOBAL').now -cne $approved.Node) {throw 'Clash selection changed.'}
        $evidence
    }
    if ($migrate) {
        Confirm-GuardIPv4Migration -StateDirectory $stateDirectory -ExpectedIPv4 $ExpectedIPv4 -NewIPv4 $NewIPv4 -Apply:$ApplyMigration -Observe {
            Invoke-GuardUnlockProbe -Migration -StartProxy $startProxy -CheckRoute {
                param($session)
                $sample = & $observeRoute $session
                if ((Invoke-GuardBrokerMihomo '/configs').mode -cne 'global' -or
                    (Invoke-GuardBrokerMihomo '/proxies/GLOBAL').now -cne $approved.Node) { throw 'Clash selection changed.' }
                $sample
            }
        }
        return
    }
    Invoke-GuardUnlockProbe -StateDirectory $stateDirectory -SessionLock $recoveryLock -StartProxy $startProxy -CheckRoute $observeRoute
    Write-Host '通过 · 出口符合已批准的基准，严格模式已解锁。'
    if (!$ForProtectedStartup) {
        Write-Host '请使用原来的桌面保护快捷方式打开 Claude。'
    }
} catch {
    if ($migrate) { throw }
    $message = $_.Exception.Message
    if (Get-Command Show-GuardExit -CommandType Function -ErrorAction SilentlyContinue) {
        Show-GuardExit $message 'Claude 保护解锁未完成'
    } else { Write-Host '无法读取保护状态，请先检查保护程序的安装文件。' -ForegroundColor Yellow }
    try {
        if (!$versionHandle -or !$guardLoaded) { throw 'Protected runtime unavailable.' }
        . (Join-Path $root 'ClaudeGuardEvidence.ps1')
        Write-GuardEvidence $stateDirectory ([guid]::NewGuid().ToString('N')) 'UnlockFailed' @{ Error = $message }
    } catch { Write-Host '本次解锁记录未能保存。' -ForegroundColor Yellow }
    if ($recoveryLock) { $recoveryLock.Dispose(); $recoveryLock=$null }
    if ($ForProtectedStartup) {
        $null = Read-Host '按回车关闭窗口'
        exit 1
    }
} finally {
    if ($recoveryLock) { $recoveryLock.Dispose() }
    if ($versionHandle) { $versionHandle.Dispose() }
    if (!$ForProtectedStartup -and !$migrate) { $null = Read-Host '按回车关闭窗口' }
}
