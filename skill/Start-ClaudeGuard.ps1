param([Parameter(Mandatory)][string]$Node, [switch]$CheckOnly, [switch]$Strict, [switch]$StrictTrial)

if (!$Strict) {throw 'Only the protected strict launcher is supported.'}
if ($Strict) {
    if ($CheckOnly) { throw 'Use either Strict or CheckOnly.' }
    $strictBroker = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict\Start-ClaudeGuardStrictBroker.ps1'
}

$ErrorActionPreference = 'Stop'
function Get-GuardLoadFailureMessage($Failure, [bool]$BeforeVersionLock) {
    switch -CaseSensitive ($Failure.Message) {
        'Guard update recovery pending.' { return '保护程序更新尚未完成，请先恢复上次更新后再启动。' }
        'Guard script changed before startup. Retry.' { return '保护程序文件已变更，请重新打开快捷方式。' }
        'Guard broker missing.' { return '无法启动 Claude。缺少保护程序文件，请先修复严格模式安装。' }
    }
    $cause=$Failure.GetBaseException()
    if ($BeforeVersionLock -and $cause -is [IO.IOException] -and ($cause.HResult -band 65535) -in 32,33) {
        return '保护程序正在更新或维护，请稍候再启动。'
    }
    return '保护程序加载失败，请检查安装文件。'
}

$versionHandle=$null
$sessionStarted = $false
try {
    if ($Strict) {
        if ($PSScriptRoot -ine [IO.Path]::GetDirectoryName($strictBroker)) { throw 'Use the protected launcher.' }
        $versionHandle=[IO.File]::Open((Join-Path $PSScriptRoot 'State\strict-version.lock'),'Open','Read','Read')
        if (![string]::Equals($MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text,[IO.File]::ReadAllText($PSCommandPath),[StringComparison]::Ordinal)) {
            throw 'Guard script changed before startup. Retry.'
        }
        if ([IO.Directory]::GetFiles($PSScriptRoot,'Start-ClaudeGuardStrictBroker.ps1.*.paused').Length) { throw 'Guard update recovery pending.' }
        if (!(Test-Path -LiteralPath $strictBroker -PathType Leaf)) { throw 'Guard broker missing.' }
        # WScript.Shell may replace non-ANSI characters in .lnk arguments.
        $deployment=Get-Content -LiteralPath "$PSScriptRoot\install-manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($deployment.Setup -cne 'Community1') {throw 'Incorrect installation type.'}
        if ($deployment.Setup -ceq 'Community1') {
            if ($Node -cne $deployment.InstallId -or !$deployment.Node) {throw 'Invalid standalone shortcut.'}
            $Node=$deployment.Node
        }
        . $strictBroker
        Write-Host '正在查找 Claude Desktop 安装包。'
    }
    $package = Get-AppxPackage -Name AnthropicPBC.Claude
    if (-not $package) { throw 'Claude Desktop package was not found.' }
    $program = Join-Path $package.InstallLocation 'app\Claude.exe'

    if ($Strict) {
        Write-Host '通过 · 已找到 Claude Desktop。正在检查现有 Claude 进程。'
        if (Get-Process -Name Claude -ErrorAction SilentlyContinue) { throw 'Close Claude before strict startup.' }
        Write-Host '通过 · Claude 尚未运行。接下来由管理员保护进程核对 Clash。'
        Invoke-ClaudeGuardStrictController -Node $Node -Trial:$StrictTrial -Launch {
            $strictProxy = 'http://127.0.0.1:27897'
            $env:HTTP_PROXY = $strictProxy
            $env:HTTPS_PROXY = $strictProxy
            Remove-Item Env:NO_PROXY,Env:ALL_PROXY -ErrorAction SilentlyContinue
            $process = Start-Process -FilePath $program -ArgumentList "--proxy-server=$strictProxy", '--disable-quic' -PassThru
            $script:sessionStarted = $true
            $process
        }
        return
    }
} catch {
    if ($Strict) {
        $message = $_.Exception.Message
        $stage = if ($sessionStarted) { 'Claude 保护会话中断' } else { 'Claude 未能通过保护启动' }
        if (Get-Command Show-GuardExit -CommandType Function -ErrorAction SilentlyContinue) {
            Show-GuardExit $message $stage
        } else {
            Write-Host (Get-GuardLoadFailureMessage $_.Exception ($null -eq $versionHandle)) -ForegroundColor Yellow
        }
        try {
            $folder = Join-Path $env:LOCALAPPDATA 'ClaudeProxyGuardCommunity'
            $null = [IO.Directory]::CreateDirectory($folder)
            $log = Join-Path $folder 'last-exit.txt'
            [IO.File]::WriteAllText($log, ("{0:o} {1}  {2}" -f (Get-Date), $stage, $message), [Text.Encoding]::UTF8)
            Write-Host "详细记录  $log" -ForegroundColor DarkGray
        } catch { Write-Host '本次详细记录未能保存。' -ForegroundColor Yellow }
        if ([Environment]::GetCommandLineArgs() -contains '-NoExit') { $global:LASTEXITCODE = 1; return }
        exit 1
    }
    Write-Warning $_.Exception.Message
    exit 1
} finally {
    if ($versionHandle) { $versionHandle.Dispose() }
}
