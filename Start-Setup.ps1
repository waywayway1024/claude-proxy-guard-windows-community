# Start sensitive steps in a separate local console. Do not capture its input or output.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Inspect','CheckAdmin','Setup','Trial','Activate','Uninstall')][string]$Action,
      [switch]$LocalConsole, [string]$CallerSid)
$ErrorActionPreference='Stop'
$exe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$installer=Join-Path $PSScriptRoot 'Install-Strict.ps1'
if ($Action -eq 'Inspect') {
    & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $installer -Action Inspect
    exit $LASTEXITCODE
}
$account=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (!$LocalConsole) {
    $argsForChild='-NoProfile -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -Action '+$Action+' -LocalConsole -CallerSid '+$account
    $opts=@{FilePath=$exe;ArgumentList=$argsForChild;Wait=$true;PassThru=$true;WindowStyle='Normal'}
    if ($Action -ne 'Trial') {$opts.Verb='RunAs'}
    $child=Start-Process @opts
    if ($child.ExitCode -ne 0) {throw 'Local action incomplete. Check the local message, then run Inspect again.'}
    exit 0
}
if (!$CallerSid -or $CallerSid -cne $account) {throw 'Use the same Windows account for elevation.'}
$code=1
try {
    if ($Action -eq 'CheckAdmin') {
        $report=& $installer -Action Inspect | ConvertFrom-Json
        $report | Format-List | Out-Host
        if ($report.Audit -eq 'Disabled') {
            Write-Host '连接成功审计未启用。需要本人另行授权，操作方法见 STRICT-SETUP.md。'
        }
    } else {
        if ($Action -eq 'Setup') {
            . "$PSScriptRoot\Community-Flow.ps1"
            $report=& $installer -Action Inspect | ConvertFrom-Json
            $report | Format-List | Out-Host
            Assert-CommunityPreflight $report
            if ($report.Audit -ceq 'Disabled') {
                Write-Host '当前连接成功审计已关闭。启用将影响整机并增加安全日志。请记下原值，卸载时不会自动恢复。'
                if ((Read-Host '仅同意开启此项成功审计时输入 ENABLE，其他输入取消') -cne 'ENABLE') {throw 'Audit change cancelled.'}
                & "$env:SystemRoot\System32\auditpol.exe" /set '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}' /success:enable
                if ($LASTEXITCODE) {throw 'Audit change failed.'}
                $report=& $installer -Action Inspect | ConvertFrom-Json
                Assert-CommunityPreflight $report
                if ($report.Audit -cne 'Enabled') {throw 'Audit policy not confirmed.'}
            }
        }

        & $installer -Action $Action
    }
    $code=0
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
} finally {
    $null=Read-Host '查看结果后按回车关闭此窗口。请勿将节点信息、日志或密码粘贴到聊天中'
}
exit $code
