# Run with the target user's ordinary interactive Windows PowerShell.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($PSVersionTable.PSVersion.Major -ne 5 -or ![Environment]::Is64BitProcess) {throw 'Use 64-bit Windows PowerShell 5.1.'}
$identity=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw '请在普通权限窗口启动，向导会分步请求 UAC。'}
. "$PSScriptRoot\Community-Flow.ps1"
$entry=Join-Path $PSScriptRoot 'Start-Setup.ps1'
$steps=@{
    Setup='登记将保存管理员可读的明文节点凭据，连接外部核验服务，建立持久 WFP 阻断。请先保存工作并退出 Claude。'
    Trial='试运行将启动 Claude 并测试自动关停。启动完成后请将 Clash 切到规则模式，等待自动关停，再恢复原全局节点。'
    Activate='已通过试运行，即将创建社区版正式快捷方式。'
}
$done=@()
foreach ($round in 1..4) {
    $raw=& "$PSHOME\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $entry -Action Inspect
    if ($LASTEXITCODE -ne 0) {throw '只读检查失败。'}
    $r=$raw | ConvertFrom-Json
    $r | Format-List | Out-Host
    $action=Get-CommunityAction $r
    if ($action -eq 'Verify') {
        Write-Host '已启用。请按 CODEX-INSTALL.md 进行正式会话验收。'
        return
    }
    if ($action -eq 'Stop' -or $action -in $done) {throw '已停止。按 CODEX-INSTALL.md 中的 Stage、NextStep 排查后重新运行，禁止覆盖已有部署。'}
    Write-Host $steps[$action]
    if ((Read-Host "同意并继续 $action 请输入 YES，其余输入暂停") -cne 'YES') {return}
    $done+=$action
    & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $entry -Action $action
    if ($LASTEXITCODE -ne 0) {throw '当前步骤未完成，请查看本地窗口提示并重新检查。'}
}
throw '未确认启用，请重新运行 Inspect。'
