$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\skill\Start-ClaudeGuardStrictBroker.ps1')
$cases = @{
    'WFP lease release failed: 0x00000005' = '临时联网许可撤销未确认'
    'Guard supervisor release unconfirmed.' = '临时联网许可撤销未确认'
    '上一轮保护仍在收尾，请稍候再启动。' = '上一轮保护仍在收尾'
    '没有权限读取保护会话锁，请检查安装目录权限。' = '没有权限读取保护会话锁'
    '保护会话锁读取失败，系统错误码 3。' = '保护会话锁读取失败'
    'Claude Code installation changed.' = 'Claude Code 可执行文件路径'
    'Claude package changed during a protected session.' = '桌面应用包'
    'Unexpected desktop process acknowledgement.' = '桌面进程身份'
    '联网许可已撤销，审计收尾超过 90 秒，报告结果待核实。' = '等待审计报告'
    '首次中断原因 Claude Code installation changed. 另有收尾等待超过 90 秒' = 'Claude Code 可执行文件路径'
    'Critical audit unavailable or stale.' = '关键连接审计'
    'Exception calling "EndInvoke": Insufficient independent ASN evidence. curl exit 28' = '运营商'
    'Observed a Windows DNS lookup related to the isolated proxy or Claude. query=images.unsplash.com match=event-pid' = 'images.unsplash.com'
    'Could not stop isolated DNS evidence collection.' = '停止旧记录采集失败'
    'Guard monitoring deadline exceeded. budgetMs=45000' = '整轮后台检查超时'
    'Unexpected proxy peer in ASN retry.' = '代理端点'
    'Conflicting BGP origin ASN evidence. fixture-secret' = '互相矛盾'
    'Clash no longer selects the approved node.' = '全局模式'
    'Windows permitted Claude to connect outside loopback' = '本机以外'
    'Proxy HTTPS exit-IP/country probe failed (curl exit 28)' = '超时'
    'Trusted network evidence changed: ASN' = '不一致'
    'Access denied: fixture-secret' = '未识别'
}
foreach ($case in $cases.Keys) {
    $display = (Show-GuardExit $case '测试' 6>&1 | Out-String)
    if (!$display.Contains($cases[$case]) -or !$display.Contains('建议') -or $display -match 'fixture-secret|EndInvoke|curl exit') { throw $case }
}
$app = [pscustomobject]@{ HasExited = $true; ExitCode = 0 }
$fakeWorker = [pscustomobject]@{ HasExited = $true; ExitCode = 0 }
$fakeWorker | Add-Member ScriptMethod WaitForExit { $true }
$normal = Wait-GuardApplication $app $fakeWorker ([IO.StringReader]::new('')) -Trial 6>&1 | Out-String
if ($normal -notmatch '正常退出' -or $normal -notmatch '许可已撤销') { throw 'Missing clean exit' }
$app.ExitCode = 3
$abnormal = Wait-GuardApplication $app $fakeWorker ([IO.StringReader]::new('')) -Trial 6>&1 | Out-String
if ($abnormal -notmatch '异常退出' -or $abnormal -notmatch '退出码 3') { throw 'Missing app error' }
'PASS: Chinese summaries, technical detail suppression, normal and abnormal exits.'
