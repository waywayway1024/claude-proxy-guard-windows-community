# 社区版严格模式

请阅读 [完整安装与验收手册](CODEX-INSTALL.md)。优先由一次向导推进，以下为需要人工排查时的单步入口。

在解压根目录使用普通权限 Windows PowerShell 5.1。先执行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-Setup.ps1 -Action Inspect`。只能一次替换一个动作。CheckAdmin 为提权复查，Setup 为登记，Trial 为真实故障试验，Activate 为启用，Uninstall 为卸载。每次后重新 Inspect。

审计状态为 Unknown 时停止猜测。管理员授权后查询 `auditpol.exe /get /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}"`，仅在明确 Disabled 时由本人决定是否启用成功审计。恢复步骤见手册第 6 节。
