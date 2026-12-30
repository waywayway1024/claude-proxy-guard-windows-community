# 目标机 Codex 安装与验收手册

适用项目为 [waywayway1024/claude-proxy-guard-windows-community](https://github.com/waywayway1024/claude-proxy-guard-windows-community)，版本为 **v2.6.0-rc.9 社区预发布版**。请使用用户当前 Windows 桌面。云端执行环境无法替代目标机。

## 1. 给 Codex 的任务

> 请在我这台 Windows 电脑上安装并验收 Claude Proxy Guard 社区版。打开 https://github.com/waywayway1024/claude-proxy-guard-windows-community ，先读 AGENTS.md 和 CODEX-INSTALL.md，使用固定版本 v2.6.0-rc.9。请直接负责下载、核验、环境检查、排查、安装、试运行、启用和正式验收，不要只给我操作清单。发现其他版本就停下保护原环境。由我本人在本地窗口确认 UAC、审计、节点和出口；启动或关闭 Claude 前须征得我同意。不要读取聊天、索取密码或输出隐私信息。最后给出实际通过项、未验证项和恢复方法。

## 2. 从 GitHub 下载

使用目标机普通账户的 **64 位 Windows PowerShell 5.1**。先读 [AGENTS.md](AGENTS.md)、[SECURITY.md](SECURITY.md) 和 [发布说明](https://github.com/waywayway1024/claude-proxy-guard-windows-community/releases/tag/v2.6.0-rc.9)。命令应由 Codex 逐段执行。无需 Git、GitHub 账号、Python、Node 或额外 Codex 技能。

下面的命令只下载、核验并解压，不启动 Claude。它从固定标签下载可阅读的脚本，核对发布页显示的脚本 SHA-256，再由脚本同时核对 ZIP 内置预期摘要和发布附件中的摘要。若系统策略禁止执行，请遵守设备策略。不要使用来源不明的代理下载站。

```powershell
$ErrorActionPreference = 'Stop'
$work = Join-Path $env:LOCALAPPDATA ('GuardDownload-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Set-Location -LiteralPath $work
$repo = 'waywayway1024/claude-proxy-guard-windows-community'
$tag = 'v2.6.0-rc.9'
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/tags/$tag"
if ($release.tag_name -cne $tag -or $release.draft -or $release.body -notmatch 'Bootstrap SHA256 = ([A-Fa-f0-9]{64})') { throw '无法核实发布说明' }
$pin = $Matches[1]
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/$repo/$tag/Get-Community.ps1" -OutFile .\Get-Community.ps1
if ((Get-FileHash .\Get-Community.ps1 -Algorithm SHA256).Hash -ne $pin) { throw '下载脚本校验失败' }
Get-Content -LiteralPath .\Get-Community.ps1 -Encoding UTF8
```

确认脚本与预期一致，继续运行。不要把下载的字符串送给 Invoke-Expression。保留解压路径用于复查与卸载。

```powershell
$package = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Get-Community.ps1 -DownloadOnly
if ($LASTEXITCODE -ne 0 -or !$package) {throw '下载或校验未完成'}
Set-Location -LiteralPath $package
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Start-Setup.ps1 -Action Inspect
```

断网、GitHub 限流或无法下载脚本时，可用可信设备提供的同版 ZIP 和 .sha256。独立从发布说明取得 ZIP 摘要，三者一致才可解压到全新非共享本地目录。进入包根重新 Inspect。不要使用 Source code 自动压缩包替代发布附件。

## 3. 处理环境差异

先看 Version、Stage、ExistingInstall 和 NextStep。不要输出原始用户目录、账户、完整进程参数、凭据、节点、IP、配置文件或诊断日志。缺少信息时优先读取脱敏状态。按下表修复一个问题后重新检查。

| 检测结果 | 处理 |
|---|---|
| OtherInstallation / ExistingOrLegacy / ReviewExisting | 停止。已有其他部署、规则或快捷方式。不要覆盖、迁移、清空、卸载或绕开检查。 |
| WaitForIdle / PortInUse | 由用户保存工作并正常退出 Claude，核对 27897 的占用。不要结束不明进程。 |
| UsePowerShell51 / CheckClaude / CheckCurl | 需要 64 位 Windows PowerShell 5.1、唯一已注册的打包版 Claude Desktop 和系统 curl。缺失软件先说明影响并经用户同意后从官方渠道安装。登录由本人完成。 |
| CheckRoute / ConfigMissing | 核实可用的物理 IPv4 默认路由。检查当前账户 Clash Verge Rev 生成的 clash-verge.yaml 是否位于 APPDATA 下 io.github.clash-verge-rev.clash-verge-rev 目录。不要猜路径或复制他人订阅。 |
| SelectGlobal / RenameNode / UnsupportedProfile | 请用户选择全局模式下自己的具体 Shadowsocks 节点，支持无插件或简单 obfs。支持多行或简单扁平单行定义，不支持自动组、链式、复杂 YAML、任意协议。不要删掉安全选项来通过检查。 |
| ControlPipeUnavailable / MultiplePipes / CorePathUnverified | 确认只运行一个可验证的 Clash 控制实例。支持标准目录、LocalSystem 服务内核、机器级注册且目录权限合格的自定义目录。不要开放外部控制端口或降低 ACL。 |
| NoActiveSocket / Mismatch / InvalidIngress | 请用户在 Clash 中测试该节点并保持经过它的有效连接，再核对入口。不能通过同端口的其他连接推断入口。 |
| ConfirmWithProvider | 域名节点由本人通过服务商独立确认真实入口 IPv4。不得猜测、代填或把出口当入口。 |
| CheckAdmin / ReviewAudit | 向导会请求同账户 UAC 复查。仅在其他前提通过且审计确实关闭时，本人可输入 ENABLE 单独开启连接成功审计。提前记录原值。 |
| ReviewUnknown / Unknown / ReadFailed | 经授权执行下方 CheckAdmin 在本机复核，仍无法确认就停止。 |
| New 且 ReviewSetup | 可以进入登记。既有社区版只能按本次已确认的登记状态继续。 |

需要时从包根执行管理员只读复查。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-Setup.ps1 -Action CheckAdmin
```

## 4. 在可见的普通权限窗口启动一次向导

先确认本机用户已了解影响并同意继续。若 Codex 终端无法交互，请打开正常可见的本地窗口并等待用户操作，禁止捕捉敏感输入。下面一段只执行一次，保留引号以支持中文和空格路径。

```powershell
$wizard = (Resolve-Path -LiteralPath .\Install-Community.ps1).Path
Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList ('-NoProfile -NoExit -ExecutionPolicy Bypass -File "' + $wizard + '"') -WindowStyle Normal
```

1. **Setup**。本人确认 YES 并处理同账户 UAC。脚本再次检查环境。连接审计影响整机，会增加安全日志。登记将把节点凭据以明文写入管理员和 SYSTEM 可读的隔离目录，并写入持久 WFP 阻断。入口核对后由用户输入 INSTALL。核实外部出口 IPv4、ASN 和国家，再由本人输入出口地址。没有独立依据时取消。切勿把确认值贴到对话。
2. **Trial**。应看到 PendingTrial。保存工作，获准后由本人确认真实启动和自动关停。等 Claude 完全启动，再从 Clash 全局模式切换到规则模式，直到自动关停。恢复原全局节点，按本地提示结束这一步。试验阶段没有正式监督，勿处理敏感业务。只认 TrialPassed。TrialFailed 时不启用，不伪造记录。
3. **Activate**。通过后本人确认创建「Claude（社区版代理保护）」快捷方式。状态应为 Active。中途取消可以重新运行向导，按现有状态继续。MissingShortcut、Removing、持续失败或状态不一致时先查明原因。

## 5. 正式验收

向导退出后由 Codex 重新运行 Inspect。Active 只代表登记已启用。执行以下只读检查。

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Verify-Community.ps1
```

静态检查比较九个运行文件、快捷方式与 Desktop 和 Code 路径。静态通过后，逐项核实下列事实。

- 经同意从新快捷方式开始正式会话。检查独立代理只监听 127.0.0.1:27897，实际状态进入 Monitoring。确认 Broker、代理、独立监督存在，跨过 60 秒许可窗口并看到至少两次新检查。不得发送消息或进入聊天内容。
- 由本机管理员只读核对 WFP。根据 skill/ClaudeGuardWfpPaths.cs 对照启动前、会话中和退出后的程序、地址、协议、端口和动作。Desktop 临时许可仅指向 TCP 127.0.0.1 的 27897 和 8001，确认许可前后均无预览放行、会话中不允许其他地址的 8001。探测程序仍只通过回环 27897，隔离代理仅指向批准入口。核实 IPv4 和 IPv6 持久阻断。只看普通防火墙面板不够。无法核实则写未验证。
- 由用户正常退出。检查本次报告、许可撤销、代理和进程停止、端口关闭、持久阻断仍在。出现直连、意外外联、无法确认撤权或审计缺口，暂停使用并保留本地证据。没有实际使用 Code 时单列未验证。
- 必须另获同意才开第二次正式会话做故障测试。确保没有重要工作，再由用户切换 Clash 模式，核实 LOCKDOWN、撤权与自动关停。恢复原节点，按快捷方式提示人工解锁。不要自动重置信任基准。抓包不是默认步骤。
- 给用户逐项报告「通过、失败、未验证、不适用」，包括版本校验、环境变更、试运行、静态检查、正式续期、正常退出、异常关停、恢复和未验证项。缺少正式会话证据时写“已启用，正式验收待完成”。不要作绝对无泄漏承诺。

## 6. 恢复和卸载

登记后未完成启用时持久阻断仍可能生效。不要先手删文件。仅在用户明确要求撤销本社区版登记、了解移除阻断的影响且已退出受保护会话后运行以下命令，由本人确认 REMOVE。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-Setup.ps1 -Action Uninstall
```

再次 Inspect 核对社区版登记消失。告知用户日志和更新备份仍保留。卸载不会自动恢复 Windows 审计、Clash 或其他用户设置。仅在原来关闭、本次确实启用且无其他依赖时，经本人另行同意在管理员窗口运行 `auditpol.exe /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /success:disable`，随后用 /get 核对。不要覆盖其他审计子类别。

<a id="maintenance"></a>
## 已安装的电脑如何更新

### rc.9 及以后

平时双击桌面 **Claude（社区版代理保护）** 即可。用普通权限启动，先退出正在运行的 Claude 和其他保护窗口。试运行、已提权启动和卸载中的安装不会触发自动升级。

- 没有适用于当前版本的升级路径时，照常进入保护启动。通道请求超时（约 4 秒）或网络不可达时提示一次并使用原版本，原有代理、锁定和出口检查仍有效。
- 有适配版本时，自动下载并核验附件、运行完整离线回归、申请同账户 UAC、备份和更新 9 个运行文件。回归通常需要数分钟，请勿重复双击。Windows 可能分别为更新和正常保护弹出权限请求。升级成功后自动进入新版，单次启动最多升级一次。
- 取消 UAC、附件失败、清单不匹配或未能确认升级结果时，本次不启动 Claude。不要改用原始 Claude 快捷方式。关闭更新窗口后重试。如果出现未完成恢复提示，请保留 Updates 备份和 last-update.log，先核实恢复状态。失败时可能只留下下载缓存，不能据此判断安装完成。
- 自动升级不执行真实 WFP 集成测试，不改变用户批准的节点和出口基准。升级后按第 5 节复核实际会话。

### rc.8 一次性接入

rc.8 启动器没有自动检查代码。仅当用户明确要求升级已有社区版，且原版运行文件能与 rc.8 发布清单匹配时，才执行以下维护流程。更旧版本和其他部署应停下核对，不要直接覆盖。

把下面这段发给目标机的本地 Codex 即可。

> 请把这台电脑已有的 Claude Proxy Guard Windows 社区版 rc.8 升级到 rc.9，接入启动自动更新。按 https://github.com/waywayway1024/claude-proxy-guard-windows-community/blob/v2.6.0-rc.9/CODEX-INSTALL.md 的维护章节执行，保留现有配置和备份。发现非社区安装、文件不符、Claude 正在运行或已有保护会话时停下。由我确认 UAC，验收启动前先征得我同意。

按照本文前面的下载步骤得到 `$package`、`$release`、`$repo` 和 `$tag`。使用干净的本地目录，保持 package 内文件不变。只下载并解压，跳过首次登记、试运行和激活。在同一个普通 Windows PowerShell 5.1 窗口执行以下命令。

```powershell
if ($tag -cne 'v2.6.0-rc.9' -or $release.body -notmatch 'Manifest SHA256 = ([A-F0-9]{64})') { throw '无法核实升级清单' }
$digest = $Matches[1]
$review = Join-Path (Split-Path $package -Parent) 'review'
New-Item -ItemType Directory -Path $review | Out-Null
$manifest = Join-Path $review 'sha256.json'
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$repo/releases/download/$tag/sha256.json" -OutFile $manifest
if ((Get-FileHash -LiteralPath $manifest).Hash -cne $digest) { throw '清单校验失败' }
$driver = Join-Path $package 'Test-AndUpdateStrict.ps1'
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $driver -ExpectedManifest $digest
if ($LASTEXITCODE -ne 0) { throw '检查失败，停止升级' }
```

确认安装归属、版本、空闲状态和审核结果后继续。自动流程和以下命令均使用 Defer 跳过需要单独授权的真实 WFP 测试。请勿用提权窗口代替普通阶段。

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $driver -Apply -ExpectedManifest $digest -WfpTests Defer
if ($LASTEXITCODE -ne 0) { throw '升级未确认，请检查恢复状态' }
```

核对安装目录 last-update.log 的成功标记和 RestoreId，检查实际安装的 9 个运行文件与清单 candidate 摘要一致，保留原始备份。经同意后打开社区快捷方式并按第 5 节验收。出现失败时先检查事务是否已自动恢复。不得删除 .paused 标记、清空锁、重设出口或自行解除阻断。
