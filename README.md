# Claude Proxy Guard for Windows · 社区版

让目标电脑上的 Codex 帮你安装和验收 Claude Desktop 的代理保护。适用于 **Windows PowerShell 5.1 x64、打包版 Claude Desktop、Clash Verge Rev 和具体的 Shadowsocks 节点**。

[下载安装包](https://github.com/waywayway1024/claude-proxy-guard-windows-community/releases/download/v2.6.0-rc.9/ClaudeProxyGuard-Community-v2.6.0-rc.9.zip) · [发布说明与校验值](https://github.com/waywayway1024/claude-proxy-guard-windows-community/releases/tag/v2.6.0-rc.9) · [完整教程](CODEX-INSTALL.md) · [安全说明](SECURITY.md) · [MIT](LICENSE)

**v2.6.0-rc.9 预发布，首次请在可恢复的独立 Windows 设备上测试。** 这是社区项目，与 Anthropic、OpenAI、Clash Verge Rev 无隶属关系。

## 安装前先选对节点

1. 在 Clash Verge Rev 的「订阅」页启用自己的可信配置。打开「代理」，切到「全局」，在 **GLOBAL 中直接点选具体 SS 节点**。不要选自动组、地区组、DIRECT 或 REJECT。仅支持无插件或简单 obfs，需可核对的稳定入口和出口。
2. 保留现有系统代理和 TUN 设置。给守卫预留本机 27897。确认有连接正通过该节点，延迟测试完成后连接可能已断开。
3. 阅读 [Clash 设置和节点选择步骤](CODEX-INSTALL.md#clash) 与 [验收报告模板](CODEX-INSTALL.md#report)。安装命令使用固定 rc.9，教程优先看主分支或发布页的独立附件。不要覆盖解压目录中的文件。

## 启动自动更新

从 rc.9 开始，双击原来的 **Claude（社区版代理保护）** 即可。没有可用更新时照常启动。有适配的新版本时，启动器会完成下载、校验、离线回归、备份和更新，然后继续启动。回归需要几分钟，Windows 管理员确认仍由本人处理。无需常驻服务或第二个快捷方式。

检查网络超时会沿用当前保护版本。已发现更新但校验或升级失败时停止本次启动，避免加载未确认的文件。原有 rc.8 用户需要先进行[一次性升级](CODEX-INSTALL.md#maintenance)。新设备直接安装 rc.9。

## 最简单的用法

在目标电脑打开 Codex，复制下面整段。无需登录本项目的 GitHub 账号。

> 请在我这台 Windows 电脑上安装并验收 Claude Proxy Guard 社区版。打开 https://github.com/waywayway1024/claude-proxy-guard-windows-community ，先读 GitHub 主分支的 AGENTS.md 和 CODEX-INSTALL.md，使用固定版本 v2.6.0-rc.9。请直接负责下载、核验、环境检查、排查、安装、试运行、启用和正式验收，不要只给我操作清单。发现其他版本就停下保护原环境。由我本人在本地窗口确认 UAC、审计、节点和出口；启动或关闭 Claude 前须征得我同意。不要读取聊天、索取密码或输出隐私信息。最后给出实际通过项、未验证项和恢复方法。

Codex 没有浏览器搜索结果时，直接打开 [rc.9 最新安装教程](https://github.com/waywayway1024/claude-proxy-guard-windows-community/blob/main/CODEX-INSTALL.md)。无需安装额外 Skill。若 Codex 只能在云端执行，必须先切换到能访问目标机桌面的本地会话。

## 你和 Codex 各自做什么

| 阶段 | Codex 和向导 | 设备使用者 |
|---|---|---|
| 下载 | 从固定标签取包，核对 SHA-256，解压到独立目录 | 确认设备可信、已有重要工作已保存 |
| 检测 | 检查 AppX、内核位置、端口、物理网络、旧安装与审计 | 使用自己的 Clash 和节点，完成需要的登录 |
| 登记 | 同账户提权，生成独立代理配置，验证出口，登记 WFP 阻断 | 核对入口、出口和 UAC。需要改变审计时单独确认 |
| 试运行与启用 | 验证异常自动关停，通过后建立社区版快捷方式 | 等启动后切换 Clash 模式，再恢复原全局节点 |
| 正式验收 | 检查文件、运行会话、续期、退出和故障记录 | 从新快捷方式启动，决定是否进行第二次正式关停测试 |

不能全自动替你批准系统权限、接受陌生节点或核实出口。准备好一个独立确认过的稳定出口。没有自己的节点、需要其他协议或服务商频繁更换出口时，请先停止。

## 社区版与其他部署隔离

本仓库不包含个人版安装包、配置、日志或历史仓库。社区版固定安装在 `%ProgramFiles%\ClaudeProxyGuardCommunity\Strict`，使用独立的安装标识、控制管道、WFP 策略和桌面入口 **Claude（社区版代理保护）**。仅提供严格模式。发现其他版本时停止，不支持并行部署或覆盖迁移。不要跨项目复制更新文件。

桌面程序的临时网络许可仅允许 TCP 127.0.0.1:27897（代理）和 127.0.0.1:8001（本地预览）。许可撤销后两项同时失效。请只使用可信的本地预览服务。独立代理仅连接经确认的入口。发生节点变化或关键验证失败时尝试撤权、关停并锁定。保护范围有边界，详见 [安全说明](SECURITY.md)。

## 安装前须知

- 登记将设置持久 Windows Filtering Platform 阻断。原快捷方式可能无法联网。请保留包目录，按 [恢复和卸载](CODEX-INSTALL.md#6-恢复和卸载) 操作。
- 明文凭据保存在本机受限目录，管理员和 SYSTEM 可读。检测出口会访问第三方服务。连接审计影响整机，可能增加安全日志。
- 不自动更改 TUN、系统代理、IPv6、DNS、浏览器或订阅，不捆绑 Claude、Clash 或代理服务。缺少外部依赖时先核对官方来源及设备策略。
- 此项目不能保证所有流量和子进程都受保护。正式实机效果取决于每台电脑的验收结果。

## 开发验证

普通权限 Windows PowerShell 5.1 在独立源码副本中运行 `.\Test-Candidate.ps1 -Full`。默认套件使用临时数据和测试进程。单独的管理员测试涉及真实 WFP、审计或抓包，未经单独授权不要执行。

## 发布维护

自动更新只认本仓库 main 分支的 `update-channel.json`。每条记录明确允许一个起始版本升级到一个更高版本，发布 Release 本身不会触发安装。首次发布通道为空。

1. 在新版本同步启动器中的版本常量、下载脚本、报告和文档。保留 Test-AndUpdateStrict.ps1 的参数约定。按当前版本生成独立的 ZIP 和 sha256.json，后者列出所有文件的 path、candidate 和原版本 baseline。包内只允许项目根目录、skill 和 tests 中的源码、文档及 LICENSE，通道文件留在仓库外层，不放进安装包。
2. 完成独立测试和真实升级验收。将附件发布到同仓库标签，核实匿名下载结果、SHA-256 以及 9 个运行文件的基准，保留旧附件。
3. 最后在通道的 updates 数组中加入对象，from 和 to 使用带 v 的完整版本号，zip 和 manifest 使用对应公开附件的 64 位大写 SHA-256。每个 from 只保留一条记录。保留历史路径让落后多个版本的电脑逐次启动升级。不要把未验收的候选版自动推送给用户。
