# Claude Proxy Guard for Windows · 社区版

让目标电脑上的 Codex 帮你安装和验收 Claude Desktop 的代理保护。适用于 **Windows PowerShell 5.1 x64、打包版 Claude Desktop、Clash Verge Rev 和具体的 Shadowsocks 节点**。

[下载安装包](https://github.com/waywayway1024/claude-proxy-guard-windows-community/releases/download/v2.6.0-rc.8/ClaudeProxyGuard-Community-v2.6.0-rc.8.zip) · [发布说明与校验值](https://github.com/waywayway1024/claude-proxy-guard-windows-community/releases/tag/v2.6.0-rc.8) · [完整教程](CODEX-INSTALL.md) · [安全说明](SECURITY.md) · [MIT](LICENSE)

**v2.6.0-rc.8 预发布，首次请在可恢复的独立 Windows 设备上测试。** 这是社区项目，与 Anthropic、OpenAI、Clash Verge Rev 无隶属关系。

## rc.8 同步内容

本版合入 v2.6.0 稳定版的 B01–B08 修复，保留社区版独立部署和单端口许可。重点包括 WFP 许可释放结果、关停与解锁顺序、恢复凭据校验、升级前文件核验、进程身份关联与会话终审。进程快速退出或 PID 重用造成的身份缺口仍需报告，不把辅助关联当作完整证明。

新设备按下面的指令操作。已有 rc.7 的设备请保留现有部署，阅读 [维护边界](CODEX-INSTALL.md#maintenance)。首次安装向导不会自动升级旧安装。

## 最简单的用法

在目标电脑打开 Codex，复制下面整段。无需登录本项目的 GitHub 账号。

> 请在我这台 Windows 电脑上安装并验收 Claude Proxy Guard 社区版。打开 https://github.com/waywayway1024/claude-proxy-guard-windows-community ，先读 AGENTS.md 和 CODEX-INSTALL.md，使用固定版本 v2.6.0-rc.8。请直接负责下载、核验、环境检查、排查、安装、试运行、启用和正式验收，不要只给我操作清单。发现其他版本就停下保护原环境。由我本人在本地窗口确认 UAC、审计、节点和出口；启动或关闭 Claude 前须征得我同意。不要读取聊天、索取密码或输出隐私信息。最后给出实际通过项、未验证项和恢复方法。

Codex 没有浏览器搜索结果时，直接打开 [固定版本教程](https://github.com/waywayway1024/claude-proxy-guard-windows-community/blob/v2.6.0-rc.8/CODEX-INSTALL.md)。无需安装额外 Skill。若 Codex 只能在云端执行，必须先切换到能访问目标机桌面的本地会话。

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

正式会话为受保护的桌面程序临时允许本机 TCP 27897，不额外放行本机预览端口。独立代理仅连接经确认的入口。发生节点变化或关键验证失败时尝试撤权、关停并锁定。保护范围有边界，详见 [安全说明](SECURITY.md)。

## 安装前须知

- 登记将设置持久 Windows Filtering Platform 阻断。原快捷方式可能无法联网。请保留包目录，按 [恢复和卸载](CODEX-INSTALL.md#6-恢复和卸载) 操作。
- 明文凭据保存在本机受限目录，管理员和 SYSTEM 可读。检测出口会访问第三方服务。连接审计影响整机，可能增加安全日志。
- 不自动更改 TUN、系统代理、IPv6、DNS、浏览器或订阅，不捆绑 Claude、Clash 或代理服务。缺少外部依赖时先核对官方来源及设备策略。
- 此项目不能保证所有流量和子进程都受保护。正式实机效果取决于每台电脑的验收结果。

## 开发验证

普通权限 Windows PowerShell 5.1 在独立源码副本中运行 `.\Test-Candidate.ps1 -Full`。默认套件使用临时数据和测试进程。单独的管理员测试涉及真实 WFP、审计或抓包，未经单独授权不要执行。
