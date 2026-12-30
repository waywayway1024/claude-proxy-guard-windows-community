param([switch]$Supervisor, [int]$ProxyId, [long]$ProxyStart, [switch]$Broker, [guid]$PipeId, [int]$ControllerId, [long]$ControllerStart, [switch]$Trial)

$script:StrictDirectory = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'

if (!$Broker -and !$Supervisor) { . (Join-Path $PSScriptRoot 'ClaudeGuardMihomo.ps1') }

function Show-GuardExit([string]$Message, [string]$Stage) {
    $retry = '网络恢复后，重新打开桌面的「Claude（社区版代理保护）」。'
    $check = '请保留这个窗口，按下面的时间查看保护日志。'
    $reason, $action = switch -Regex ($Message) {
        'Critical audit' {
            '关键连接审计不可用或超过时限，无法继续核实联网路径。'; '请检查安全日志、磁盘空间和审计文件占用，保留故障摘要后按原流程验证。'; break
        }
        'Clash no longer selects|Clash must be|请将 Clash' {
            'Clash 不在全局模式，或当前节点不是指定节点。'; '切回全局模式并选中安装时批准的节点，再从保护快捷方式启动。'; break
        }
        'Mihomo API|Mihomo control pipe' {
            '保护程序无法联系 Clash，没能确认当前节点。'; '检查 Clash 是否正在运行，等它恢复后再启动。'; break
        }
        'Observed a Windows DNS lookup' {
            $site = if ($Message -match 'query=([a-z0-9_.-]{1,254})(?:\s|$)' -and $Matches[1] -ne 'unavailable') { "（$($Matches[1])）" }
            "检测到系统域名查询$site，无法确认它是否经过指定代理。"; '如果打开图片或网页时反复退出，请记下触发它的操作。'; break
        }
        'Could not stop isolated DNS evidence collection' {
            'DNS 审计轮换时停止旧记录采集失败，无法确认这一段的查询路径。'; '请按时间核对日志中的停止错误码。此错误本身无法证明发生了直连。'; break
        }
        'DNS evidence|DNS and process evidence|DNS route|DNS trace' {
            '系统的域名查询记录采集失败，保护程序无法完成检查。'; '重新启动保护快捷方式。若再次发生，请按时间查看日志。'; break
        }
        'permitted Claude to connect outside loopback' {
            'Windows 放行了 Claude 通往本机以外的连接。'; '先不要重启 Claude，请检查防直连规则和本次连接记录。'; break
        }
        'WFP lease release|Guard supervisor release unconfirmed' {
            '临时联网许可撤销未确认。'; '请暂停使用，保留锁定状态并核查监督进程和许可记录。'; break
        }
        'Guard supervisor|GuardWatch' {
            '独立监督进程未通过验证、已退出或未及时应答。'; '请核对保护日志。如更新后反复出现，请先回退程序版本，保留原锁定状态。'; break
        }
        'Guard monitoring deadline exceeded' {
            '整轮后台检查超时，未能及时确认网络状态。'; '查看最近一次成功检查和超时记录，核对系统是否刚从休眠恢复。'; break
        }
        'Unexpected proxy peer' {
            '检查请求连接的代理端点与预期不一致。'; '请先核对专用代理监听端口及进程，不要更换信任基准。'; break
        }
        'Conflicting BGP origin ASN evidence' {
            '出口运营商的 ASN 查询结果互相矛盾。'; '请核对各来源返回的 ASN，保留原信任基准。'; break
        }
        'Trusted network evidence changed|Conflicting BGP' {
            '出口或网络配置与批准的记录不一致，或不同来源的结果互相矛盾。'; '请先核对已批准节点和出口信息，不要直接更换信任基准。'; break
        }
        'ASN|BGP origin' {
            '没能查清出口 IP 属于哪家网络运营商，无法确认出口是否符合要求。'; $retry; break
        }
        'curl exit 28|probe exceeded|timed out within' {
            '出口检查超时，未能确认当前的公网 IP 和国家。'; $retry; break
        }
        'curl exit 35|handshake' {
            '检查出口时，加密连接没有建立成功。'; $retry; break
        }
        'exit-IP|Proxy HTTPS|Proxy IPv4|exit probe' {
            '代理出口检查没有返回可验证的结果。'; $retry; break
        }
        'isolated proxy|isolated listener|pinned ingress' {
            '专用代理已停止，或它的端口、配置、联网许可发生异常。'; '确认 Clash 运行正常，再从保护快捷方式启动。'; break
        }
        'still running after desktop exit' {
            '桌面端退出后，Claude Code 超过 2 秒仍未退出。'; '等 Claude 相关进程全部退出后再启动。'; break
        }
        '上一轮保护仍在收尾' {
            '上一轮保护仍在收尾。'; '请稍候再启动。'; break
        }
        '没有权限读取保护会话锁' {
            '没有权限读取保护会话锁。'; '请检查安装目录权限。'; break
        }
        '保护会话锁读取失败' {
            '保护会话锁读取失败。'; '请核对退出记录中的系统错误码。'; break
        }
        'Close Claude|Claude is already running|请先退出 Claude' {
            '检测到已有 Claude 进程。'; '请先保存工作并从托盘完全退出 Claude，再打开保护快捷方式。'; break
        }
        'publisher verification|Unexpected Claude Code .*link|Unexpected Claude Code link' {
            'Claude Code 的数字签名或安装路径未通过检查。'; '请确认官方更新已完成。若仍失败，请检查安装文件。'; break
        }
        'Claude Code installation changed' {
            'Claude Code 可执行文件路径发生变化，可能正在更新。'; '等待更新完成，核对新增路径和签名，再通过保护快捷方式验证。'; break
        }
        'Claude package changed|Claude changed during preflight' {
            'Claude 桌面应用包发生变化，可能正在更新。'; '核对桌面应用版本和保护路径后再启动。'; break
        }
        'Claude.*changed|package.*incomplete|package was not found|package could not be identified' {
            'Claude 的安装文件有变化或未找到，可能正在更新。'; '等更新完成，确认 Claude 已安装后再从保护快捷方式启动。'; break
        }
        'Strict unlock failed' {
            '本次解锁没有通过。'; '请按解锁窗口给出的原因处理，再重新打开保护快捷方式。'; break
        }
        '用户取消|cancel.*user|user.*cancel|操作被取消' {
            'Windows 管理员授权已取消。'; '重新打开保护快捷方式，在管理员提示中选择“是”。'; break
        }
        'LOCKDOWN|Trusted state' {
            '保护状态仍被锁定，或无法读取可信记录。'; '从保护快捷方式重新验证。若仍失败，请检查保护日志。'; break
        }
        'Get-ClaudeGuardIPv6Evidence' {
            '保护程序没有加载 IPv6 检查组件。'; '请检查保护程序的安装文件是否完整。'; break
        }
        'Kill.*(Access is denied|拒绝访问)' {
            'Windows 拒绝结束进程，无法确认相关程序已关闭。'; '请在任务管理器中检查 Claude 是否仍在运行。'; break
        }
        'Access is denied|拒绝访问' {
            'Windows 拒绝了保护程序的操作。'; '请确认已允许管理员授权，并检查保护文件权限。'; break
        }
        'WFP|filter|firewall' {
            'Windows 网络保护规则未能通过检查。'; '请先检查保护规则，不要绕过快捷方式启动。'; break
        }
        'desktop process acknowledgement' {
            '桌面进程身份未通过启动确认。'; '请确认旧会话已结束，核对桌面应用路径和启动记录。'; break
        }
        '联网许可已撤销，审计收尾超过' {
            '联网许可已撤销，等待审计报告超过时限。'; '请等待报告生成，按会话时间核对最终结果。'; break
        }
        '保护进程未能在 90 秒内结束' {
            '等待保护程序收尾超过 90 秒，最终结果尚未确认。'; $check; break
        }
        'broker|pipe|Controller|保护进程|acknowledgement' {
            '保护进程通信中断、等待超时或没有正确回应。'; '确认 Claude 和上一次保护窗口都已关闭，再重新启动。'; break
        }
        default { '保护程序遇到未识别的错误，暂时无法确定具体原因。'; $check }
    }
    Write-Host ("{0}  {1}" -f (Get-Date -Format 'MM-dd HH:mm:ss'), $Stage) -ForegroundColor Yellow
    Write-Host "原因  $reason"
    if ($Message -match '另有收尾等待超过') { Write-Host '审计收尾另已超过等待时限，请查看最终报告。' }
    Write-Host "建议  $action" -ForegroundColor Cyan
}

function Read-GuardLine($Reader, [int]$TimeoutSeconds, [switch]$ShowChecks) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $remaining = $TimeoutSeconds * 1000 - $timer.ElapsedMilliseconds
        $line = $Reader.ReadLineAsync()
        if ($remaining -le 0 -or !$line.Wait([int]$remaining) -or $null -eq $line.Result) {
            throw 'Strict broker disconnected or timed out.'
        }
        if (!$ShowChecks) { return $line.Result }
        if ($line.Result -clike 'WARN: *') { Write-Warning $line.Result.Substring(6) }
        elseif ($line.Result -clike 'STATUS: *') { Write-Host $line.Result.Substring(8) }
        else { return $line.Result }
    }
}

function Start-GuardApplication($Reader, $Writer, [scriptblock]$Launch) {
    $reply = Read-GuardLine $Reader 75 -ShowChecks
    if ($reply -cne 'READY') { throw "Strict startup denied: $reply" }
    Write-Host '正在启动 Claude。'
    $app = & $Launch
    if ($app -isnot [Diagnostics.Process]) { throw 'Guarded application did not return a process.' }
    try { $Writer.WriteLine([string]$app.Id) }
    catch {
        if (!$app.HasExited) { $app.Kill() }
        throw
    }
    $app
}

function Show-GuardStatusLine([string]$Text) {
    $color = switch -Regex ($Text) {
        '^\[危险\]' { 'Red' }
        '^\[警告\]' { 'Yellow' }
        '^\[提示\]' { 'Cyan' }
        '^\[正常\]' { 'Green' }
    }
    if ($color) { Write-Host $Text -ForegroundColor $color } else { Write-Host $Text }
}

function Wait-GuardApplication($App, $Worker, $Reader, [switch]$Trial) {
    $failure = $null
    $firstCause = $null
    $releasedForAudit = $false
    $reply = $Reader.ReadLineAsync()
    while (!$Worker.HasExited) {
        if ($reply.IsCompleted -and $reply.Result -clike 'WARN: *') {
            Write-Warning $reply.Result.Substring(6)
            $reply = $Reader.ReadLineAsync()
        }
        if ($reply.IsCompleted -and $reply.Result -clike 'STATUS: *') {
            if ($reply.Result -ceq 'STATUS: 联网许可状态 已撤销，正在整理进程审计。') { $releasedForAudit=$true }
            if ($reply.Result.StartsWith('STATUS: 首次中断原因 ')) {
                if (!$firstCause) { $firstCause = $reply.Result.Substring(8) }
            } else { Show-GuardStatusLine $reply.Result.Substring(8) }
            $reply = $Reader.ReadLineAsync()
        }
        if ($App.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($Trial -and $App.HasExited) { Write-Output ("Trial app exit code: $($App.ExitCode)") }
    $exitTimer = [Diagnostics.Stopwatch]::StartNew()
    $finishingAudit = $false
    while (!$Worker.WaitForExit(100)) {
        if ($reply.IsCompleted -and $reply.Result -clike 'DENIED: *') {
            $failure = $reply.Result
            break
        }
        if ($reply.IsCompleted -and $reply.Result -clike 'WARN: *') {
            Write-Warning $reply.Result.Substring(6)
            $reply = $Reader.ReadLineAsync()
        }
        if ($reply.IsCompleted -and $reply.Result -clike 'STATUS: *') {
            $finishingAudit = $true
            if ($reply.Result -ceq 'STATUS: 联网许可状态 已撤销，正在整理进程审计。') { $releasedForAudit=$true }
            if ($reply.Result.StartsWith('STATUS: 首次中断原因 ')) {
                if (!$firstCause) { $firstCause = $reply.Result.Substring(8) }
            } else { Show-GuardStatusLine $reply.Result.Substring(8) }
            $reply = $Reader.ReadLineAsync()
        }
        if (!$finishingAudit -and $exitTimer.ElapsedMilliseconds -ge 20000) {
            Write-Host '正在等待保护进程完成最后一次网络检查，尚未确认许可撤销。'
            $finishingAudit = $true
        }
        # Extra time applies only after confirmed revocation, never to a live lease.
        $limitSeconds=if ($releasedForAudit) { 180 } else { 90 }
        if ($exitTimer.ElapsedMilliseconds -ge $limitSeconds*1000) {
            if ($firstCause) { throw "$firstCause。另有收尾等待超过 $limitSeconds 秒，详见保护日志。" }
            if ($releasedForAudit) { throw '联网许可已撤销，审计收尾超过 180 秒，报告结果待核实。' }
            throw '保护进程未能在 90 秒内结束，请查看保护日志。'
        }
    }
    if ($failure -clike 'DENIED: *') { throw ('保护程序结束了 Claude 会话：' + $failure.Substring(8)) }
    try {
        while ($reply.Wait(1000)) {
            $failure = $reply.Result
            if ($failure -clike 'WARN: *') { Write-Warning $failure.Substring(6) }
            elseif ($failure -clike 'STATUS: 首次中断原因 *') {
                if (!$firstCause) { $firstCause = $failure.Substring(8) }
            }
            elseif ($failure -clike 'STATUS: *') { Show-GuardStatusLine $failure.Substring(8) }
            else { break }
            $reply = $Reader.ReadLineAsync()
        }
    } catch {}
    if ($Worker.ExitCode -ne 0 -or !$App.HasExited) {
        if ($failure -clike 'DENIED: *') { throw ('保护程序结束了 Claude 会话：' + $failure.Substring(8)) }
        if ($firstCause) { throw "$firstCause。未收到完整收尾结果，请查看保护日志。" }
        throw '保护进程意外结束，未返回具体原因。请查看保护日志。'
    }
    if ($App.ExitCode -eq 0) {
        Write-Host 'Claude 已正常退出（退出码 0），临时联网许可已撤销。可以关闭此窗口。' -ForegroundColor Green
    } else {
        Write-Host "Claude 异常退出（退出码 $($App.ExitCode)），临时联网许可已撤销。" -ForegroundColor Yellow
        Write-Host '保护检查已完成，未收到保护程序强制关停的报告。请从保护快捷方式重新启动。'
    }
}

function Import-GuardSupervisorLog([string]$Directory, [string]$Session) {
    foreach ($file in Get-ChildItem -LiteralPath $Directory -Filter 'supervisor-*.log' -File -ErrorAction Stop) {
        if ($file.Name -cnotmatch '^supervisor-([0-9a-f]{32})\.log$') { continue }
        $watchId = $Matches[1]
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected supervisor log link.' }
        $archive = Join-Path $Directory 'SupervisorArchive'
        $null = [IO.Directory]::CreateDirectory($archive)
        if ([IO.File]::GetAttributes($archive) -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected archive link.' }
        $details = @{ SupervisorId = $watchId; ModifiedUtc = $file.LastWriteTimeUtc.ToString('o'); Bytes = $file.Length }
        # Retain the original file. Never relay arbitrary log text into the UI.
        if ($file.Length -le 1024 -and [IO.File]::ReadAllText($file.FullName) -match '^([0-9T:.Z-]+) supervision lost; verify lockdown(?: close=([0-9A-F]{8}|unknown))?$') {
            $details.LostUtc = $Matches[1]
            if ($Matches[2]) { $details.WfpCloseStatus = $Matches[2] }
        }
        Write-GuardEvidence $Directory $Session 'SupervisorInterrupted' $details -RequireWrite
        [IO.File]::Move($file.FullName, (Join-Path $archive $file.Name))
        Write-Warning '已归档独立监督中断记录，请核对会话证据。'
    }
}

# Called only while the elevated caller owns strict-session.lock. Cover legacy
# Ready + session.json and interruption between proxy creation and preflight.
function Read-GuardOwnedState([string]$Directory,[string]$IsolationDirectory) {
    $module = Get-Module ClaudeGuardStrict
    if (!$module) { throw 'Strict state module missing.' }
    & $module {
        param($dir,$iso)
        $record = Read-StrictState $dir
        $stale = $false
        if ($record.Status -ceq 'Ready') {
            try {
                $null = [IO.File]::GetAttributes((Join-Path $iso 'session.json'))
                $stale = $true
            } catch [IO.FileNotFoundException] { } # Only a missing file means no residue.
        }
        if ($record.Status -ceq 'Monitoring' -or $stale) {
            Write-StrictState $dir 'LOCKDOWN' $record.Baseline
            $reason = if ($stale) { 'ResidualProxyConfig' } else { 'InterruptedSession' }
            Write-StrictEvent $dir $reason $record.Baseline $null @{ Status='LOCKDOWN' }
            $record.Status = 'LOCKDOWN'
        }
        $record
    } $Directory $IsolationDirectory
}

function Resolve-GuardInterruptedSession([string]$Directory,[string]$IsolationDirectory,[IO.FileStream]$SessionLock) {
    # Only the elevated recovery path may change the marker. A live owner denies this open.
    $path = Join-Path $Directory 'strict-session.lock'
    $exclusive = $SessionLock
    if (!$exclusive) { $exclusive = [IO.File]::Open($path,'OpenOrCreate','ReadWrite','None') }
    elseif (!$exclusive.CanWrite -or $exclusive.Name -ine [IO.Path]::GetFullPath($path)) { throw 'Invalid recovery lock.' }
    try {
        $current = Read-GuardOwnedState $Directory $IsolationDirectory
        if ($exclusive.Length) { $current.Status='LOCKDOWN' }
        Import-GuardSupervisorLog $Directory ([guid]::NewGuid().ToString('N'))
        if ($current.Status -ceq 'LOCKDOWN') {
            if (Get-Process Claude,MihomoStrict,ProbeCurl -ErrorAction SilentlyContinue) { throw 'Close Claude and the previous protection session before recovery.' }
            $stale = Join-Path $IsolationDirectory 'session.json'
            $attributes = $null
            try { $attributes = [IO.File]::GetAttributes($stale) }
            catch [IO.FileNotFoundException] { }
            if ($null -ne $attributes) {
                if ($attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) { throw 'Unexpected isolated proxy link or directory.' }
                # Keep sensitive material inside the admin-only directory.
                [IO.File]::Move($stale,(Join-Path $IsolationDirectory ('interrupted-'+[guid]::NewGuid().ToString('N')+'.json')))
            }
        }
        $current
    } finally { if (!$SessionLock) { $exclusive.Dispose() } }
}

function Get-GuardDescendantSnapshot($Snapshot, $Roots) {
    $byParent = @{}
    $created = @{}
    foreach ($row in $Snapshot) {
        if (!$row.CreationDate) { continue }
        $created[[int]$row.ProcessId] = $row.CreationDate.ToUniversalTime()
        $key = [int]$row.ParentProcessId
        if (!$byParent.ContainsKey($key)) { $byParent[$key] = [Collections.Generic.List[object]]::new() }
        $byParent[$key].Add($row)
    }
    $seen = @{}
    $queue = [Collections.Generic.Queue[int]]::new()
    foreach ($rootProcess in $Roots) {
        $number = [int]$rootProcess.Id
        if (!$created.ContainsKey($number)) { continue }
        # Win32_Process timestamps have microsecond precision.
        if ([Math]::Abs(($created[$number] - $rootProcess.StartTime.ToUniversalTime()).Ticks) -gt 9) { continue }
        $queue.Enqueue($number)
        $seen[$number] = $true
    }
    while ($queue.Count) {
        $number = $queue.Dequeue()
        foreach ($row in $byParent[$number]) {
            $child = [int]$row.ProcessId
            if ($seen[$child] -or $child -le 4 -or $child -eq $PID -or $created[$child] -lt $created[$number]) { continue }
            $seen[$child] = $true
            $queue.Enqueue($child)
            $row
        }
    }
}

function Stop-GuardDescendant($Row) {
    $proc = Get-Process -Id $Row.ProcessId -ErrorAction SilentlyContinue
    if (!$proc) { return }
    try {
        # Pin the handle before rechecking the snapshot to avoid following a reused PID.
        $null = $proc.Handle
        if ($proc.HasExited -or [Math]::Abs(($proc.StartTime.ToUniversalTime() - $Row.CreationDate.ToUniversalTime()).Ticks) -gt 9) { return }
        $proc.Kill()
        if (!$proc.WaitForExit(2000)) { throw 'Protected descendant did not exit.' }
    } catch {
        if (!$proc.HasExited) { throw }
    } finally { $proc.Dispose() }
}

# Read-only preflight. The broker and migration commit recheck under their own exclusive locks.
function Get-GuardStartupState([string]$Directory) {
    $marker=Join-Path $Directory 'strict-session.lock'
    $probeLock=$null
    try {
        $probeLock=[IO.File]::Open($marker,'Open','Read','None')
    } catch [IO.FileNotFoundException] {
        # Fresh installations may have no session marker yet.
    } catch {
        $cause=$_.Exception.GetBaseException()
        $code=$cause.HResult -band 65535
        if ($code -in 32,33) { throw '上一轮保护仍在收尾，请稍候再启动。' }
        if ($code -eq 5 -or $cause -is [UnauthorizedAccessException]) { throw '没有权限读取保护会话锁，请检查安装目录权限。' }
        throw "保护会话锁读取失败，系统错误码 $code。"
    }
    try {
        $record=Get-Content -LiteralPath (Join-Path $Directory 'strict-state.json') -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($record.Version -ne 1 -or $record.Status -cnotin 'Ready','Monitoring','LOCKDOWN') {throw 'Invalid strict state.'}
        if ($record.Status -ceq 'Ready' -and $record.PSObject.Properties['UnlockReceipt']) {
            $strictModule=Import-Module (Join-Path $PSScriptRoot 'ClaudeGuardStrict.psm1') -Scope Local -PassThru -ErrorAction Stop
            if (!(& $strictModule {param($d,$r) Test-StrictUnlockReceipt $d $r} $Directory $record.UnlockReceipt)) {
                $record.Status='LOCKDOWN'
            }
        }
        if ($probeLock -and $probeLock.Length -gt 1) {throw 'Unknown lock marker.'}
        if ($probeLock -and $probeLock.Length -and $record.Status -ceq 'Ready') { $record.Status='LOCKDOWN' }
        $record
    } finally { if ($probeLock) { $probeLock.Dispose() } }
}

function Invoke-ClaudeGuardStrictController {
    param([string]$Node, [scriptblock]$Launch, [switch]$Trial)
    $identity = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Start the strict controller as a regular Windows user.' }
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (!$Trial) {
        $status=(Get-GuardStartupState (Join-Path $script:StrictDirectory 'State')).Status
        if ($status -cin 'LOCKDOWN','Monitoring') {
            $unlock = Join-Path $script:StrictDirectory 'Unlock-ClaudeGuardStrict.ps1'
            if (!(Test-Path -LiteralPath $unlock -PathType Leaf)) { throw 'The strict unlock script is not installed.' }
            Write-Output '严格模式已锁定。请确认 Windows 管理员提示，开始验证代理并解锁。'
            $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $unlock + '" -ForProtectedStartup'
            $unlockProcess = Start-Process -FilePath $ps -ArgumentList $arguments -Verb RunAs -Wait -PassThru
            try {
                if ($unlockProcess.ExitCode -ne 0) { throw 'Strict unlock failed. Claude was not started.' }
            } finally { $unlockProcess.Dispose() }
            Write-Output '解锁验证通过。'
        }
    }

    Initialize-GuardPipe
    $owner = [Diagnostics.Process]::GetCurrentProcess()
    $id = [guid]::NewGuid()
    $acl = [IO.Pipes.PipeSecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([IO.Pipes.PipeAccessRule]::new([Security.Principal.WindowsIdentity]::GetCurrent().User, 'FullControl', 'Allow'))
    $pipe = [IO.Pipes.NamedPipeServerStream]::new(('ClaudeProxyGuardCommunity-' + $id.ToString('N')), 'InOut', 1, 'Byte', 'Asynchronous', 4096, 4096, $acl)
    $worker = $null
    $app = $null
    try {
        $scriptPath = Join-Path $script:StrictDirectory 'Start-ClaudeGuardStrictBroker.ps1'
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '" -Broker -PipeId ' + $id.ToString('D') +
            ' -ControllerId ' + $owner.Id + ' -ControllerStart ' + $owner.StartTime.ToFileTimeUtc()
        if ($Trial) { $arguments += ' -Trial' }
        Write-Output '请确认 Windows 管理员提示，开始受保护启动。'
        $worker = Start-Process -FilePath $ps -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -PassThru
        $pending = $pipe.BeginWaitForConnection($null, $null)
        $connectionTimer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $remaining = 15000 - $connectionTimer.ElapsedMilliseconds
            if ($remaining -le 0) { throw 'Strict WFP broker failed to connect.' }
            if ($pending.AsyncWaitHandle.WaitOne([int][Math]::Min(200, $remaining))) { break }
            if ($worker.HasExited) { throw "Strict WFP broker exited before connecting (exit code $($worker.ExitCode))." }
        } while ($true)
        $pipe.EndWaitForConnection($pending)
        [uint32]$peer = 0
        if (![GuardPipeIdentity]::GetNamedPipeClientProcessId($pipe.SafePipeHandle, [ref]$peer) -or $peer -ne $worker.Id) {
            throw 'Strict WFP broker identity could not be verified.'
        }
        $reader = [IO.StreamReader]::new($pipe)
        $writer = [IO.StreamWriter]::new($pipe)
        $writer.AutoFlush = $true
        $writer.WriteLine($Node)
        $app = Start-GuardApplication $reader $writer $Launch
        Write-Output '通过 · Claude 已启动，正在持续验证出口。使用期间请保持此窗口开启。'
        Wait-GuardApplication $app $worker $reader -Trial:$Trial
    } finally {
        try { if ($app -and !$app.HasExited) { $app.Kill() } }
        finally {
            $pipe.Dispose()
            if ($worker) { $worker.Dispose() }
            $owner.Dispose()
        }
    }
}

function Get-GuardCodeRoot($Package) {
    Join-Path $env:LOCALAPPDATA ("Claude-Data\" + $Package.PackageFamilyName + '\claude-code')
}

function Assert-GuardCodePublisher([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'Anthropic, PBC') {
        throw 'Claude Code publisher verification failed.'
    }
}

function Get-GuardCodePaths([string]$Root, $Issues) {
    foreach ($folder in $Root, ($Root + '-spare')) {
        try { Get-GuardCodeDirectoryPaths $folder $Issues }
        catch {
            if ($null -eq $Issues) { throw }
            $Issues.Add($_.Exception.Message)
        }
    }
}

function Get-GuardCodeDirectoryPaths([string]$Root, $Issues) {
    if (!(Test-Path -LiteralPath $Root -PathType Container)) { return }
    $directory = [IO.DirectoryInfo]::new($Root)
    foreach ($folder in $directory, $directory.Parent, $directory.Parent.Parent) {
        if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Unexpected Claude Code installation link.'
        }
    }
    $folders = @($directory)
    foreach ($depth in 0..2) {
        $next = @()
        foreach ($folder in $folders) {
            foreach ($item in $folder.EnumerateFileSystemInfos()) {
                $isDirectory = $item -is [IO.DirectoryInfo]
                if (!$isDirectory -and $item.Name -ine 'claude.exe') { continue }
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    if ($null -eq $Issues) { throw 'Unexpected Claude Code link.' }
                    $Issues.Add("Unexpected Claude Code link: $($item.FullName)")
                    continue
                }
                if ($isDirectory) { $next += $item }
                else { $item.FullName }
            }
        }
        $folders = $next
    }
}

# A post-lockdown diagnosis only. A verified publisher never grants a lease.
function Get-GuardCodeUpdateReview($Previous, $Current) {
    $added = @($Current | Where-Object { $_ -and $_ -notin $Previous })
    $removed = @($Previous | Where-Object { $_ -and $_ -notin $Current })
    $verified = 0
    $details = foreach ($item in $added) {
        $version = if ($item -match '\\claude-code(?:-spare)?\\(\d+\.\d+\.\d+)\\') { $Matches[1] } else { '未知版本' }
        $handle = $null
        try {
            $handle = [IO.File]::Open($item,'Open','Read','Read')
            Assert-GuardCodePublisher $item
            $verified++
            "$version 发布者验证通过"
        } catch { "$version 发布者未通过或文件不可读" }
        finally { if ($handle) { $handle.Dispose() } }
    }
    $state = if (!$added.Count) { 'PathChange' }
        elseif ($verified -ne $added.Count) { 'Unverified' }
        elseif ($removed.Count) { 'MixedChange' }
        else { 'SignedAddition' }
    $message = if ($added.Count) { $details -join '，' } else { '未发现可复核的新增版本' }
    @{ Status=$message; Kind=$state; Added=$added.Count; Removed=$removed.Count; Verified=$verified }
}

function Assert-GuardCodePaths([string]$Root, [string[]]$Expected) {
    $found = @(Get-GuardCodePaths $Root)
    if ($found.Count -ne $Expected.Count -or @($found | Where-Object { $_ -notin $Expected }).Count) {
        throw 'Claude Code installation changed. Restart through the protected shortcut.'
    }
}

function Sync-GuardCurrentPaths([string]$Directory, [switch]$Trial, [switch]$KeepPrevious, $DetectedPackage) {
    # Only the additive emergency pass may reuse a just-detected package. Always re-query on final sync.
    if ($DetectedPackage -and !$KeepPrevious) { throw 'A detected package cannot remove existing blocks.' }
    $registered = if ($DetectedPackage) { @($DetectedPackage) } else { @(Get-AppxPackage -Name AnthropicPBC.Claude -ErrorAction Stop) }
    $registered = @($registered)
    if ($registered.Count -ne 1) { throw 'The Claude package could not be identified.' }
    $package = $registered[0]
    $paths = @(Get-ChildItem -LiteralPath $package.InstallLocation -Recurse -File -Filter '*.exe' | ForEach-Object FullName)
    if ((Join-Path $package.InstallLocation 'app\Claude.exe') -notin $paths) { throw 'Claude package is incomplete.' }
    $issues = [Collections.Generic.List[string]]::new()
    $code = @(Get-GuardCodePaths (Get-GuardCodeRoot $package) $issues)
    $paths += $code
    $result = @{ Package = $package; Paths = $paths; Code = $code; Issues = $issues.ToArray() }
    if (!$Trial) {
        $manifest = Join-Path $Directory 'install-manifest.json'
        $previous = (Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json).ProgramPaths
        # Blocking does not confer permission. Incomplete scans must never remove previous blocks.
        Sync-GuardProgramPaths $manifest '171682d6-b15d-48ec-bac8-58c6976ce5f6' $paths -KeepPrevious:($KeepPrevious -or $issues.Count -gt 0)
        $result.Added = @($paths | Where-Object { $_ -notin $previous })
        $result.Removed = @($previous | Where-Object { !$KeepPrevious -and !$issues.Count -and $_ -notin $paths })
    }
    return $result
}

function Add-GuardEmergencyBlocks($Directory, $Result, $CodeRoot, $DetectedPackage) {
    if ($Result.Error -match 'Claude package changed') {
        if (!$DetectedPackage) { throw 'No unique package at detection. Full discovery deferred until after stop.' }
        $early = Sync-GuardCurrentPaths $Directory -KeepPrevious -DetectedPackage $DetectedPackage
        $Result.EarlyAddedPaths = @($early.Added)
        $Result.EarlyBlocksAdded = $early.Added.Count
        Assert-GuardPathScan $early
    } elseif ($Result.Error -match 'Claude Code installation changed|Unexpected Claude Code (?:installation )?link') {
        # Avoid blocking shutdown on a second AppX query for a Code-only change.
        $issues = [Collections.Generic.List[string]]::new()
        $found = @(Get-GuardCodePaths $CodeRoot $issues)
        $manifest = Join-Path $Directory 'install-manifest.json'
        $previous = (Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json).ProgramPaths
        $added = @($found | Where-Object { $_ -notin $previous })
        if ($found.Count) { Sync-GuardProgramPaths $manifest '171682d6-b15d-48ec-bac8-58c6976ce5f6' $found -KeepPrevious }
        $Result.EarlyAddedPaths = $added
        $Result.EarlyBlocksAdded = $added.Count
        Assert-GuardPathScan @{ Issues=$issues.ToArray() }
    }
}

function Assert-GuardPathScan($Scan) {
    if ($Scan.Issues.Count) { throw ($Scan.Issues -join ' | ') }
}

function Wait-GuardCodeExit([string[]]$Paths) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (@(Get-Process Claude -ErrorAction SilentlyContinue | Where-Object { $_.Path -in $Paths }).Count) {
        if ($timer.ElapsedMilliseconds -ge 2000) { throw 'Claude Code was still running after desktop exit.' }
        Start-Sleep -Milliseconds 100
    }
}

function Sync-GuardProgramPaths([string]$ManifestPath, [guid]$Policy, [string[]]$Paths, [switch]$KeepPrevious) {
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $previous = [string[]]@($manifest.ProgramPaths)
    if (!$previous.Count -or !$previous[0]) { throw 'The strict installation manifest has no program paths.' }
    if (!@(Compare-Object $previous $Paths).Count) {
        [ClaudeGuardWfpPaths]::Replace($Policy, $previous, $Paths)
        return
    }

    $temporary = $ManifestPath + '.' + [guid]::NewGuid().ToString('N')
    $backup = $temporary + '.bak'
    try {
        $manifest.ProgramPaths = $Paths
        if ($KeepPrevious) {
            $manifest.ProgramPaths += @($previous | Where-Object { $_ -notin $Paths })
            $previous = [string[]]@()
        }
        [IO.File]::WriteAllText($temporary, (ConvertTo-Json -InputObject $manifest -Compress))
        [ClaudeGuardWfpPaths]::Replace($Policy, $previous, $Paths)
        [IO.File]::Replace($temporary, $ManifestPath, $backup)
    } finally {
        foreach ($file in $temporary,$backup) { [IO.File]::Delete($file) }
    }
}

function Stop-GuardForwarding($Isolation, $Shutdown, $Stats) {
    if ($Shutdown.LeaseReleasedUtc) { $Stats.ReleaseAt = [DateTimeOffset]$Shutdown.LeaseReleasedUtc }
    # Use only the original process object. Leave DNS trace and output drain to final cleanup.
    $process = $Isolation.Process
    # Always revoke before waiting. Preserve each first failure across the lockdown retry.
    $firstFailure = $null
    try {
        if (!$process.HasExited) { $process.Kill() }
    } catch {
        $firstFailure = $_
        if (!$Shutdown.ProxyKillError) { $Shutdown.ProxyKillError = $_.Exception.Message }
    } finally {
        try { $Isolation.Lease.Dispose() }
        catch {
            if (!$firstFailure) { $firstFailure = $_ }
            if (!$Shutdown.IngressReleaseError) { $Shutdown.IngressReleaseError = $_.Exception.Message }
        }
    }
    try {
        if (!$process.WaitForExit(1000)) { throw 'Isolated proxy shutdown unconfirmed.' }
        $Shutdown.ProxyStoppedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        $Stats.ProxyStopped = $true
    } catch {
        if (!$firstFailure) { $firstFailure = $_ }
        if (!$Shutdown.ProxyWaitError) { $Shutdown.ProxyWaitError = $_.Exception.Message }
    }
    if ($firstFailure) { throw $firstFailure }
}

function Complete-GuardBrokerAudit($StateDirectory, $PendingAudit, $PathLock, $AuditArguments, $Outcome, $RecordEvidence) {
    $auditCursor=$AuditArguments.Cursor
    $checkTail = {
        if ($Outcome -ne 'Completed' -or !$auditCursor.Closing) { throw 'Critical audit cleanup failed.' }
        if (!(Test-GuardAuditAtEnd $auditCursor)) { Save-GuardConnectionAudit @AuditArguments -Enforce }
        Assert-GuardConnectionAudit $auditCursor
        if ($auditCursor.StrictAudit -and !$auditCursor.Committed) { throw 'Critical audit never committed.' }
    }
    & (Get-Module ClaudeGuardStrict) {
        param($directory,$pending,$handle,$check,$record)
        Complete-StrictPendingAudit $directory $pending $handle $check $record
    } $StateDirectory $PendingAudit $PathLock $checkTail $RecordEvidence
}

function Receive-GuardAudit($Audit, [scriptblock]$ReportWarning, [switch]$Wait) {
    if (!$Audit.Pending -or (!$Wait -and !$Audit.Pending.IsCompleted)) { return }
    $pending = $Audit.Pending
    $Audit.Pending = $null
    try { $null = $Audit.Worker.EndInvoke($pending) }
    finally {
        foreach ($warning in $Audit.Worker.Streams.Warning) { & $ReportWarning $warning.Message }
        $Audit.Worker.Streams.Warning.Clear()
    }
}

function Invoke-GuardMonitorTick([scriptblock]$CheckSelection, $Audit, $Cursor, [scriptblock]$ReportWarning) {
    & $CheckSelection
    Assert-GuardConnectionAudit $Cursor
    Receive-GuardAudit $Audit $ReportWarning
    if (!$Audit.Pending) { $Audit.Pending = $Audit.Worker.BeginInvoke() }
}

# Drain the outstanding audit before PASS. No new worker may start between
# this check and Accept. Keep polling the direct-connection and expiry flags.
function Wait-GuardAuditForRenewal($Audit, $Cursor, $Watch, $CheckSelection, $ReportWarning, $Round) {
    while ($true) {
        Assert-GuardConnectionAudit $Cursor
        $Watch.Check()
        if ($Round.ElapsedMilliseconds -ge 45000) { throw 'Guard monitoring deadline exceeded.' }
        if ($Audit.Pending -and !$Audit.Pending.AsyncWaitHandle.WaitOne(100)) {
            & $CheckSelection
            continue
        }
        Receive-GuardAudit $Audit $ReportWarning
        Assert-GuardConnectionAudit $Cursor
        if (!$Cursor.Failed) { break }
        & $CheckSelection
        Start-Sleep -Milliseconds 150
        $Audit.Pending = $Audit.Worker.BeginInvoke()
    }
    & $CheckSelection
    Assert-GuardAuditReady $Cursor
    if ($Round.ElapsedMilliseconds -ge 45000) { throw 'Guard monitoring deadline exceeded.' }
}

function Wait-GuardMonitoringResult($Observation, [scriptblock]$Check, [ValidateRange(1,45000)][int]$TimeoutMs = 45000) {
    # Bound the whole sample, including package lookup and DNS audit rotation.
    # A wall deadline covers sleep. A monotonic deadline survives clock rollback.
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $until = [DateTimeOffset]::UtcNow.AddMilliseconds($TimeoutMs)
    $checkDeadline = {
        if ($elapsed.ElapsedMilliseconds -ge $TimeoutMs -or [DateTimeOffset]::UtcNow -ge $until) {
            throw "Guard monitoring deadline exceeded. budgetMs=$TimeoutMs elapsedMs=$($elapsed.ElapsedMilliseconds) untilUtc=$($until.ToString('o'))"
        }
    }
    & $Check
    & $checkDeadline
    $Observation.Pending = $Observation.Worker.BeginInvoke()
    try {
        while (!$Observation.Pending.AsyncWaitHandle.WaitOne([Math]::Min(250, $TimeoutMs))) {
            & $checkDeadline
            & $Check
        }
        # Reject even a successful result if it arrived late or the final check stalled.
        & $checkDeadline
        & $Check
        & $checkDeadline
    } catch {
        $Observation.Cancellation.Cancel()
        throw
    }
    try { $result = $Observation.Worker.EndInvoke($Observation.Pending) }
    finally { $Observation.Pending = $null }
    if ($result.Count -ne 1 -or $result[0].PSObject.BaseObject -isnot [System.Collections.IDictionary]) {
        throw 'The background monitor did not return a single evidence record.'
    }
    $result[0].PSObject.BaseObject
}

function Initialize-GuardSupervisor {
    $source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ClaudeGuardWfpPaths.cs')) +
        [Environment]::NewLine + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ClaudeGuardSupervisor.cs'))
    Add-Type -TypeDefinition $source -ErrorAction Stop
}

function Get-GuardWatchDigest($Evidence, [string[]]$ProgramPaths) {
    $values = foreach ($key in 'ProxyPublicIPv4','HostIPv6State','ProxyIPv6State','ProxyPublicIPv6',
        'ASN','Country','ClashMode','ClashNode','ProxyEndpoint','DnsRoute','MihomoConfigHash') {
        $v = $Evidence.$key
        if ($v -isnot [string] -or ($key -ne 'ProxyPublicIPv6' -and !$v.Trim())) { throw 'Guard supervisor incomplete evidence.' }
        $v.Trim()
    }
    [GuardWatch.Client]::Fingerprint([string[]]$values, $ProgramPaths)
}

if ($Supervisor) {
    $ErrorActionPreference = 'Stop'
    try {
        if ($Broker -or $Trial -or $PipeId -eq [guid]::Empty -or $PSScriptRoot -ine $script:StrictDirectory -or
            ![Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Guard supervisor requires the protected installation.'
        }
        $versionHandle=[IO.File]::Open((Join-Path $PSScriptRoot 'State\strict-version.lock'),'Open','Read','Read')
        if (![string]::Equals($MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text,[IO.File]::ReadAllText($PSCommandPath),[StringComparison]::Ordinal)) {
            throw 'Guard script changed before startup. Retry.'
        }
        Initialize-GuardSupervisor
        $trusted = Get-Content (Join-Path $PSScriptRoot 'State\strict-state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($trusted.Version -ne 1 -or $trusted.Status -cne 'Monitoring') { throw 'Guard supervisor invalid session.' }
        $manifest = Get-Content (Join-Path $PSScriptRoot 'install-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $allowed = [string[]]@($manifest.ProgramPaths)
        $expected = Get-GuardWatchDigest $trusted.Baseline $allowed
        $exitStatus = [GuardWatch.Client]::Serve($PipeId,$ControllerId,$ControllerStart,$ProxyId,$ProxyStart,$PSScriptRoot,$allowed,$expected)
        exit $exitStatus
    } catch { exit 24 }
    finally { if ($versionHandle) { $versionHandle.Dispose() } }
}

if ($Broker) {
    $ErrorActionPreference = 'Stop'
    $pipe = $null
    $writer = $null
    $isolation = $null
    $sessionId = $null
    $processTrace = $null
    $proxyAudit = $null
    $audit = $null
    $observation = $null
    $app = @{ Process = $null; Watch = $null; Preflight = $null }
    $proxyId = $null
    $codeLocks = @()
    $outcome = 'Failed'
    $pendingAudit = @{}
    $pathLock = $null
    $formalLock = $null
    try {
    try {
        if ($PSScriptRoot -ine $script:StrictDirectory) { throw 'Use the provisioned strict WFP broker.' }
        # Both modes own Isolated04. Match the updater's State -> TrialState order.
        if ($Trial) {
            $formalDirectory = Join-Path $script:StrictDirectory 'State'
            $formalLock = [IO.File]::Open((Join-Path $formalDirectory 'strict-session.lock'),'OpenOrCreate','ReadWrite','None')
            if ($formalLock.Length) { throw 'Formal session requires manual recovery.' }
        }
        $state = Join-Path $script:StrictDirectory $(if ($Trial) { 'TrialState' } else { 'State' })
        $pathLock = [IO.File]::Open((Join-Path $state 'strict-session.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        if ($pathLock.Length) { throw 'LOCKDOWN requires manual confirmation.' }
        if ([IO.Directory]::GetFiles($PSScriptRoot,'Start-ClaudeGuardStrictBroker.ps1.*.paused').Length) { throw 'Guard update recovery pending.' }
        if (![string]::Equals($MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text,[IO.File]::ReadAllText($PSCommandPath),[StringComparison]::Ordinal)) {
            throw 'Guard script changed before startup. Retry.'
        }
        $setupManifest=Get-Content "$PSScriptRoot\install-manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($setupManifest.Setup -cne 'Community1') {throw 'Unsupported installation type.'}
        if ($setupManifest.Setup) {
            if ($setupManifest.Owner -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -or
                [IO.File]::Exists("$PSScriptRoot\uninstall.pending") -or
                [IO.File]::Exists("$PSScriptRoot\setup.pending") -ne [bool]$Trial) {throw 'Standalone setup stage or account mismatch.'}
        }
        . (Join-Path $PSScriptRoot 'ClaudeGuardMihomo.ps1')
        if ($PipeId -eq [guid]::Empty -or $ControllerId -le 0 -or $ControllerStart -le 0) { throw 'Missing controller identity.' }
        $parent = Get-Process -Id $ControllerId
        if ($parent.StartTime.ToFileTimeUtc() -ne $ControllerStart) { throw 'Controller process identity changed.' }
        Initialize-GuardPipe
        $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', ('ClaudeProxyGuardCommunity-' + $PipeId.ToString('N')), 'InOut', 'Asynchronous')
        $pipe.Connect(5000)
        [uint32]$peer = 0
        if (![GuardPipeIdentity]::GetNamedPipeServerProcessId($pipe.SafePipeHandle, [ref]$peer) -or $peer -ne $ControllerId) {
            throw 'Controller pipe identity could not be verified.'
        }
        $reader = [IO.StreamReader]::new($pipe)
        $writer = [IO.StreamWriter]::new($pipe)
        $writer.AutoFlush = $true
        $node = Read-GuardLine $reader 5
        if (!$node.Trim() -or $node.Length -gt 256) { throw 'Invalid approved node name.' }

        $reportCheck = {
            param([string]$Message)
            try { $writer.WriteLine('STATUS: ' + $Message) } catch {}
        }
        & $reportCheck '正在检查 Claude 安装包和受保护的程序路径。'
        Import-Module (Join-Path $script:StrictDirectory 'ClaudeGuardStrict.psm1') -Force
        if ($Trial -and (Read-GuardOwnedState $formalDirectory (Join-Path $script:StrictDirectory 'Isolated04')).Status -cne 'Ready') {
            throw 'Trial requires an idle Ready formal session.'
        }
        Initialize-GuardSupervisor
        if (Get-Process Claude -ErrorAction SilentlyContinue) { throw 'Claude is already running.' }
        $status = (Read-GuardOwnedState $state (Join-Path $script:StrictDirectory 'Isolated04')).Status
        if ($status -cne 'Ready') { throw 'LOCKDOWN or interrupted session requires manual confirmation.' }
        $scan = Sync-GuardCurrentPaths $script:StrictDirectory -Trial:$Trial
        Assert-GuardPathScan $scan
        if ($Trial -and $setupManifest.Setup) {
            if (Compare-Object $setupManifest.ProgramPaths $scan.Paths) {throw 'Package changed before trial.'}
            [ClaudeGuardWfpPaths]::Replace([guid]'171682d6-b15d-48ec-bac8-58c6976ce5f6',$setupManifest.ProgramPaths,$scan.Paths)
        }
        $packages = @($scan.Package)
        $location = $packages[0].InstallLocation
        $program = Join-Path $location 'app\Claude.exe'
        $paths = $scan.Paths
        $codeRoot = Get-GuardCodeRoot $packages[0]
        $codePaths = $scan.Code
        foreach ($path in $codePaths) {
            $codeLocks += [IO.File]::Open($path, 'Open', 'Read', 'Read')
            Assert-GuardCodePublisher $path
        }
        & $reportCheck '通过 · 已确认 Claude 安装包和程序路径。'
        & $reportCheck '正在核对批准的节点并启动隔离代理。'

        $probePolicy = [guid]'fcf6b118-6e65-410a-9d9f-e50a99b24b4e'
        $appPolicy = [guid]'171682d6-b15d-48ec-bac8-58c6976ce5f6'
        $ingressPolicy = [guid]'daa3117c-6146-4c47-bf09-9d106194e262'
        $probe = Join-Path $script:StrictDirectory 'ProbeCurl.exe'
        $directory = Join-Path $script:StrictDirectory 'Isolated04'
        $approved = Get-Content -LiteralPath (Join-Path $directory 'approved-node.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($approved.Node -cne $node -or !$approved.IngressAddress -or !$approved.Settings) {
            throw 'The provisioned isolated 04 endpoint does not match the approved node.'
        }
        $settings = @{}
        foreach ($item in $approved.Settings.PSObject.Properties) { $settings[$item.Name] = $item.Value }
        Import-Module (Join-Path $script:StrictDirectory 'ClaudeGuardIsolated04.psm1') -Force
        . (Join-Path $script:StrictDirectory 'ClaudeGuardEvidence.ps1')
        $sessionId = [guid]::NewGuid().ToString('N')
        if (!$Trial) { Import-GuardSupervisorLog $state $sessionId }
        $script:GuardStats = New-GuardSummary $approved.IngressAddress $settings.port
        $auditCursor = [hashtable]::Synchronized(@{ RecordId = 0; Started = Get-Date; StrictAudit = !$Trial; Preflight = $true })
        $auditWarning = {
            param([string]$Message)
            try { $writer.WriteLine('WARN: ' + $Message) } catch {}
        }
        $auditArguments = @{
            Directory = $state; Session = $sessionId; Cursor = $auditCursor
            Package = $packages[0].PackageFullName; InstallPath = $location; ReportWarning = $auditWarning
        }
        try {
            if (!(Test-GuardConnectionAuditPolicy)) { throw 'Successful WFP connection auditing is disabled.' }
        } catch {
            Write-GuardEvidence $state $sessionId 'AuditPolicyUnverified' @{ Error = $_.Exception.Message }
            & $auditWarning '无法确认 Windows 已启用连接放行审计，连接路径可能无法完整核实。'
        }
        try {
            $anchor = Get-GuardSecurityBoundary
            $auditCursor.RecordId = $anchor.RecordId
            $auditCursor.LatestTime = $anchor.TimeCreated
        }
        catch {
            Write-GuardEvidence $state $sessionId 'AuditReadFailed' @{ Phase = 'Start'; Error = $_.Exception.Message }
            & $auditWarning '无法初始化 Windows 连接审计，连接路径可能无法完整核实。'
            if (!$Trial) { $auditCursor.Fatal='Initialization'; throw 'Critical audit initialization failed.' }
        }
        Write-GuardEvidence $state $sessionId 'SessionStarted' @{
            GuardVersion = '2.6.0-rc.8'; Package = $packages[0].PackageFullName; Paths = $paths; BrokerPID = $PID
            BrokerSHA256 = (Get-FileHash -LiteralPath $PSCommandPath).Hash
            ControllerPID = $ControllerId; ControllerStart = $ControllerStart; SecurityRecordId = $auditCursor.RecordId
        }
        $processTrace = Start-GuardProcessAudit $state $sessionId $location
        try { $proxyAudit = New-GuardProxyAudit }
        catch { Write-GuardEvidence $state $sessionId 'ProxyAuditGap' @{ Error = $_.Exception.Message } }
        $isolation = Start-ClaudeGuardIsolated04 -ApprovedNode $settings -IngressAddress ([Net.IPAddress]::Parse($approved.IngressAddress)) -Policy $ingressPolicy -Directory $directory -ConnectionAudit $proxyAudit
        $proxyId = $isolation.Process.Id
        Write-GuardEvidence $state $sessionId 'IsolatedProxyStarted' @{
            PID = $proxyId; Endpoint = "127.0.0.1:$($isolation.ListenPort)"; Ingress = $approved.IngressAddress; IngressPort = [int]$settings.port
        }
        & $reportCheck '通过 · 隔离代理已启动。'
        $checkSelection = {
            Assert-GuardCodePaths $codeRoot $codePaths
            if ($parent.HasExited) { throw 'Controller exited while the desktop session was active.' }
            $mode = (Invoke-GuardBrokerMihomo '/configs').mode
            $selected = (Invoke-GuardBrokerMihomo '/proxies/GLOBAL').now
            if ($mode -cne 'global' -or $selected -cne $node) { throw 'Clash no longer selects the approved node.' }
        }
        $audit = @{ Worker = [PowerShell]::Create(); Pending = $null }
        $workerAuditArguments = $auditArguments.Clone()
        $null = $workerAuditArguments.Remove('ReportWarning')
        $null = $audit.Worker.AddScript({
            param($EvidencePath, $Arguments, $ProxyAudit, $Stats)
            $script:GuardStats = $Stats
            $ErrorActionPreference = 'Stop'
            if (!$script:GuardEvidenceLoaded) {
                . $EvidencePath
                $script:GuardEvidenceLoaded = $true
            }
            Save-GuardConnectionAudit @Arguments -ReportWarning { param($Message) Write-Warning $Message }
            Save-GuardProxyAudit $Arguments.Directory $Arguments.Session $ProxyAudit
        }).AddArgument((Join-Path $script:StrictDirectory 'ClaudeGuardEvidence.ps1')).AddArgument($workerAuditArguments).AddArgument($proxyAudit).AddArgument($script:GuardStats)
        $observation = @{
            Worker = [PowerShell]::Create(); Pending = $null; Cancellation = [Threading.CancellationTokenSource]::new()
        }
        $packageChange = [hashtable]::Synchronized(@{})
        $null = $observation.Worker.AddScript({
            param($ModulePath, $Isolation, $Node, $Probe, $ProbePolicy, $Location, $PackageName, $Cancellation, $Change)
            $ErrorActionPreference = 'Stop'
            Import-Module (Join-Path (Split-Path -Parent $ModulePath) 'ClaudeGuardStrict.psm1')
            Import-Module $ModulePath
            $Cancellation.ThrowIfCancellationRequested()
            $currentPackages = @(Get-AppxPackage -Name AnthropicPBC.Claude)
            if ($currentPackages.Count -ne 1 -or $currentPackages[0].PackageFullName -ine $PackageName) {
                if ($currentPackages.Count -eq 1) {
                    $Change.Detected = @{ InstallLocation=$currentPackages[0].InstallLocation
                        PackageFullName=$currentPackages[0].PackageFullName; PackageFamilyName=$currentPackages[0].PackageFamilyName }
                }
                throw 'Claude package changed during a protected session. Restart through the protected shortcut.'
            }
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $evidence = Get-ClaudeGuardIsolatedEvidence -Session $Isolation -Node $Node -ProbePath $Probe -ProbePolicy $ProbePolicy -InstallPath $Location -Monitoring -Cancellation $Cancellation
            @{ Evidence = $evidence; DurationMs = $timer.ElapsedMilliseconds }
        }).AddArgument((Join-Path $script:StrictDirectory 'ClaudeGuardIsolated04.psm1')).
            AddArgument($isolation).AddArgument($node).AddArgument($probe).
            AddArgument($probePolicy).AddArgument($location).AddArgument($packages[0].PackageFullName).
            AddArgument($observation.Cancellation.Token).AddArgument($packageChange)
        $tick = {
            if ($isolation.Process.HasExited -or $isolation.Lease.IsClosed -or $isolation.Lease.IsInvalid) {
                throw 'The isolated proxy or its pinned ingress lease is unavailable.'
            }
            if ($app.Watch) { $app.Watch.Check() }
            Invoke-GuardMonitorTick $checkSelection $audit $auditCursor $auditWarning
        }
        $observe = {
            param([switch]$Monitoring)
            if ($Monitoring) {
                $round = [Diagnostics.Stopwatch]::StartNew()
                if ($app.Watch) { $app.Watch.BeginSample() }
                $result = Wait-GuardMonitoringResult $observation $tick
                Write-GuardExitEvidence $state $sessionId 'Monitor' $result.Evidence $result.DurationMs
                if ($app.Watch) {
                    $checked = & (Get-Module ClaudeGuardStrict) { param($sample) Get-StrictEvidence $sample } $result.Evidence
                    $digest = Get-GuardWatchDigest $checked $paths
                    if ($digest -ceq $app.Preflight) {
                        Wait-GuardAuditForRenewal $audit $auditCursor $app.Watch $checkSelection $auditWarning $round
                        $app.Watch.Accept($digest)
                    }
                    # Mismatches must reach the existing strict comparison without renewal.
                }
                return $result.Evidence
            }
            $currentPackages = @(Get-AppxPackage -Name AnthropicPBC.Claude)
            if ($currentPackages.Count -ne 1 -or $currentPackages[0].PackageFullName -ine $packages[0].PackageFullName) {
                throw 'Claude package changed during a protected session. Restart through the protected shortcut.'
            }
            if (!$Trial) {
                Write-GuardEvidence $state $sessionId 'PackagePathsChecked' @{
                    Package = $packages[0].PackageFullName; Count = $paths.Count; Added = $scan.Added; Removed = $scan.Removed
                }
            }
            & $reportCheck '正在检查 Clash 全局模式和批准的节点。'
            & $checkSelection
            & $reportCheck '通过 · Clash 全局模式和节点正确。'
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $evidence = Get-ClaudeGuardIsolatedEvidence -Session $isolation -Node $node -ProbePath $probe -ProbePolicy $probePolicy -InstallPath $location -ReportCheck $reportCheck -MonitorLocal $checkSelection
            Write-GuardExitEvidence $state $sessionId 'Preflight' $evidence $timer.ElapsedMilliseconds
            Save-GuardConnectionAudit @auditArguments -Enforce
            Save-GuardProxyAudit $state $sessionId $proxyAudit
            & $reportCheck '正在核对已批准的出口基准。'
            $auditCursor.Preflight = $false
            $app.Preflight = Get-GuardWatchDigest $evidence $paths
            $evidence
        }
        $recordEvidence = {
            param($type, $data)
            if ($type -eq 'Lockdown') {
                $script:GuardStats.Locked=$true
                $statusText = if ($data.StateError) { '未能确认锁定状态' } else { '已进入保护锁定' }
                if ($data.IngressReleaseError) { $statusText += '，独立代理入口许可撤销未确认' }
                elseif ($data.Lease -eq 'Released') { $statusText += '，临时联网许可已撤销' }
                elseif ($data.Lease -ne 'NotAcquired') { $statusText += '，未能确认联网许可已撤销' }
                if ($data.ProxyKillError) { $statusText += '，独立代理停止请求失败' }
                if ($data.ProxyStoppedUtc) { $statusText += '，已确认独立代理退出' }
                elseif ($data.ProxyWaitError) { $statusText += '，独立代理退出未确认' }
                if ($data.Processes -eq 'Stopped') { $statusText += '，Claude 已停止' }
                elseif ($data.Processes -notin 'NotStarted','AlreadyExited') { $statusText += '，未能确认 Claude 已停止' }
                if ($data.EventError) { $statusText += '，事件日志写入失败' }
                if ($data.MarkerError) { $statusText += '，备用锁定标记也未写入，请暂停使用并检查存储' }
                & $reportCheck ($statusText + '。')
            }
            if (!$Trial -and $type -eq 'Lockdown') {
                try { Import-GuardSupervisorLog $state $sessionId } catch { Write-Warning '独立监督日志待下次归档。' }
                try {
                    $fresh = Sync-GuardCurrentPaths $script:StrictDirectory
                    Write-GuardEvidence $state $sessionId 'LockdownPathSynced' @{
                        Package = $fresh.Package.PackageFullName; Added = $fresh.Added; Removed = $fresh.Removed
                        EarlyAdded = $data.EarlyAddedPaths
                        Count = $fresh.Paths.Count; Issues = $fresh.Issues
                    }
                    Assert-GuardPathScan $fresh
                    if ($data.Error -match 'Claude Code installation changed') {
                        $review = Get-GuardCodeUpdateReview $codePaths $fresh.Code
                        Write-GuardEvidence $state $sessionId 'CodeUpdateReview' $review
                        & $reportCheck ("Claude Code 路径复核 · 新增 $($review.Added)，移除 $($review.Removed)，发布者通过 $($review.Verified)。不会自动解锁。")
                    }
                }
                catch { Write-GuardEvidence $state $sessionId 'LockdownPathSyncFailed' @{ Error = $_.Exception.Message } }
            }
            Write-GuardEvidence $state $sessionId $type $data -Snapshot
            if ($type -in 'BeforePreflight','LeaseAcquired') { Save-GuardConnectionAudit @auditArguments }
        }
        Invoke-ClaudeGuardStrictSession -StateDirectory $state -SessionLock $pathLock -PendingAudit $pendingAudit -RecordEvidence $recordEvidence -Observe $observe -AcquireProxyLease {
            & $reportCheck '通过 · 当前出口符合已批准的基准。'
            & $reportCheck '正在建立 Windows 过滤平台（WFP）的临时代理许可。'
            if ($parent.HasExited -or !$pipe.IsConnected) { throw 'Controller exited before temporary proxy permission.' }
            $currentPackages = @(Get-AppxPackage -Name AnthropicPBC.Claude)
            if ($currentPackages.Count -ne 1 -or $currentPackages[0].PackageFullName -ine $packages[0].PackageFullName) {
                throw 'Claude changed during preflight. Retry with the current package.'
            }
            & $checkSelection
            Assert-GuardConnectionAudit $auditCursor
            if ($Trial) {
                [ClaudeGuardWfpPaths]::OpenClaudeDesktopLease($appPolicy, [string[]]$paths)
            } else {
                Assert-GuardAuditReady $auditCursor
                $app.Watch = [GuardWatch.Client]::new((Join-Path $script:StrictDirectory 'Start-ClaudeGuardStrictBroker.ps1'),$isolation.Process)
                try {
                    & $checkSelection
                    Assert-GuardConnectionAudit $auditCursor
                    if ($isolation.Process.HasExited -or $isolation.Lease.IsClosed -or $isolation.Lease.IsInvalid) {
                        throw 'The isolated proxy or its pinned ingress lease is unavailable.'
                    }
                    $me = [Diagnostics.Process]::GetCurrentProcess()
                    try {
                        $auditCursor.ResourceTargets = @(
                            @{Role='Broker'; Id=$PID; Created=$me.StartTime.ToUniversalTime().Ticks}
                            @{Role='Supervisor'; Id=$app.Watch.SupervisorId; Created=$app.Watch.SupervisorCreated}
                            @{Role='Proxy'; Id=$isolation.Process.Id; Created=$isolation.Process.StartTime.ToUniversalTime().Ticks}
                        )
                    } finally { $me.Dispose() }
                    $app.Watch.BeginSample()
                    Assert-GuardAuditReady $auditCursor
                    $app.Watch.Accept($app.Preflight)
                    $app.Watch
                } catch { $app.Watch.Dispose(); throw }
            }
        } -StartClaude {
            if ($parent.HasExited) { throw 'Controller exited before startup.' }
            & $reportCheck '通过 · Claude 的临时代理许可已建立。'
            & $checkSelection
            Assert-GuardConnectionAudit $auditCursor
            if ($app.Watch) { Assert-GuardAuditReady $auditCursor; $app.Watch.Check() }
            $writer.WriteLine('READY')
            [int]$id = 0
            if (![int]::TryParse((Read-GuardLine $reader 15), [ref]$id) -or $id -le 0) { throw 'Invalid desktop process acknowledgement.' }
            $process = Get-Process -Id $id -ErrorAction SilentlyContinue
            if (!$process) {
                Write-GuardEvidence $state $sessionId 'DesktopAckFailed' @{ PID=$id; Reason='进程已退出或不可访问' }
                throw 'Unexpected desktop process acknowledgement. Process unavailable.'
            }
            if ($process.Path -ieq $program) {
                try {
                    Write-GuardEvidence $state $sessionId 'ProcessAcknowledged' @{
                        PID = $id; ExpectedPath = $program; ActualPath = $process.Path
                        StartUtc = $process.StartTime.ToUniversalTime().ToString('o')
                    }
                } catch { Write-Warning $_.Exception.Message }
            }
            if ($process.Path -ine $program) {
                $why = if ($process.HasExited) { '进程已退出' } elseif (!$process.Path) { '路径不可读取' } else { '路径与预期不符' }
                Write-GuardEvidence $state $sessionId 'DesktopAckFailed' @{ PID=$id; Reason=$why }
                throw 'Unexpected desktop process acknowledgement.'
            }
            $app.Process = $process
        } -TestRunning {
            if ($parent.HasExited) {
                Write-GuardEvidence $state $sessionId 'ControllerExited' @{ PID = $ControllerId }
                throw 'Controller exited while the desktop session was active.'
            }
            if ($app.Watch) { $app.Watch.Check() }
            $runningClaude = @(Get-Process Claude -ErrorAction SilentlyContinue)
            try { if ($program -in $runningClaude.Path) { return $true } }
            finally { foreach ($runningProcess in $runningClaude) { $runningProcess.Dispose() } }
            Assert-GuardCodePaths $codeRoot $codePaths
            $false
        } -StopForwarding {
            param($shutdown)
            try {
                if ($observation -and $observation.Pending) { $observation.Cancellation.Cancel() }
            } finally {
                Stop-GuardForwarding $isolation $shutdown $script:GuardStats
            }
        } -BeforeProcessStop {
            param($result)
            if (!$Trial) { Add-GuardEmergencyBlocks $script:StrictDirectory $result $codeRoot $packageChange.Detected }
        } -VerifyNormalExit {
            $auditCursor.Closing = $true
            & $reportCheck '桌面端已退出，代理许可已撤销。正在等待子进程退出并完成审计。'
            Wait-GuardCodeExit $codePaths
            Assert-GuardCodePaths $codeRoot $codePaths
            & (Get-Module ClaudeGuardIsolated04) { param($s, $p) Assert-IsolatedDnsTrace $s $p } $isolation $location
            Receive-GuardAudit $audit $auditWarning -Wait
            Save-GuardConnectionAudit @auditArguments -Enforce
        } -StopClaude {
            $running = @(Get-Process | Where-Object {
                $_.Path -and ($_.Path.StartsWith($location + '\', [StringComparison]::OrdinalIgnoreCase) -or
                    ($_.ProcessName -eq 'claude' -and ($_.Path.StartsWith($codeRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
                        $_.Path.StartsWith($codeRoot + '-spare\', [StringComparison]::OrdinalIgnoreCase))))
            })
            $children = @()
            $failures = [Collections.Generic.List[string]]::new()
            try {
                $roots = @($running)
                if ($app.Process -and !$app.Process.HasExited) { $roots += $app.Process }
                if ($roots.Count) {
                    $snapshot = Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,CreationDate -OperationTimeoutSec 2 -ErrorAction Stop
                    $children = @(Get-GuardDescendantSnapshot $snapshot $roots)
                }
            } catch { $failures.Add('process snapshot unavailable') }
            # Do not let failed discovery prevent the original root shutdown.
            if ($app.Process -and !$app.Process.HasExited) {
                Stop-Process -InputObject $app.Process -Force -ErrorAction SilentlyContinue
            }
            foreach ($rootProcess in $running) {
                try { if (!$rootProcess.HasExited) { $rootProcess.Kill() } }
                catch { if (!$rootProcess.HasExited) { $failures.Add("root $($rootProcess.Id)") } }
            }
            foreach ($row in $children) {
                try { Stop-GuardDescendant $row }
                catch { $failures.Add("descendant $($row.ProcessId)") }
            }
            # Also catch protected executables launched during snapshot collection.
            $running = @(Get-Process | Where-Object {
                $_.Path -and ($_.Path.StartsWith($location + '\', [StringComparison]::OrdinalIgnoreCase) -or
                    ($_.ProcessName -eq 'claude' -and ($_.Path.StartsWith($codeRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
                        $_.Path.StartsWith($codeRoot + '-spare\', [StringComparison]::OrdinalIgnoreCase))))
            })
            if ($running.Count) {
                $running | Stop-Process -Force
                $running | Wait-Process -Timeout 5
            }
            if ($failures.Count) { throw ('Incomplete protected process cleanup: ' + ($failures -join ', ')) }
        }
        $outcome = 'Completed'
    } catch {
        $denial = 'DENIED: ' + ($_.Exception.Message -replace '[\r\n]+', ' ')
        if ($writer -and !$app.Process) { try { $writer.WriteLine($denial) } catch {} }
        elseif ($writer) {
            # Retain the original cause even if final audit outlives the client wait.
            try { $writer.WriteLine('STATUS: 首次中断原因 ' + $denial.Substring(8)) } catch {}
        }
        exit 1
    } finally {
        try {
            try {
                if ($observation) {
                    try {
                        if ($observation.Pending) {
                            $observation.Cancellation.Cancel()
                            # Join at a safe checkpoint before closing the DNS trace handles.
                            $null = $observation.Worker.EndInvoke($observation.Pending)
                        }
                    } catch {
                        if ($observation.Cancellation.IsCancellationRequested -and
                            $_.Exception.GetBaseException() -is [OperationCanceledException]) {
                            Write-GuardEvidence $state $sessionId 'ObservationCancelled' @{ Phase='Shutdown' }
                        } else {
                            $outcome = 'CleanupFailed'
                            Write-GuardEvidence $state $sessionId 'ObservationCleanupFailed' @{ Error = $_.Exception.Message }
                        }
                    } finally {
                        $observation.Worker.Dispose()
                    }
                }
            }
            finally {
                try { if ($isolation) { Stop-ClaudeGuardIsolated04 $isolation } }
                finally { if ($observation) { $observation.Cancellation.Dispose() } }
            }
        }
        catch {
            $outcome = 'CleanupFailed'
            if ($sessionId) { Write-GuardEvidence $state $sessionId 'SessionCleanupFailed' @{ Error = $_.Exception.Message } }
            throw
        } finally {
            foreach ($handle in $codeLocks) { $handle.Dispose() }
            if ($audit) {
                try { Receive-GuardAudit $audit $auditWarning -Wait }
                catch {
                    if ($pendingAudit.Baseline) { $auditCursor.Fatal='WorkerFinish' }
                    Write-GuardEvidence $state $sessionId 'AuditReadFailed' @{ Phase = 'Finish'; Error = $_.Exception.Message }
                }
                finally { $audit.Worker.Dispose() }
            }
            if ($sessionId) {
                $auditCursor.Closing = $true
                Save-GuardProxyAudit $state $sessionId $proxyAudit
                $canObserve = $outcome -eq 'Completed' -and $script:GuardStats.ReleaseConfirmed -and !$script:GuardStats.Locked
                if ($app.Process) { & $reportCheck "联网许可状态 $($script:GuardStats.Lease)，正在整理进程审计。" }
                Save-GuardProcessAudit $state $sessionId $processTrace $packages[0].PackageFullName $proxyId -AfterRelease:$canObserve
                if ($pendingAudit.Baseline) {
                    try {
                        Complete-GuardBrokerAudit $state $pendingAudit $pathLock $auditArguments $outcome $recordEvidence
                    } catch {
                        $outcome='Failed'
                        $denial='DENIED: ' + ($_.Exception.Message -replace '[\r\n]+',' ')
                    }
                } else {
                    # Already failed. Preserve the original denial even if evidence is incomplete.
                    Save-GuardConnectionAudit @auditArguments
                }
                Write-GuardEvidence $state $sessionId 'SessionEnded' @{ Outcome = $outcome; SecurityRecordId = $auditCursor.RecordId }
                if ($auditCursor.DirectConnection) { $script:GuardStats.External = $true }
                try {
                    $lines = @(Format-GuardSummary $script:GuardStats $outcome $node)
                    Save-GuardSessionIndex $state $sessionId $script:GuardStats $outcome
                } catch {
                    if ($app.Process) { & $reportCheck '统计摘要写入失败，请保留原始日志。' }
                    else { Write-Warning '统计摘要写入失败，请保留原始日志。' }
                }
                if ($app.Process) {
                    try {
                        if (!$lines) { throw 'Report unavailable.' }
                        foreach ($line in $lines) { & $reportCheck ($line -replace '[\r\n]+',' ') }
                        $folder = Join-Path $state 'Reports'
                        $null = [IO.Directory]::CreateDirectory($folder)
                        $file = Join-Path $folder ($script:GuardStats.Start.ToString('yyyyMMdd-HHmmss') + '-' + $sessionId + '.txt')
                        [IO.File]::WriteAllLines($file, [string[]]$lines, [Text.Encoding]::UTF8)
                        & $reportCheck "报告已保存到 $file"
                    } catch { & $reportCheck '未能完整生成或保存报告，请查看保护日志。' }
                    finally { if ($denial) { try { $writer.WriteLine($denial) } catch {} } }
                }
            }
            if ($pipe) { $pipe.Dispose() }
            if ($parent) { $parent.Dispose() }
            if ($app.Process) { $app.Process.Dispose() }
        }
    }
    } finally {
        try { if ($pathLock) { $pathLock.Dispose() } }
        finally { if ($formalLock) { $formalLock.Dispose() } }
    }
    if ($outcome -ne 'Completed') { exit 1 }
    exit 0
}
