param([Parameter(Mandatory)][string]$Node, [switch]$CheckOnly, [switch]$Strict, [switch]$StrictTrial, [switch]$AfterUpdate)

if (!$Strict) {throw 'Only the protected strict launcher is supported.'}
if ($Strict) {
    if ($CheckOnly) { throw 'Use either Strict or CheckOnly.' }
    $strictBroker = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict\Start-ClaudeGuardStrictBroker.ps1'
}

$ErrorActionPreference = 'Stop'
# The public repository's main branch authorizes explicit one-hop releases.
function Get-CommunityRank([string]$Tag) {
    if ($Tag -cnotmatch '\Av(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})(?:-rc\.([1-9][0-9]{0,6}))?\z') {throw 'Invalid release tag.'}
    $revision=if($Matches[4]){[int]$Matches[4]}else{[int]::MaxValue}
    [version]::new([int]$Matches[1],[int]$Matches[2],[int]$Matches[3],$revision)
}
function Select-CommunityOffer($Feed,[string]$Current) {
    if ($Feed.schema -ne 1 -or $Feed.product -cne 'ClaudeProxyGuardCommunity') {throw 'Invalid community channel.'}
    $items=@($Feed.updates | Where-Object { $_.from -ceq $Current })
    if (!$items.Count) {return}
    if ($items.Count -ne 1) {throw 'Ambiguous upgrade path.'}
    $item=$items[0]
    if ((Get-CommunityRank $item.to) -le (Get-CommunityRank $Current)) {throw 'Downgrade refused.'}
    foreach ($hash in $item.zip,$item.manifest) {
        if ($hash -isnot [string] -or $hash -cnotmatch '\A[A-F0-9]{64}\z') {throw 'Missing release pin.'}
    }
    $item
}
function Read-CommunityBytes([string]$Uri,[int]$Limit,[int]$Seconds) {
    Add-Type -AssemblyName System.Net.Http
    $handler=[Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect=$false
    $client=[Net.Http.HttpClient]::new($handler)
    $client.MaxResponseContentBufferSize=$Limit
    $client.Timeout=[TimeSpan]::FromSeconds($Seconds)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('ClaudeProxyGuardCommunity/1')
    try {
        for ($i=0;$i -lt 3;$i++) {
            $response=$client.GetAsync($Uri).GetAwaiter().GetResult()
            try {
                if ($response.StatusCode -eq 200) {return ,$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()}
                $next=$response.Headers.Location
                if ([int]$response.StatusCode -notin 301,302,303,307,308 -or !$next.IsAbsoluteUri -or
                    $next.Scheme -ne 'https' -or $next.Host -notin 'release-assets.githubusercontent.com','objects.githubusercontent.com' -or
                    $next.Port -ne 443 -or $next.UserInfo -or $Uri -like 'https://raw.githubusercontent.com/*') {throw 'Untrusted redirect or release unavailable.'}
                $Uri=$next.AbsoluteUri
            } finally {$response.Dispose()}
        }
        throw 'Too many redirects.'
    } finally {$client.Dispose()}
}
function Assert-CommunityBytes([byte[]]$Bytes,[string]$Expected) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {if ([BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') -cne $Expected) {throw 'Release hash mismatch.'}}
    finally {$sha.Dispose()}
}
function Get-CommunityOffer([string]$Current) {
    try {
        $raw=Read-CommunityBytes 'https://raw.githubusercontent.com/waywayway1024/claude-proxy-guard-windows-community/main/update-channel.json' 65536 4
    } catch {
        Write-Warning '暂时无法检查社区版更新，继续使用已安装的保护版本。'
        return
    }
    Select-CommunityOffer ([Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json -ErrorAction Stop) $Current
}
function Invoke-CommunityPackage($Offer,[string]$Root) {
    $base='https://github.com/waywayway1024/claude-proxy-guard-windows-community/releases/download/'+$Offer.to
    $manifest=Read-CommunityBytes "$base/sha256.json" 262144 20
    Assert-CommunityBytes $manifest $Offer.manifest
    $rows=[Text.Encoding]::UTF8.GetString($manifest) | ConvertFrom-Json
    $entry=@($rows | Where-Object path -CEQ 'Test-AndUpdateStrict.ps1')
    $launcher=@($rows | Where-Object path -CEQ 'skill/Start-ClaudeGuard.ps1')
    if ($entry.Count -ne 1 -or $launcher.Count -ne 1 -or $launcher[0].baseline -cne (Get-FileHash -LiteralPath "$Root\Start-ClaudeGuard.ps1").Hash) {
        throw 'Unexpected installed baseline.'
    }
    $zip=Read-CommunityBytes "$base/ClaudeProxyGuard-Community-$($Offer.to).zip" 8388608 60
    Assert-CommunityBytes $zip $Offer.zip
    $dir=Join-Path $env:LOCALAPPDATA ('GuardUpdate-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $dir
    $review=New-Item -ItemType Directory -Path "$dir\review"
    $file="$dir\review\sha256.json"
    [IO.File]::WriteAllBytes($file,$manifest)
    Add-Type -AssemblyName System.IO.Compression
    $buffer=[IO.MemoryStream]::new([byte[]]$zip,$false)
    $archive=[IO.Compression.ZipArchive]::new($buffer,[IO.Compression.ZipArchiveMode]::Read)
    $held=[Collections.Generic.List[IO.FileStream]]::new()
    try {
        $held.Add([IO.File]::Open($file,'Open','Read','Read'))
        if ((Get-FileHash -LiteralPath $file).Hash -cne $Offer.manifest) {throw 'Manifest changed.'}
        $total=0
        foreach ($part in $archive.Entries) {
            $path=$part.FullName
            $total+=$part.Length
            if ($total -gt 33554432 -or $path -cnotmatch '\A(?:(?:skill|tests)/)?(?:[a-zA-Z0-9.-]+\.(?:ps1|psm1|cs|md)|LICENSE)\z') {throw 'Invalid archive entry.'}
            $dest=Join-Path "$dir\package" $path
            $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
            $stream=$part.Open()
            try {
                $out=[IO.File]::Open($dest,'CreateNew','Write','None')
                try {$stream.CopyTo($out)} finally {$out.Dispose()}
            } finally {$stream.Dispose()}
            $held.Add([IO.File]::Open($dest,'Open','Read','Read'))
            $row=@($rows | Where-Object path -CEQ $path)
            if ($row.Count -ne 1 -or (Get-FileHash -LiteralPath $dest).Hash -cne $row[0].candidate) {throw 'Candidate file mismatch.'}
        }
        $driver="$dir\package\Test-AndUpdateStrict.ps1"
        if ($rows.Count -ne $archive.Entries.Count -or !(Test-Path -LiteralPath $driver -PathType Leaf)) {throw 'Incomplete update.'}
        Write-Host '正在执行完整离线回归，可能需要几分钟。请在 Windows 弹窗中确认升级。'
        Invoke-CommunityDriver $driver $Offer.manifest
        foreach ($row in $rows | Where-Object path -Like 'skill/*') {
            if ($row.path -eq 'skill/Read-DnsEvidence.ps1') {continue}
            if ((Get-FileHash -LiteralPath (Join-Path $Root $row.path.Substring(6))).Hash -cne $row.candidate) {throw 'Installed update not confirmed.'}
        }
    } finally {
        foreach ($handle in $held) {$handle.Dispose()}
        $archive.Dispose()
        $buffer.Dispose()
    }
}
function Invoke-CommunityDriver($Driver,$Digest) {
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File $Driver -Apply -ExpectedManifest $Digest -WfpTests Defer | Out-Host
    if ($LASTEXITCODE -ne 0) {throw 'Community update failed.'}
}
function Invoke-CommunityStartupUpdate($Root,$Current) {
    $offer=Get-CommunityOffer $Current
    if (!$offer) {return $false}
    Write-Host "发现社区版 $($offer.to)，正在自动更新。"
    Invoke-CommunityPackage $offer $Root
    return $true
}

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
            if ($deployment.Owner -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -or $Node -cnotmatch '^[0-9a-f]{32}$') {throw 'Incorrect community owner.'}
            if (!$StrictTrial -and !$AfterUpdate -and
                !(Test-Path -LiteralPath "$PSScriptRoot\setup.pending") -and !(Test-Path -LiteralPath "$PSScriptRoot\uninstall.pending") -and
                !(Get-Process -Name Claude,MihomoStrict,ProbeCurl -ErrorAction SilentlyContinue) -and
                !([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))) {
                $gate=[Threading.Mutex]::new($false,('Local\ClaudeGuardCommunityUpdate-'+$Node))
                $owned=$false
                try {
                    try {$owned=$gate.WaitOne(0)} catch [Threading.AbandonedMutexException] {$owned=$true}
                    if (!$owned) {throw 'Update already running.'}
                    $versionHandle.Dispose()
                    $versionHandle=$null
                    $updated=Invoke-CommunityStartupUpdate $PSScriptRoot 'v2.6.0-rc.9'
                    if (!$updated) {
                        $versionHandle=[IO.File]::Open((Join-Path $PSScriptRoot 'State\strict-version.lock'),'Open','Read','Read')
                        if (![string]::Equals($MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text,[IO.File]::ReadAllText($PSCommandPath),[StringComparison]::Ordinal) -or
                            [IO.Directory]::GetFiles($PSScriptRoot,'Start-ClaudeGuardStrictBroker.ps1.*.paused').Length) {throw 'Guard script changed before startup. Retry.'}
                    }
                } catch {
                    Write-Warning '社区版更新未完成，本次不启动 Claude。请检查升级日志或恢复状态后重试。'
                    throw
                } finally {
                    if ($owned) {$gate.ReleaseMutex()}
                    $gate.Dispose()
                }
                if ($updated) {
                    Write-Host '更新完成，正在进入新版保护启动流程。'
                    & $PSCommandPath -Strict -Node $Node -AfterUpdate
                    return
                }
            }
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
