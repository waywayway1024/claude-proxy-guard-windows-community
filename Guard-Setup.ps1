# Only functions on import. Never return node credentials to the calling agent.
function Assert-SetupNode([string]$Name) {
    if (!$Name -or $Name.Length -gt 256 -or $Name -cne $Name.Trim() -or $Name -match '[\x00-\x1f"%]|\\$|^-') {
        throw 'Unsupported node name. Rename the node in Clash and retry.'
    }
}

function Expand-SetupInlineNode([string]$Text,[int]$Depth) {
    # Only a flat flow map. Preserve quoted commas and reject unparsed tails.
    if ($Text -cnotmatch '^\{(.*)\} *(?:#.*)?$') {throw 'Unsupported inline YAML.'}
    $body=$Matches[1]
    $field='\G *([a-z-]+): +("[^"\\]+"|''(?:[^'']|'''')+''|[^,{}\[\]"'']+) *(,|\z)'
    $offset=0
    while ($offset -lt $body.Length) {
        $match=[regex]::Match($body.Substring($offset),$field)
        if (!$match.Success) {throw 'Unsupported inline YAML field.'}
        $value=$match.Groups[2].Value.TrimEnd()
        if ($value -match '^[^''"].*\s#|^#') {throw 'Unsupported inline YAML comment.'}
        (' '*$Depth)+$match.Groups[1].Value+': '+$value
        $offset+=$match.Length
    }
}

function Read-SetupProfile([string[]]$Lines,[string]$Name) {
    Assert-SetupNode $Name
    # Keep list items separate even when name is the last field.
    $inside=$false
    $seen=$false
    $listDepth=$null
    $item=$null
    $selected=$null
    foreach($line in $Lines) {
        if ($line -match '^\s*(#.*)?$') {continue}
        if ($line -cmatch '^proxies: *(?:#.*)?$') {
            if ($seen) {throw 'Duplicate proxies YAML section.'}
            $seen=$inside=$true
            continue
        }
        if (!$inside) {continue}
        if ($line -match '^[^\s-]') {$inside=$false;continue}
        if ($line -cmatch '^( *)-( +)(.*)$' -and ($null -eq $listDepth -or $Matches[1].Length -le $listDepth)) {
            if ($null -ne $listDepth -and $Matches[1].Length -ne $listDepth) {throw 'Inconsistent node list indentation.'}
            $listDepth=$Matches[1].Length
            $depth=$listDepth+1+$Matches[2].Length
            $line=(' '*$depth)+$Matches[3]
            $item=[Collections.Generic.List[string]]::new()
            $hasName=$false
        }
        if ($null -eq $item) {throw 'Unsupported proxies YAML.'}
        $fields=if ($line -cmatch '^( +)(\{.*)$' -and $Matches[1].Length -eq $depth) {
            Expand-SetupInlineNode $Matches[2] $depth
        } else {$line}
        foreach ($field in $fields) {
            if ($field -cmatch '^( +)name: +(.+?)\s*$' -and $Matches[1].Length -eq $depth) {
                if ($hasName) {throw 'Duplicate node label field.'}
                $hasName=$true
                $label=$Matches[2]
                if ($label -cmatch '^"([^"\\]+)"(?: +#.*)?$' -or $label -cmatch "^'((?:[^']|'')+)'(?: +#.*)?$") {
                    $label=$Matches[1]
                    if ($Matches[0].StartsWith("'")) {$label=$label.Replace("''","'")}
                } elseif ($label -match '^[!&*#>{|''"\[]|:\s') {
                    throw 'Unsupported YAML node label.'
                } else {
                    $label=$label -replace ' +#.*$',''
                }
                if ([string]::Equals($label,$Name,[StringComparison]::Ordinal)) {
                    if ($null -ne $selected) {throw 'Duplicate node definition.'}
                    $selected=$item
                    $indent=$depth
                }
                continue
            }
            $item.Add($field)
        }
    }
    if ($null -eq $selected) {throw 'Selected node definition not found.'}
    $keys=@{}
    $plugin=@{}
    $inPlugin=$false
    $pluginDepth=$null
    foreach($line in $selected) {
        if ($line -cnotmatch '^( +)([a-z-]+): *(.*?)\s*$') {throw 'Unsupported node YAML. Use a simple block mapping.'}
        $depth=$Matches[1].Length
        $key=$Matches[2]
        $value=$Matches[3]
        if ($depth -eq $indent) {
            if ($keys.ContainsKey($key) -or $key -cnotin 'type','server','port','cipher','password','plugin','plugin-opts','udp') {
                throw 'Duplicate or unsupported Shadowsocks setting.'
            }
            $inPlugin=$key -ceq 'plugin-opts'
            if ($inPlugin) {
                if ($value) {throw 'Expected block plugin settings.'}
                $keys[$key]=$plugin
                continue
            }
            $map=$keys
        } elseif ($inPlugin -and $depth -gt $indent -and (!$pluginDepth -or $depth -eq $pluginDepth) -and $key -cin 'mode','host' -and !$plugin.ContainsKey($key)) {
            $pluginDepth=$depth
            $map=$plugin
        } else {throw 'Unsupported nested node settings.'}
        if ($value -cmatch '^"([^"\\]+)"$' -or $value -cmatch "^'([^']+)'$") { $value=$Matches[1] }
        elseif (!$value -or $value -match '^[!&*#>{|''"\[]|\s#|:\s') {throw 'Unsupported YAML scalar.'}
        $map[$key]=$value
    }
    if ($keys.type -cne 'ss' -or !$keys.password -or !$keys.server -or !$keys.cipher -or
        $keys.port -notmatch '^[1-9][0-9]{0,4}$' -or [int]$keys.port -gt 65535) {
        throw 'Select one concrete Shadowsocks node with a complete block definition.'
    }
    if ($keys.plugin -or $keys.ContainsKey('plugin-opts')) {
        if ($keys.plugin -cne 'obfs' -or $plugin.mode -cnotin 'http','tls' -or !$plugin.host) {throw 'Only simple obfs is supported.'}
    }
    return $keys
}

function Get-SetupConfigPath {
    Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml'
}

function Get-SetupCore {
    $pipe=Open-GuardMihomoPipe
    try {
        $core=Get-GuardPipeCore $pipe
        if (!$core) {throw 'Cannot verify Mihomo control pipe owner.'}
        if (!(Test-GuardCorePath $core.Image)) {throw 'Unsafe or inaccessible core path.'}
        $core
    } finally {$pipe.Dispose()}
}

function Test-SetupSettingsEqual($Before,$After) {
    if ($Before -isnot [hashtable] -or $After -isnot [hashtable] -or $Before.Count -ne $After.Count) {return $false}
    foreach ($key in $Before.Keys) {
        if (!$After.ContainsKey($key)) {return $false}
        if ($Before[$key] -is [hashtable]) {
            if (!(Test-SetupSettingsEqual $Before[$key] $After[$key])) {return $false}
        } elseif (![string]::Equals($Before[$key],$After[$key],[StringComparison]::Ordinal)) {return $false}
    }
    return $true
}

function Assert-SetupSelectionUnchanged($Before,$After) {
    if (![string]::Equals($Before.Node,$After.Node,[StringComparison]::Ordinal) -or
        ![string]::Equals($Before.Server,$After.Server,[StringComparison]::Ordinal) -or
        !(Test-SetupSettingsEqual $Before.Settings $After.Settings)) {
        throw 'Selected node changed during setup.'
    }
}

function Assert-SetupCoreIdentity($Expected,$Actual,[string]$Hash) {
    if (!$Expected.Image -or !$Expected.Owner -or !$Hash -or
        $Actual.Owner -ne $Expected.Owner -or $Actual.Image -ine $Expected.Image -or
        (Get-GuardUpdateHash $Actual.Image) -cne $Hash) {throw 'Clash core changed during setup.'}
}

function Assert-SetupCoreCopy([string]$Path,[string]$Hash) {
    if (!$Hash -or (Get-GuardUpdateHash $Path) -cne $Hash) {throw 'Copied core does not match the verified source.'}
}

function Get-SetupSelection($Core=(Get-SetupCore)) {
    $name=(Invoke-GuardBrokerMihomo '/proxies/GLOBAL').now
    if ((Invoke-GuardBrokerMihomo '/configs').mode -cne 'global') {throw 'Select Global mode in Clash.'}
    $config=Get-SetupConfigPath
    if (!(Test-Path -LiteralPath $config -PathType Leaf)) {throw 'Clash configuration missing.'}
    $settings=Read-SetupProfile (Get-Content -LiteralPath $config -Encoding UTF8 -ErrorAction Stop) $name
    $after=Get-SetupCore
    if ($Core.Owner -ne $after.Owner -or $Core.Image -ine $after.Image) {throw 'Mihomo control pipe changed.'}
    $live=@(Get-NetTCPConnection -ErrorAction Stop |
        Where-Object {$_.State -eq 'Established' -and $_.OwningProcess -eq $Core.Owner -and $_.RemotePort -eq [int]$settings.port} |
        Select-Object -ExpandProperty RemoteAddress -Unique)
    $entry=$settings.server
    $settings.Remove('server')
    $ip=$null
    $numeric=[ipaddress]::TryParse($entry,[ref]$ip)
    if ($numeric -and ($ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -cne $entry)) {throw 'Invalid numeric server.'}
    @{Core=$Core; Node=$name; Settings=$settings; Server=$entry; Numeric=$numeric; Live=$live}
}

function Confirm-SetupIngress($Selection,[string]$Address) {
    $ip=$null
    if (![ipaddress]::TryParse($Address,[ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -cne $Address -or
        $Address -match '^(0|10|127|22[4-9]|2[3-5]\d)\.|^169\.254\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^198\.(18|19)\.|^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.') {
        throw 'A canonical public IPv4 ingress is required.'
    }
    if (($Selection.Numeric -and $Address -cne $Selection.Server) -or $Address -notin $Selection.Live) {throw 'Ingress does not match an established Mihomo connection to the node port.'}
    @{Node=$Selection.Node;IngressAddress=$Address;Settings=$Selection.Settings}
}

function Assert-SetupTrial($Formal,$TrialRecord,$Event) {
    if ($Formal.Status -cne 'Ready' -or !$Formal.Baseline.MihomoConfigHash -or
        $TrialRecord.Baseline.MihomoConfigHash -cne $Formal.Baseline.MihomoConfigHash -or
        $TrialRecord.Status -cne 'LOCKDOWN' -or $Event.Type -cne 'Monitor' -or
        $Event.Result.Status -cne 'LOCKDOWN' -or $Event.Result.Error -notmatch 'Clash no longer selects the approved node' -or
        $Event.Result.Lease -cne 'Released' -or $Event.Result.Processes -cne 'Stopped' -or !$Event.Result.ProxyStoppedUtc -or
        $Event.Result.ProxyStopError -or $Event.Result.ReleaseError) {throw 'Expected a completed, clean trial lockdown after changing Clash mode.'}
}

function Get-SetupOwner {
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

function Read-SetupManifest($Root) {
    Assert-GuardUpdateItem (Split-Path -Parent $Root)
    $file=Join-Path $Root 'install-manifest.json'
    Assert-GuardUpdateItem $Root
    Assert-GuardUpdateItem $file
    $m=Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($m.Setup -cne 'Community1' -or $m.Owner -cne (Get-SetupOwner) -or !$m.ProgramPaths -or $m.InstallId -cnotmatch '^[0-9a-f]{32}$') {
        throw 'Not a standalone installation owned by this Windows account. No changes made.'
    }
    $m
}

function Assert-StandaloneMaintenance($Root) {
    $null=Read-SetupManifest $Root
    foreach ($marker in 'setup.pending','uninstall.pending') {
        if (Test-Path -LiteralPath (Join-Path $Root $marker) -ErrorAction Stop) {
            throw 'Complete or recover pending setup before maintenance.'
        }
    }
    Assert-GuardUpdateItem (Join-Path $Root 'State')
}

function Get-SetupArguments([string]$Launcher,[string]$Name) {
    Assert-SetupNode $Name
    '-NoProfile -NoExit -ExecutionPolicy Bypass -File "'+$Launcher+'" -Strict -Node "'+$Name+'"'
}

function Test-SetupPortBusy {
    [bool]([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
        Where-Object Port -eq 27897)
}

function Test-SetupRuleConflict {
    foreach ($store in 'PersistentStore','ActiveStore') {
        if (Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop |
            Where-Object Name -in 'ClaudeProxyGuardCommunity-BlockDirect','ClaudeProxyOnly-Desktop' |
            Select-Object -First 1) {return $true}
    }
    return $false
}

function Test-SetupRoute {
    Import-Module (Join-Path $source 'ClaudeGuardIsolated04.psm1') -ErrorAction Stop
    [bool](Get-GuardPhysicalRoute)
}

function Get-SetupAudit {
    . "$source\ClaudeGuardEvidence.ps1"
    if(Test-GuardConnectionAuditPolicy){'Enabled'}else{'Disabled'}
}

function Get-SetupPackageStatus {
    $packages=@(Get-AppxPackage -Name AnthropicPBC.Claude -ErrorAction Stop)
    if (!$packages.Count) {return 'Missing'}
    if ($packages.Count -ne 1) {return 'Multiple'}
    $root=$packages[0].InstallLocation
    if (!$root -or !(Test-Path -LiteralPath ([IO.Path]::Combine($root,'app\Claude.exe')) -PathType Leaf -ErrorAction Stop)) {return 'Incomplete'}
    'Found'
}

function Get-SetupNextStep($Report) {
    if ($Report.Stage -eq 'Unknown') {if ($Report.Elevated) {return 'ReviewUnknown'}; return 'CheckAdmin'}
    if ($Report.Stage -ne 'New') {return $Report.Stage}
    if (!$Report.WindowsPowerShell51) {return 'UsePowerShell51'}
    if ($Report.Running) {return 'WaitForIdle'}
    if ($Report.ShortcutExists -or $Report.RuleConflict) {return 'ReviewExisting'}
    if ($Report.PortBusy) {return 'PortInUse'}
    if ($Report.Package -eq 'Unknown' -or $Report.Audit -eq 'Unknown' -or
        $Report.Reason -in 'ControlPipeUnavailable','CorePathUnverified','ReadFailed' -or
        $null -in @($Report.PhysicalIPv4,$Report.RuleConflict,$Report.PortBusy,$Report.ShortcutExists,$Report.CurlInstalled,$Report.Running)) {
        if ($Report.Elevated) {return 'ReviewUnknown'}
        return 'CheckAdmin'
    }
    if (!$Report.ClaudeInstalled) {return 'CheckClaude'}
    if (!$Report.CurlInstalled) {return 'CheckCurl'}
    if (!$Report.PhysicalIPv4) {return 'CheckRoute'}
    if ($Report.Audit -ne 'Enabled') {return 'ReviewAudit'}
    if ($Report.Reason -ne 'None') {return $Report.Reason}
    if ($Report.Ingress -ne 'Matched') {return $Report.Ingress}
    'ReviewSetup'
}

function Test-OtherGuard {
    # Presence only. Never open, upgrade or remove another deployment.
    $other=Join-Path $env:ProgramFiles 'ClaudeProxyGuard\Strict'
    $shortcut=Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Claude（代理保护）.lnk'
    return ((Test-Path -LiteralPath $other -ErrorAction Stop) -or (Test-Path -LiteralPath $shortcut -ErrorAction Stop))
}

function Show-SetupStatus {
    $result=[ordered]@{
        Version='2.6.0-rc.7'; WindowsPowerShell51=($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1 -and [Environment]::Is64BitProcess)
        Elevated=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        ClaudeInstalled=$null; Package='Unknown'; Running=$null; ShortcutExists=$null; ExistingInstall=$null
        CoreInstalled=$null; CoreSource='Unknown'; CoreChannel='Unknown'; CurlInstalled=$null
        PhysicalIPv4=$null; RuleConflict=$null; PortBusy=$null
        Audit='Unknown'; Profile='Unavailable'; Reason='None'; Ingress='Unknown'; Stage='Unknown'
    }
    try {
        if (Test-OtherGuard) {
            $result.Stage='OtherInstallation'
            $result.NextStep='Stop'
            $result.ExistingInstall=$true
            [pscustomobject]$result | ConvertTo-Json -Compress
            return
        }
    } catch {
        $result.NextStep='ReviewUnknown'
        [pscustomobject]$result | ConvertTo-Json -Compress
        return
    }
    try {
        $result.ExistingInstall=Test-Path -LiteralPath $target -ErrorAction Stop
        if (!$result.ExistingInstall) {$result.Stage='New'}
    } catch {}
    try {$result.Package=Get-SetupPackageStatus; $result.ClaudeInstalled=$result.Package -eq 'Found'} catch {}
    try {$result.Running=[bool](Get-Process -ErrorAction Stop | Where-Object ProcessName -in 'Claude','MihomoStrict','ProbeCurl')} catch {}
    try {$result.ShortcutExists=Test-Path -LiteralPath $desktopLink -ErrorAction Stop} catch {}
    try {$result.CurlInstalled=Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\curl.exe') -PathType Leaf -ErrorAction Stop} catch {}
    try {$result.PortBusy=Test-SetupPortBusy} catch {}
    try {$result.RuleConflict=Test-SetupRuleConflict} catch {}
    try {$result.PhysicalIPv4=Test-SetupRoute} catch {}
    if ($result.ExistingInstall) {
        $result.Stage='ExistingOrLegacy'
        try {
            $m=Read-SetupManifest $target
            $result.Stage=if (Test-Path -LiteralPath "$target\uninstall.pending") {'Removing'}
            elseif (Test-Path -LiteralPath "$target\setup.pending") {'PendingTrial'} else {'Active'}
            if ($result.Stage -eq 'Active' -and !$result.ShortcutExists) {$result.Stage='MissingShortcut'}
            if ($result.Stage -eq 'PendingTrial') {
                $formal=Get-Content "$state\strict-state.json" -Raw -Encoding UTF8 | ConvertFrom-Json
                $snapshot=Get-Content "$trialState\strict-state.json" -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($snapshot.Status -eq 'LOCKDOWN') {$result.Stage='TrialFailed'}
                $event=Get-Content "$trialState\strict-events.jsonl" -Tail 1 -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
                Assert-SetupTrial $formal $snapshot $event
                $result.Stage='TrialPassed'
            }
        } catch {}
    }
    try {$result.Audit=Get-SetupAudit} catch {}
    try {
        $core=Get-SetupCore
        $result.CoreInstalled=$true
        $result.CoreSource=$core.Kind
        $result.CoreChannel=if ($core.Image -like '*-alpha.exe') {'Alpha'} else {'Stable'}
        $selection=Get-SetupSelection $core
        $result.Profile='Shadowsocks'
        if (!$selection.Live.Count) {$result.Ingress='NoActiveSocket'}
        elseif (!$selection.Numeric) {$result.Ingress='ConfirmWithProvider'}
        elseif ($selection.Server -notin $selection.Live) {$result.Ingress='Mismatch'}
        else {
            try {$null=Confirm-SetupIngress $selection $selection.Server; $result.Ingress='Matched'}
            catch {$result.Ingress='InvalidIngress'}
        }
    } catch {
        $result.Reason=switch -Regex ($_.Exception.Message) {
            'Multiple trusted' {'MultiplePipes';break}
            'core path' {'CorePathUnverified';break}
            'configuration missing' {'ConfigMissing';break}
            'pipe|Mihomo API' {'ControlPipeUnavailable';break}
            'Global mode' {'SelectGlobal';break}
            'node name' {'RenameNode';break}
            'Shadowsocks|node|YAML|plugin' {'UnsupportedProfile';break}
            default {'ReadFailed'}
        }
    }
    $result.NextStep=Get-SetupNextStep $result
    [pscustomobject]$result | ConvertTo-Json -Compress
}

function Invoke-SetupMaintenance([switch]$Remove) {
    $m=Read-SetupManifest $target
    $null=Get-GuardPendingUpdateId $target
    foreach($marker in 'setup.pending','uninstall.pending') {
        $markerPath=Join-Path $target $marker
        Assert-GuardOptionalItem $markerPath
        if ([IO.File]::Exists($markerPath) -and [IO.File]::ReadAllText($markerPath) -cne $m.InstallId) {throw 'Unexpected setup marker.'}
    }
    Assert-GuardUpdateIdle
    $pending=Join-Path $target 'setup.pending'
    $removing=Join-Path $target 'uninstall.pending'
    $psExe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $locks=@()
    try {
        foreach($folder in $state,$trialState,$iso) {Assert-GuardUpdateItem $folder}
        foreach($file in "$state\strict-version.lock","$state\strict-session.lock","$trialState\strict-session.lock") {
            Assert-GuardOptionalItem $file
            $locks+=[IO.File]::Open($file,'OpenOrCreate','ReadWrite','None')
        }
        Assert-GuardUpdateIdle
        $shell=New-Object -ComObject WScript.Shell
        $expected=Get-SetupArguments $strictLauncher $m.InstallId
        $description="Claude Proxy Guard $($m.InstallId)"
        if (Test-Path -LiteralPath $desktopLink) {
            Assert-GuardUpdateItem $desktopLink
            $link=$shell.CreateShortcut($desktopLink)
            if ($link.TargetPath -ine $psExe -or $link.Arguments -cne $expected -or $link.Description -cne $description) {
                throw 'Unrelated or modified shortcut. Move it aside before continuing.'
            }
        }
        if (!$Remove) {
            if (!(Test-Path -LiteralPath $pending) -or (Test-Path -LiteralPath $removing) -or $locks[1].Length -or $locks[2].Length) {throw 'Installation cannot be activated in its current state.'}
            $formal=Get-Content "$state\strict-state.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            $trialRecord=Get-Content "$trialState\strict-state.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            $event=Get-Content "$trialState\strict-events.jsonl" -Tail 1 -Encoding UTF8 | ConvertFrom-Json
            Assert-SetupTrial $formal $trialRecord $event
            if ($formal.Baseline.ClashNode -cne $m.Node -or (Invoke-GuardBrokerMihomo '/configs').mode -cne 'global' -or
                (Invoke-GuardBrokerMihomo '/proxies/GLOBAL').now -cne $m.Node) {throw 'Restore the original Global node before activation.'}
            if (!(Test-GuardConnectionAuditPolicy)) {throw 'Connection auditing must be enabled before activation.'}
            $scan=Sync-GuardCurrentPaths $target -Trial
            Assert-GuardPathScan $scan
            if (Compare-Object $m.ProgramPaths $scan.Paths) {throw 'Application changed. Reinstall and repeat the trial.'}
            [ClaudeGuardWfpPaths]::Replace($appPolicy,$m.ProgramPaths,$scan.Paths)
            if (![IO.File]::Exists($desktopLink)) {
                $temp=Join-Path ([IO.Path]::GetDirectoryName($desktopLink)) ('.guard-'+[guid]::NewGuid().ToString('N')+'.lnk')
                try {
                    $link=$shell.CreateShortcut($temp)
                    $link.TargetPath=$psExe
                    $link.Arguments=$expected
                    $link.Description=$description
                    $link.WorkingDirectory=$target
                    $link.Save()
                    $saved=$shell.CreateShortcut($temp)
                    if ($saved.Arguments -cne $expected -or $saved.TargetPath -ine $psExe -or $saved.Description -cne $description) {throw 'Invalid shortcut.'}
                    [IO.File]::Move($temp,$desktopLink)
                } finally { [IO.File]::Delete($temp) }
            }
            [IO.File]::Delete($pending)
            Write-Output '严格模式已启用。请用普通权限双击桌面 Claude（社区版代理保护）。'
            return
        }
        if ((Read-Host '卸载会移除本安装的持久网络阻断、节点凭据与启动入口。确认退出 Claude 后输入 REMOVE') -cne 'REMOVE') {throw 'Cancelled.'}
        Assert-GuardUpdateIdle
        if (![IO.File]::Exists($removing)) { [IO.File]::WriteAllText($removing,$m.InstallId) }
        if ([IO.File]::Exists($desktopLink)) { [IO.File]::Delete($desktopLink) }
        # Interrupted sessions are copies of the credential-bearing session.json.
        # Never recurse, follow links or remove unrelated files from the archive.
        foreach ($path in [IO.Directory]::GetFiles($iso,'interrupted-*.json')) {
            if ([IO.Path]::GetFileName($path) -cnotmatch '\Ainterrupted-[0-9a-f]{32}\.json\z') {continue}
            Assert-GuardUpdateItem $path
            [IO.File]::Delete($path)
        }
        foreach ($leaf in 'approved-node.json','session.json','cache.db') {
            $path=Join-Path $iso $leaf
            Assert-GuardOptionalItem $path
            [IO.File]::Delete($path)
        }
        [ClaudeGuardWfpPaths]::Replace($ingressPolicy,[string[]]@($enginePath),[string[]]@())
        [ClaudeGuardWfpPaths]::Replace($probePolicy,[string[]]@($probePath),[string[]]@())
        [ClaudeGuardWfpPaths]::Replace($appPolicy,[string[]]$m.ProgramPaths,[string[]]@())
        foreach($path in @($enginePath,$probePath)+@(Get-GuardUpdateFiles | ForEach-Object {Join-Path $target $_})) {
            Assert-GuardOptionalItem $path
            [IO.File]::Delete($path)
        }
    } finally {foreach ($handle in $locks) {$handle.Dispose()}}
    # Keep audit records and update backups. Never recursively delete a directory.
    $archive=Join-Path (Split-Path -Parent $target) ('Removed-'+$m.InstallId)
    [IO.Directory]::Move($target,$archive)
    Write-Output "已卸载。日志、状态与备份保留在 $archive 。未修改 Clash、Windows 审计策略或普通模式。"
}
