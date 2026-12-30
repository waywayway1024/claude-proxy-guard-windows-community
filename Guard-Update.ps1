# Shared by the elevated installer and the offline copy fixtures. No actions on import.
function Get-GuardUpdateFiles {
    'ClaudeGuardMihomo.ps1','ClaudeGuardEvidence.ps1','ClaudeGuardWfpPaths.cs',
    'ClaudeGuardSupervisor.cs','ClaudeGuardStrict.psm1','ClaudeGuardIsolated04.psm1',
    'Start-ClaudeGuard.ps1','Unlock-ClaudeGuardStrict.ps1','Start-ClaudeGuardStrictBroker.ps1'
}

function Assert-GuardUpdateItem($Path) {
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected update link: $Path"
    }
}

function Assert-GuardOptionalItem($Path) {
    # Reject links, including dangling links, before opening or creating a file.
    $parent=[IO.Path]::GetDirectoryName($Path)
    if ([IO.Directory]::GetFileSystemEntries($parent,[IO.Path]::GetFileName($Path)).Length) {
        Assert-GuardUpdateItem $Path
    }
}

function Get-CommunityWaitingLauncher([int]$DriverId,[string]$Root) {
    $driver=Get-CimInstance Win32_Process -Filter "ProcessId=$DriverId" -Property ParentProcessId -ErrorAction Stop
    if (!$driver.ParentProcessId) {return}
    $proc=Get-CimInstance Win32_Process -Filter "ProcessId=$($driver.ParentProcessId)" -Property ProcessId,CommandLine -ErrorAction Stop
    if (!$proc.CommandLine) {return}
    $id=(Read-SetupManifest $Root).InstallId
    $launcher=[regex]::Escape((Join-Path $Root 'Start-ClaudeGuard.ps1'))
    if ($proc.CommandLine -notmatch ('\s-File\s+"'+$launcher+'"\s+-Strict\s+-Node\s+"?'+$id+'"?\s*$')) {return}
    $parent=[Diagnostics.Process]::GetProcessById($proc.ProcessId)
    try {
        if ($parent.Path -ine "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe") {throw 'Unexpected update parent.'}
        @{Id=$proc.ProcessId;Ticks=$parent.StartTime.ToFileTimeUtc();Line=$proc.CommandLine}
    } finally {$parent.Dispose()}
}
function Test-CommunityWaitingLauncher($Proc,$Waiting) {
    if (!$Waiting -or $Proc.ProcessId -ne $Waiting.Id -or $Proc.CommandLine -cne $Waiting.Line) {return $false}
    $parent=[Diagnostics.Process]::GetProcessById($Proc.ProcessId)
    try {return !$parent.HasExited -and $parent.StartTime.ToFileTimeUtc() -eq $Waiting.Ticks}
    finally {$parent.Dispose()}
}
function Assert-GuardUpdateIdle($Waiting=$null) {
    if (Get-Process Claude,MihomoStrict,ProbeCurl -ErrorAction SilentlyContinue) { throw 'Close Claude and the active guard first.' }
    # Legacy controllers lack the shared version lock. Inspect only script names, never log arguments.
    foreach ($proc in (Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -Property ProcessId,CommandLine -ErrorAction Stop)) {
        try {
            if ($proc.ProcessId -ne $PID -and $proc.CommandLine -match '(?i)(?:^|[\\/\s"''])(?:Start-ClaudeGuard(?:StrictBroker)?|Unlock-ClaudeGuardStrict)\.ps1(?:["''\s]|$)') {
                if (Test-CommunityWaitingLauncher $proc $Waiting) {continue}
                throw 'A guard startup, broker or unlock is still running. Wait for it to finish.'
            }
        } finally { if ($proc -is [IDisposable]) { $proc.Dispose() } }
    }
}

function Get-GuardUpdateHash($Path) {
    Assert-GuardUpdateItem $Path
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function Get-GuardPendingUpdateId($Root,[string]$RestoreId='') {
    $broker=@(Get-GuardUpdateFiles)[-1]
    $markers=@([IO.Directory]::GetFiles($Root,"$broker.*.paused"))
    if (!$markers.Count) { return }
    if ($markers.Count -ne 1 -or [IO.Path]::GetFileName($markers[0]) -cnotmatch '^Start-ClaudeGuardStrictBroker\.ps1\.([a-f0-9]{32})\.paused$') {
        throw 'Ambiguous pending update. Inspect backups before proceeding.'
    }
    $pendingId=$Matches[1]
    if ($RestoreId -cne $pendingId) { throw "Pending update. Use RestoreStrictMonitoring -RestoreId $pendingId before updating." }
    return $pendingId
}

function Assert-GuardCleanIsolation($Root) {
    $folder=Join-Path $Root 'Isolated04'
    Assert-GuardUpdateItem $folder
    if([IO.Directory]::GetFileSystemEntries($folder,'session.json').Length){
        throw 'Residual isolated proxy configuration. Complete protected recovery first.'
    }
}

function Open-GuardUpdateLock($Root,[switch]$ReadOnly) {
    Assert-GuardUpdateItem $Root
    $state=Join-Path $Root 'State'
    Assert-GuardUpdateItem $state
    $path=Join-Path $state 'strict-session.lock'
    Assert-GuardOptionalItem $path
    $handle=if($ReadOnly){[IO.File]::Open($path,'Open','Read','None')}
            else{[IO.File]::Open($path,'OpenOrCreate','ReadWrite','None')}
    try {
        $stateFile=Join-Path $state 'strict-state.json'
        Assert-GuardUpdateItem $stateFile
        $record=Get-Content -LiteralPath $stateFile -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($handle.Length -or $record.Version -ne 1 -or $record.Status -cne 'Ready' -or !$record.Baseline) {
            throw 'Update requires an idle Ready state without a fallback marker.'
        }
        if ($record.PSObject.Properties['UnlockReceipt']) {
            $strictModule=Import-Module (Join-Path $PSScriptRoot 'skill\ClaudeGuardStrict.psm1') -Scope Local -PassThru -ErrorAction Stop
            if (!(& $strictModule {param($d,$r) Test-StrictUnlockReceipt $d $r} $state $record.UnlockReceipt)) {
                throw 'Update requires a complete manual unlock receipt.'
            }
        }
        return $handle
    } catch { $handle.Dispose(); throw }
}

function Set-GuardUpdateFile($From,$To,$Expected) {
    $stage=$To+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    try {
        [IO.File]::Copy($From,$stage,$false)
        if ((Get-GuardUpdateHash $stage) -cne $Expected) { throw "Staging failed: $To" }
        if ([IO.File]::Exists($To)) {
            [IO.File]::Replace($stage,$To,[NullString]::Value)
        } else { [IO.File]::Move($stage,$To) }
        if ((Get-GuardUpdateHash $To) -cne $Expected) { throw "Verification failed: $To" }
    } finally { if ([IO.File]::Exists($stage)) { [IO.File]::Delete($stage) } }
}

function Invoke-GuardFileUpdate {
    [CmdletBinding(DefaultParameterSetName='Apply')]
    param([Parameter(Mandatory)][string]$Root,
          [Parameter(Mandatory,ParameterSetName='Apply')][string]$Source,
          [Parameter(Mandatory,ParameterSetName='Restore')][ValidatePattern('^[a-f0-9]{32}$')][string]$RestoreId,
          [scriptblock]$CheckIdle={},
          [Parameter(ParameterSetName='Apply')][scriptblock]$Prepare={})
    $ErrorActionPreference='Stop'
    $lock=Open-GuardUpdateLock $Root
    $trial=$null
    $versionLock=$null
    $updateError=$null
    try {
        $gate="$Root\State\strict-version.lock"
        Assert-GuardOptionalItem $gate
        $versionLock=[IO.File]::Open($gate,'OpenOrCreate','ReadWrite','None')
        Assert-GuardOptionalItem "$Root\TrialState"
        if ([IO.Directory]::Exists("$Root\TrialState")) {
            Assert-GuardUpdateItem "$Root\TrialState"
            Assert-GuardOptionalItem "$Root\TrialState\strict-session.lock"
            $trial=[IO.File]::Open("$Root\TrialState\strict-session.lock",'OpenOrCreate','ReadWrite','None')
        }
        & $CheckIdle
        $names=@(Get-GuardUpdateFiles)
        $broker=$names[-1]
        $pendingId=Get-GuardPendingUpdateId $Root $RestoreId
        if (!$RestoreId) { Assert-GuardUpdateItem $Source }
        $store=Join-Path $Root 'Updates'
        Assert-GuardOptionalItem $store
        $null=[IO.Directory]::CreateDirectory($store)
        Assert-GuardUpdateItem $store
        if ($RestoreId) {
            $id=$RestoreId
            $folder=Join-Path $store $id
            Assert-GuardUpdateItem $folder
            Assert-GuardUpdateItem "$folder\manifest.json"
            $plan=Get-Content -LiteralPath "$folder\manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($plan.Id -cne $id -or $plan.Version -ne 1) { throw 'Invalid update manifest.' }
        } else {
            & $Prepare
            $id=[guid]::NewGuid().ToString('N')
            $folder=Join-Path $store $id
            $plan=@{Version=1;Id=$id;Before=@{};After=@{}}
            foreach ($name in $names) {
                $plan.Before[$name]=Get-GuardUpdateHash "$Root\$name"
                $plan.After[$name]=Get-GuardUpdateHash "$Source\$name"
            }
            if (!@($names|Where-Object {$plan.Before[$_] -cne $plan.After[$_]}).Count) { return 'Already current.' }
            $null=[IO.Directory]::CreateDirectory($folder)
            Assert-GuardUpdateItem $folder
            foreach ($name in $names) { [IO.File]::Copy("$Root\$name","$folder\$name",$false) }
            [IO.File]::WriteAllText("$folder\manifest.json",($plan|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
        }
        # Removing the broker entry point prevents mixed-version starts even after a hard interruption.
        $paused="$Root\$broker.$id.paused"
        $resume=$RestoreId -and $pendingId
        if ($resume) {
            $pausedHash=Get-GuardUpdateHash $paused
            if ($pausedHash -cne $plan.Before.$broker -and $pausedHash -cne $plan.After.$broker) {
                throw 'Pending broker does not match this backup. Manual inspection required.'
            }
        }
        foreach ($name in $names) {
            if ((Get-GuardUpdateHash "$folder\$name") -cne $plan.Before.$name -or $plan.After.$name -cnotmatch '^[A-F0-9]{64}$') {
                throw "Backup verification failed: $name"
            }
            $live="$Root\$name"
            Assert-GuardOptionalItem $live
            if ($resume) { continue } # Only the exact verified interrupted transaction can repair torn or absent files.
            $actual=Get-GuardUpdateHash $live
            $expected=if ($RestoreId) { $plan.After.$name } else { $plan.Before.$name }
            if ($actual -cne $expected) {throw "Unexpected live version: $name"}
        }
        & $CheckIdle
        Write-Output "Verified update backup: $id"
        if (!$resume) { [IO.File]::Move("$Root\$broker",$paused) }
        try {
            if (!$RestoreId) {
                & $CheckIdle
                foreach ($name in $names) {
                    if ($name -eq $broker -or $plan.Before.$name -cne $plan.After.$name) {
                        Set-GuardUpdateFile "$Source\$name" "$Root\$name" $plan.After.$name
                    }
                }
                foreach ($name in $names) {
                    if ((Get-GuardUpdateHash "$Root\$name") -cne $plan.After.$name -or
                        (Get-GuardUpdateHash "$Source\$name") -cne $plan.After.$name) {throw "Incomplete update: $name"}
                }
            }
        } catch { $updateError=$_ }
        if ($RestoreId -or $updateError) {
            # Restore the entry point last. A failed recovery retains both the backup and the paused file.
            try {
                if ([IO.File]::Exists("$Root\$broker")) {
                    # Keep the verified paused copy intact even if the just-written broker is corrupt.
                    Assert-GuardUpdateItem "$Root\$broker"
                    [IO.File]::Move("$Root\$broker","$folder\interrupted-$([guid]::NewGuid().ToString('N')).bin")
                }
                foreach ($name in $names) {
                    $live="$Root\$name"
                    if (![IO.File]::Exists($live) -or (Get-GuardUpdateHash $live) -cne $plan.Before.$name) {
                        Set-GuardUpdateFile "$folder\$name" $live $plan.Before.$name
                    }
                }
            } catch { throw "Recovery incomplete. Retain backup $id and retry RestoreStrictMonitoring. $($_.Exception.Message)" }
        }
        [IO.File]::Delete($paused)
        if ($updateError) {throw $updateError}
        if ($RestoreId) { "Restored verified backup $id" } else { "Updated and verified. RestoreId=$id" }
    } finally {
        try { if ($trial) { $trial.Dispose() } }
        finally {
            try { if ($versionLock) { $versionLock.Dispose() } }
            finally { $lock.Dispose() }
        }
    }
}
