# Windows PowerShell 5.1. Default is read-only. No persistent "passed" token.
[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ExpectedManifest,
    [Parameter(Mandatory,ParameterSetName='Prepare')][switch]$Prepare,
    [Parameter(Mandatory,ParameterSetName='Apply')][switch]$Apply,
    [Parameter(Mandatory,ParameterSetName='Elevated')][switch]$AdminStage,
    [Parameter(Mandatory,ParameterSetName='Apply')]
    [Parameter(Mandatory,ParameterSetName='Elevated')][ValidateSet('Run','Defer')][string]$WfpTests,
    [Parameter(Mandatory,ParameterSetName='Elevated')][int]$CallerId,
    [Parameter(Mandatory,ParameterSetName='Elevated')][long]$CallerTicks,
    [Parameter(Mandatory,ParameterSetName='Elevated')][string]$CallerSid
)
$ErrorActionPreference='Stop'
$target=Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
$log=Join-Path $target 'last-update.log'
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$manifestPath=Join-Path (Split-Path $PSScriptRoot -Parent) 'review\sha256.json'
$entry=$PSCommandPath
$suite=Join-Path $PSScriptRoot 'Test-Candidate.ps1'
$mode=$PSCmdlet.ParameterSetName
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$elevated=[Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Assert-Phase($ModeName,[bool]$IsAdmin) {
    if (($ModeName -eq 'Elevated') -ne $IsAdmin) {throw 'Start from a non-elevated Windows PowerShell. Administrator access is only for the final stage.'}
}
function Open-CandidateSnapshot($Root,$Manifest,$Expected,$Handles) {
    # Keep read-only handles until the caller finishes, including the UAC handoff.
    $Handles.Add([IO.File]::Open($Manifest,'Open','Read','Read'))
    if ((Get-FileHash -LiteralPath $Manifest).Hash -ne $Expected) {throw 'Reviewed manifest mismatch.'}
    $rows=Get-Content -LiteralPath $Manifest -Raw -Encoding UTF8 | ConvertFrom-Json
    $paths=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($item in Get-ChildItem -LiteralPath $Root -Recurse -Force){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected candidate link.'}
        if(!$item.PSIsContainer){$paths.Add($item.FullName.Substring($Root.Length+1).Replace('\','/'),$item)}
    }
    $map=@{}
    foreach($row in $rows){
        if(!$paths.ContainsKey($row.path) -or $map.ContainsKey($row.path)){throw "Unknown or repeated candidate path: $($row.path)"}
        $file=$paths[$row.path].FullName
        $Handles.Add([IO.File]::Open($file,'Open','Read','Read'))
        if((Get-FileHash -LiteralPath $file).Hash -cne $row.candidate){throw "Candidate drift: $($row.path)"}
        $map[$row.path]=$row
    }
    if(!$map.Count -or $map.Count -ne $paths.Count){throw 'Unexpected candidate files.'}
    return $map
}
function Assert-InstalledBaseline($Root,$Snapshot) {
    foreach($name in Get-GuardUpdateFiles){
        if((Get-GuardUpdateHash (Join-Path $Root $name)) -cne $Snapshot["skill/$name"].baseline){
            throw "Installed baseline changed: $name"
        }
    }
}
function Invoke-UpdateFixture([string]$Path,[string]$Expected,[switch]$Full) {
    $arguments=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$Path)
    if ($Full) {$arguments+='-Full'}
    $output=@(& $ps @arguments 2>&1)
    $exitCode=$LASTEXITCODE
    $output | Out-File -FilePath $log -Append -Encoding UTF8
    if ($exitCode -ne 0 -or $Expected -cnotin $output) {throw 'Incomplete or failed validation. Update refused.'}
}
function Confirm-Idle {
    Assert-StandaloneMaintenance $target
    $check=Open-GuardUpdateLock $target -ReadOnly
    try {
        $null=Get-GuardPendingUpdateId $target
        Assert-GuardUpdateIdle $waitingLauncher
        if($elevated){Assert-GuardCleanIsolation $target}
    } finally { $check.Dispose() }
}
function Invoke-OfflineGate($PowerShell,$Suite) {
    $last=''
    $count=0
    & $PowerShell -NoProfile -NonInteractive -File $Suite -Full | ForEach-Object {
        $last=[string]$_
        if($last -cmatch '^Running Test-[a-zA-Z0-9-]+\.ps1$'){$count++}
        Write-Output $_
    }
    if($LASTEXITCODE -ne 0 -or $count -ne 40 -or $last -cne 'PASS 40 isolated test scripts'){throw 'Full offline regression incomplete. No elevation.'}
}
function Start-ApprovedStage {
    $me=[Diagnostics.Process]::GetCurrentProcess()
    try{
        $argsText='-NoProfile -NonInteractive -File "' + $entry + '" -AdminStage -ExpectedManifest ' + $ExpectedManifest +
            ' -WfpTests ' + $WfpTests + ' -CallerId ' + $PID + ' -CallerTicks ' + $me.StartTime.ToFileTimeUtc() + ' -CallerSid ' + $identity.User.Value
        $worker=Start-Process -FilePath $ps -ArgumentList $argsText -Verb RunAs -Wait -PassThru
        try{if($worker.ExitCode -ne 0){throw 'Elevated validation or transaction failed. Check the update log and pending recovery.'}}
        finally{$worker.Dispose()}
    }finally{$me.Dispose()}
}
function Assert-Caller {
    if($CallerSid -cne $identity.User.Value -or $CallerId -eq $PID){throw 'Different user or invalid caller.'}
    $proc=Get-CimInstance Win32_Process -Filter "ProcessId=$CallerId" -Property CommandLine -ErrorAction Stop
    $pattern='(?i)\s-File\s+"?'+[regex]::Escape($entry)+'"?\s+.*?-Apply(?:\s|$)'
    if(!$proc.CommandLine -or $proc.CommandLine -notmatch $pattern){throw 'Use the reviewed full path with powershell.exe -File and -Apply.'}
    $caller=[Diagnostics.Process]::GetProcessById($CallerId)
    try{
        if($caller.StartTime.ToFileTimeUtc() -ne $CallerTicks -or $caller.Path -ine $ps -or $caller.HasExited){throw 'Offline driver unavailable.'}
    }finally{$caller.Dispose()}
}
function Invoke-AdminUpdate {
    Assert-Caller
    Confirm-Idle
    Set-Content -LiteralPath $log -Encoding UTF8 -Value ("Started " + [DateTimeOffset]::Now.ToString('o') + " manifest=$ExpectedManifest WFP-tests=$WfpTests")
    try {
        if ($WfpTests -eq 'Run') {
            foreach ($test in 'Test-StrictMode.ps1','Test-GuardSupervisorWfp.ps1') {
                Confirm-Idle
                $expectedMarker=if($test -eq 'Test-StrictMode.ps1'){'RESULT: PASS'}else{'PASS independent WFP owner: blocked / granted / renewed / mid-sample revoked'}
                Invoke-UpdateFixture (Join-Path "$PSScriptRoot\tests" $test) $expectedMarker
            }
        } else {
            Add-Content $log 'NOT TESTED: real WFP integration and supervisor tests explicitly deferred.' -Encoding UTF8
        }
        . (Join-Path $PSScriptRoot 'skill\ClaudeGuardEvidence.ps1')
        $latest = (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
        $cursor = @{ RecordId = [Math]::Max([long]0, $latest - 4096) }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        # Benchmark only, do not retain any live event payloads.
        function Save-GuardAuditBatch { param($Directory,$Session,$Batch,$Coverage) }
        function Write-GuardEvidence {
            param($Directory, $Session, $Type, $Data, [switch]$RequireWrite)
            if ($Type -eq 'AuditReadFailed') { throw $Data.Error }
        }
        Save-GuardConnectionAudit -Directory $target -Session fixture -Cursor $cursor -Package 'fixture'
        if ($cursor.Failed -or $cursor.RecordId -lt $latest) { throw 'Security reader did not reach the target record.' }
        Add-Content $log ("Read last 4096 Security IDs in {0} ms" -f $timer.ElapsedMilliseconds) -Encoding UTF8
        Assert-Caller
        Confirm-Idle
        Assert-InstalledBaseline $target $snapshot
        $expected=@{}
        foreach($name in Get-GuardUpdateFiles){$expected[$name]=$snapshot["skill/$name"].baseline}
        & (Join-Path $PSScriptRoot 'Install-Strict.ps1') -Action UpdateStrictMonitoring -SyncBeforeUpdate -ExpectedBaseline $expected -WaitingLauncher $waitingLauncher |
            Tee-Object -Variable transaction | Add-Content $log -Encoding UTF8
        if (($transaction -join ' ') -notmatch 'Updated and verified\. RestoreId=[0-9a-f]{32}') {throw 'Missing transaction confirmation.'}
        Add-Content $log "PASS: verified transaction. WFP test selection=$WfpTests" -Encoding UTF8
    } catch {
        Add-Content $log "$($_.Exception.Message) $($_.ScriptStackTrace)" -Encoding UTF8
        throw
    }
}
function Invoke-OrdinaryStage {
    if($mode -eq 'Inspect'){Confirm-Idle;return}
    Invoke-OfflineGate $ps $suite
    if($mode -ne 'Apply'){return}
    Assert-InstalledBaseline $target $snapshot
    Confirm-Idle
    Start-ApprovedStage
}
if($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess){throw 'Use 64-bit Windows PowerShell 5.1.'}
Assert-Phase $mode $elevated
if(($mode -eq 'Apply' -and !$Apply) -or ($mode -eq 'Elevated' -and !$AdminStage)){throw 'Explicit request required.'}
$held=[Collections.Generic.List[IO.FileStream]]::new()
try{
    $snapshot=Open-CandidateSnapshot $PSScriptRoot $manifestPath $ExpectedManifest $held
    if(![string]::Equals($MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text,[IO.File]::ReadAllText($entry),[StringComparison]::Ordinal)){throw 'Entry changed before lock.'}
    . (Join-Path $PSScriptRoot 'Guard-Update.ps1')
    . (Join-Path $PSScriptRoot 'Guard-Setup.ps1')
    Assert-StandaloneMaintenance $target
    $waitingLauncher=$null
    if ($mode -eq 'Elevated') {
        Assert-Caller
        $waitingLauncher=Get-CommunityWaitingLauncher $CallerId $target
    } elseif ($mode -eq 'Apply') {
        $waitingLauncher=Get-CommunityWaitingLauncher $PID $target
    }
    Assert-InstalledBaseline $target $snapshot
    $null=Get-GuardPendingUpdateId $target
    "Verified reviewed snapshot ($($snapshot.Count) files) and installed baseline. Phase=$mode"
    if($mode -eq 'Elevated'){Invoke-AdminUpdate}else{Invoke-OrdinaryStage}
}finally{
    foreach($handle in $held){$handle.Dispose()}
    $identity.Dispose()
}
