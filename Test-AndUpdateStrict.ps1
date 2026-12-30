#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$target = Join-Path $env:ProgramFiles 'ClaudeProxyGuardCommunity\Strict'
$log = Join-Path $target 'last-update.log'
. (Join-Path $PSScriptRoot 'Guard-Update.ps1')
. (Join-Path $PSScriptRoot 'Guard-Setup.ps1')
# Reject another product's installation before creating locks or writing a log.
Assert-StandaloneMaintenance $target
Assert-GuardOptionalItem $log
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
    $check=Open-GuardUpdateLock $target
    try {
        $null=Get-GuardPendingUpdateId $target
        Assert-GuardUpdateIdle
    } finally { $check.Dispose() }
}
try {
    Confirm-Idle
    Set-Content -LiteralPath $log -Encoding UTF8 -Value ("Started " + [DateTimeOffset]::Now.ToString('o'))
    $ps = Join-Path $PSHOME 'powershell.exe'
    Invoke-UpdateFixture "$PSScriptRoot\tests\Test-StrictMode.ps1" 'RESULT: PASS'
    Confirm-Idle
    Invoke-UpdateFixture "$PSScriptRoot\Test-Candidate.ps1" 'PASS 29 isolated test scripts' -Full
    Confirm-Idle
    Invoke-UpdateFixture "$PSScriptRoot\tests\Test-GuardSupervisorWfp.ps1" 'PASS independent WFP owner: blocked / granted / renewed / mid-sample revoked'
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
    Confirm-Idle
    # Sync and terminal source/live verification now share the transaction locks and automatic recovery.
    & .\Install-Strict.ps1 -Action UpdateStrictMonitoring -SyncBeforeUpdate | Add-Content $log -Encoding UTF8
    Add-Content $log 'PASS: Strict tests, WFP path sync, installation and hashes.' -Encoding UTF8
} catch {
    Add-Content $log "$($_.Exception.Message) $($_.ScriptStackTrace)" -Encoding UTF8
    exit 1
}
