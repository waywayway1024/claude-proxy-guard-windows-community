$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\skill\Start-ClaudeGuardStrictBroker.ps1')

function Start-Process { throw 'Unexpected external program' }
function Stop-Process { throw 'Unexpected external program' }
function Start-Sleep { $script:App.HasExited=$true }
function Invoke-Fixture($Scenario, [switch]$Trial, [switch]$AlreadyExited, [switch]$StartFails) {
    $script:Scenario = $Scenario
    $script:Ticks = $script:Starts = $script:Stops = 0
    $script:FailStart = $StartFails
    $script:App = [pscustomobject]@{ HasExited = [bool]$AlreadyExited; ExitCode = 0; MainWindowHandle = [IntPtr]1 }
    $script:App | Add-Member ScriptMethod Refresh {}
    $script:Worker = [pscustomobject]@{ HasExited = [bool]$AlreadyExited; ExitCode = 0 }
    $script:Worker | Add-Member ScriptMethod WaitForExit { $this.HasExited = $true; return $true }
    $null = Wait-GuardApplication $script:App $script:Worker ([IO.StringReader]::new('')) -Trial:$Trial 3>&1 6>&1
}

Invoke-Fixture Exit
Invoke-Fixture Trial -Trial
Invoke-Fixture AlreadyExited -AlreadyExited
$launchCalled = $false
try {
    Start-GuardApplication ([IO.StringReader]::new('DENIED: fixture')) ([IO.StringWriter]::new()) { $script:LaunchCalled = $true }
    throw 'Expected a denied handshake.'
} catch {
    if ($_.Exception.Message -cne 'Strict startup denied: DENIED: fixture') { throw }
}
if ($launchCalled) { throw 'A denied handshake invoked Claude startup.' }

