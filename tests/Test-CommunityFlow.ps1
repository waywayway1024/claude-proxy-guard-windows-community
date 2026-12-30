$ErrorActionPreference='Stop'
$base=Split-Path $PSScriptRoot -Parent
. "$base\Community-Flow.ps1"
$r=@{Version='2.6.0-rc.8';WindowsPowerShell51=$true;Running=$false;ExistingInstall=$false;Stage='New'
     NextStep='ReviewSetup';Package='Found';CurlInstalled=$true;CoreInstalled=$true;PhysicalIPv4=$true
     RuleConflict=$false;ShortcutExists=$false;PortBusy=$false;Audit='Enabled';Profile='Shadowsocks'
     Ingress='Matched';Reason='None';Elevated=$true}
Assert-CommunityPreflight $r
foreach($key in @($r.Keys)) {
    $broken=$r.Clone();$broken[$key]=$null
    try {Assert-CommunityPreflight $broken} catch {continue}
    throw "Missing $key accepted"
}
foreach ($key in 'Running','ExistingInstall','RuleConflict','ShortcutExists','PortBusy') {
    $blocked=$r.Clone();$blocked[$key]=$true
    try {Assert-CommunityPreflight $blocked} catch {continue}
    throw "Conflict $key accepted"
}
foreach ($state in 'New','PendingTrial','TrialPassed','Active','ExistingOrLegacy','OtherInstallation','TrialFailed','Removing','Unknown') {
    $r.Stage=$state;$r.ExistingInstall=$state -ne 'New'
    $expected=switch($state){'New'{'Setup'} 'PendingTrial'{'Trial'} 'TrialPassed'{'Activate'} 'Active'{'Verify'} default{'Stop'}}
    if ((Get-CommunityAction $r) -cne $expected) {throw "Invalid transition: $state"}
}
$source=[IO.File]::ReadAllText("$base\skill\ClaudeGuardWfpPaths.cs")
if (!$source.Contains('0x7f000001, 27897);') -or $source.Contains('27897, 8001')) {throw 'Unexpected desktop permit'}
'PASS community wizard stages, missing inputs, conflicts and preview exclusion'
