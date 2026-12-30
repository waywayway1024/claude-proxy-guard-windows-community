# Read source as text. Never execute installer, startup, unlock, or elevation paths.
$ErrorActionPreference='Stop'
$base=Split-Path $PSScriptRoot -Parent
. "$base\Guard-Update.ps1"
. "$base\skill\Start-ClaudeGuardStrictBroker.ps1"
foreach ($file in 'Start-ClaudeGuard','Start-ClaudeGuardStrictBroker','Unlock-ClaudeGuardStrict') {
    $path="$base\skill\$file.ps1"
    if ([BitConverter]::ToString([IO.File]::ReadAllBytes($path),0,3) -cne 'EF-BB-BF') {throw "Missing UTF-8 BOM: $file"}
    $tokens=$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
    if ($errors.Count -or ![string]::Equals($ast.Extent.Text,[IO.File]::ReadAllText($path),[StringComparison]::Ordinal)) {
        throw "Parse or script identity failure: $file"
    }
}
'PASS all three entry scripts have UTF-8 BOM and exact parsed text'

# Import only the named function, without running either entry point.
function Get-FixtureFunction($Path,$Name) {
    $tokens=$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
    $fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $Name},$false)
    if ($errors.Count -or !$fn) {throw "Cannot load $Name"}
    [scriptblock]::Create($fn.Extent.Text)
}
. (Get-FixtureFunction "$base\skill\Start-ClaudeGuard.ps1" 'Get-GuardLoadFailureMessage')
$cases=@{
    'Guard update recovery pending.'='更新尚未完成'
    'Guard script changed before startup. Retry.'='重新打开快捷方式'
    'Guard broker missing.'='缺少保护程序文件'
    'unknown'='保护程序加载失败'
}
foreach ($key in $cases.Keys) {
    if ((Get-GuardLoadFailureMessage ([Exception]::new($key)) $false) -notmatch $cases[$key]) {throw "Wrong startup message: $key"}
}
foreach ($code in 32,33) {
    $wrapped=[Exception]::new('wrapper',[IO.IOException]::new('locked',$code))
    if ((Get-GuardLoadFailureMessage $wrapped $true) -notmatch '正在更新或维护' -or
        (Get-GuardLoadFailureMessage $wrapped $false) -notmatch '保护程序加载失败') {throw "Wrong sharing error: $code"}
}
'PASS startup failure messages and version lock error scope'
$installer=[IO.File]::ReadAllText("$base\Install-Strict.ps1")
if ($installer -match 'InstallUnlockShortcut|UpdateProtectedShortcut|Read-ApprovedNode') {throw 'Legacy operations enabled'}
$brokerText=[IO.File]::ReadAllText("$base\skill\Start-ClaudeGuardStrictBroker.ps1")
$body=$brokerText.Substring($brokerText.LastIndexOf('if ($Broker) {'))
$index=$body.IndexOf('$pathLock = [IO.File]::Open')
if ($index -lt 0) {throw 'Missing broker lock'}
foreach ($dependency in 'Import-Module','Initialize-GuardSupervisor','ClaudeGuardMihomo.ps1') {
    if ($body.IndexOf($dependency) -lt $index) {throw "Loaded before lock: $dependency"}
}
& {
    function Get-Process {return}
    function Get-CimInstance { [pscustomobject]@{ProcessId=-1;CommandLine=$fixtureCommand} }
    foreach ($file in 'Start-ClaudeGuard','Start-ClaudeGuardStrictBroker','Unlock-ClaudeGuardStrict') {
        $fixtureCommand='powershell.exe -NoProfile -File "C:\fixture\'+$file+'.ps1" -Strict'
        try {Assert-GuardUpdateIdle;throw "Not blocked: $file"} catch {if ($_.Exception.Message -notmatch 'still running') {throw}}
    }
    $fixtureCommand='powershell.exe -File "C:\fixture\Test-AndUpdateStrict.ps1"'
    Assert-GuardUpdateIdle
}
'PASS shortcut isolation, broker loading order, legacy process recognition'
$temp=Join-Path ([IO.Path]::GetTempPath()) ('GuardRC4-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory("$temp\strict-session.lock")
try {
    try {Get-GuardStartupState $temp;throw 'Invalid file accepted'}
    catch {if ($_.Exception.Message -notmatch '没有权限读取保护会话锁') {throw}}
    & {
        . (Get-FixtureFunction "$base\Test-AndUpdateStrict.ps1" 'Confirm-Idle')
        $target=$temp
        function Assert-StandaloneMaintenance($Root) {if ($Root -ne $temp) {throw 'Unexpected target'}}
        function Open-GuardUpdateLock { [IO.MemoryStream]::new() }
        function Assert-GuardUpdateIdle { if ($expectBlocked) {throw 'Pending update missed'} }
        $id=[guid]::NewGuid().ToString('N')
        $prefix="$target\Start-ClaudeGuardStrictBroker.ps1"
        $valid="$prefix.$id.paused"
        $invalid="$prefix.bad.paused"
        $expectBlocked=$false
        Confirm-Idle
        $expectBlocked=$true
        try {
            [IO.File]::WriteAllText($valid,'')
            try {Confirm-Idle;throw 'Expected recovery ID'}
            catch {if (!$_.Exception.Message.Contains("RestoreStrictMonitoring -RestoreId $id")) {throw}}
            [IO.File]::WriteAllText($invalid,'')
            foreach ($count in 2,1) {
                if ($count -eq 1) { [IO.File]::Delete($valid) }
                try {Confirm-Idle;throw 'Expected ambiguous update'}
                catch {if ($_.Exception.Message -notmatch '^Ambiguous pending update') {throw}}
            }
        } finally {
            [IO.File]::Delete($valid)
            [IO.File]::Delete($invalid)
        }
        'PASS update preflight for absent, valid, multiple and malformed markers'
    }
    $testPath="$temp\identity.ps1"
    # Exercise the same script-content comparison in a real Windows PowerShell file.
    $text=@'
param([switch]$Stale)
if ($Stale) { [IO.File]::AppendAllText($PSCommandPath,"#changed") }
if (![string]::Equals($MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text,[IO.File]::ReadAllText($PSCommandPath),[StringComparison]::Ordinal)) {exit 17}
exit 0
'@
    [IO.File]::WriteAllText($testPath,$text+[Environment]::NewLine,[Text.UTF8Encoding]::new($true))
    & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -File $testPath
    if ($LASTEXITCODE -ne 0) {throw 'Unchanged script identity mismatch'}
    & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -File $testPath -Stale
    if ($LASTEXITCODE -ne 17) {throw 'Stale script accepted'}
    'PASS access denial classification and stale script detection'
} finally {
    [IO.File]::Delete("$temp\identity.ps1")
    [IO.Directory]::Delete("$temp\strict-session.lock")
    [IO.Directory]::Delete($temp)
}
