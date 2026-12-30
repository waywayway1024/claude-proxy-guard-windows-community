# Pure fixtures. No installer invocation, live controller, system policy or real process queries.
$ErrorActionPreference='Stop'
$base=Split-Path $PSScriptRoot -Parent
$source=Join-Path $base 'skill'
foreach ($file in 'Guard-Setup.ps1','Install-Strict.ps1','skill\ClaudeGuardMihomo.ps1','skill\ClaudeGuardIsolated04.psm1','Start-Setup.ps1') {
    $tokens=$errors=$null
    $null=[Management.Automation.Language.Parser]::ParseFile((Join-Path $base $file),[ref]$tokens,[ref]$errors)
    if ($errors.Count) {throw "Syntax error in $file $errors"}
}
. "$source\ClaudeGuardMihomo.ps1"
. "$base\Guard-Setup.ps1"
function Check($actual,$expected) {
    if ($actual -cne $expected) {throw "Expected [$expected], got [$actual] at $((Get-PSCallStack)[1].ScriptLineNumber)"}
}
function Reject($action) {
    try {$null=& $action} catch {return}
    throw 'Unexpected success'
}
function Get-GuardRegisteredClashRoots {'E:\软件 [A]\Clash Verge'}
function Test-GuardCorePath { $protected }
$protected=$true
Check (Get-GuardCoreKind "$env:ProgramFiles\Clash Verge\verge-mihomo-alpha.exe" 2) Standard
Check (Get-GuardCoreKind 'E:\软件 [A]\Clash Verge\verge-mihomo.exe' 2) Registered
Check (Get-GuardCoreKind 'E:\软件 [A]\Clash Verge\other.exe' 2) $null
Check (Get-GuardCoreKind 'E:\软件 [A]\Clash Verge2\verge-mihomo.exe' 2) $null
$protected=$false
Check (Get-GuardCoreKind 'E:\软件 [A]\Clash Verge\verge-mihomo.exe' 2) $null
function New-FixtureAcl($sid,$rights) {
    $acl=[Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$rights,'Allow'))
    $acl
}
Check (Test-GuardCoreAcl (New-FixtureAcl 'S-1-5-32-544' 'FullControl')) $true
Check (Test-GuardCoreAcl (New-FixtureAcl 'S-1-1-0' 'ReadAndExecute')) $true
Check (Test-GuardCoreAcl (New-FixtureAcl 'S-1-1-0' 'Modify')) $false
Check (Test-GuardCoreAcl (New-FixtureAcl 'S-1-1-0' 'DeleteSubdirectoriesAndFiles') -Ancestor) $false
$module=Import-Module "$source\ClaudeGuardIsolated04.psm1" -PassThru -Force
& $module {
    function Get-NetAdapter {param([switch]$Physical) [pscustomobject]@{Status='Up';ifIndex=4}}
    function Get-NetRoute {
        [pscustomobject]@{DestinationPrefix='0.0.0.0/0';InterfaceIndex=8;NextHop='192.0.2.1';State='Alive';InterfaceAlias='virtual';RouteMetric=1}
        if ($route) {[pscustomobject]@{DestinationPrefix='0.0.0.0/0';InterfaceIndex=4;NextHop='192.0.2.1';State='Alive';InterfaceAlias='有线 1';RouteMetric=30}}
    }
    $route=$false
    if (Get-GuardPhysicalRoute) {throw 'Virtual route accepted'}
    $route=$true
    if ((Get-GuardPhysicalRoute).InterfaceAlias -ne '有线 1') {throw 'Physical route missed'}
}
'PASS paths, ACLs and physical route'
$principal=[pscustomobject]@{}
$principal | Add-Member ScriptMethod IsInRole { $false }
$target='C:\fixture\Strict'
$desktopLink='C:\fixture\shortcut.lnk'
function Test-Path {
    param($LiteralPath,$PathType,$ErrorAction)
    if ($LiteralPath -eq $target) {return $existing}
    if ($LiteralPath -eq $desktopLink) {return $false}
    if ($LiteralPath -eq 'C:\fixture\config.yaml') {return !$missing}
    if ($LiteralPath -like '*\curl.exe') {return $true}
    if ($LiteralPath -eq 'F:\应用 [1]\app\Claude.exe') {return $true}
    throw 'Unexpected path'
}
function Get-AppxPackage {
    if ($denied) {throw 'fixture-only-secret'}
    [pscustomobject]@{InstallLocation='F:\应用 [1]'}
}
function Get-Process {if ($running) {[pscustomobject]@{ProcessName='Claude'}}}
function Test-SetupPortBusy {if ($unknown) {throw 'denied'}; $busy}
& {
    function Get-NetFirewallRule {param($PolicyStore)
        if ($PolicyStore -eq $hit) {[pscustomobject]@{Name='ClaudeProxyGuardCommunity-BlockDirect'}}
    }
    foreach($hit in 'PersistentStore','ActiveStore','Neither') {
        Check (Test-SetupRuleConflict) ($hit -ne 'Neither')
    }
}
function Test-SetupRuleConflict {$conflict}
function Test-SetupRoute {$hasRoute}
function Get-SetupAudit {'Enabled'}
function Read-SetupManifest {throw 'Legacy'}
function Get-SetupCore {
    if ($multiple) {throw 'Multiple trusted Mihomo control pipes are active.'}
    @{Image='E:\fixture\verge-mihomo-alpha.exe';Kind='Service';Owner=42}
}
function Get-SetupConfigPath {'C:\fixture\config.yaml'}
function Invoke-GuardBrokerMihomo($Path) {
    if ($Path -eq '/configs') {return @{mode=$mode}}
    @{now='fixture-only-secret'}
}
function Get-Content {
    'proxies:','- type: ss','  name: fixture-only-secret','  password: fixture-only-password','  port: 12345','  server: 192.0.2.21','  cipher: aes-128-gcm'
}
function Get-NetTCPConnection {
    [pscustomobject]@{State='Established';OwningProcess=42;RemotePort=12345;RemoteAddress='192.0.2.21'}
    [pscustomobject]@{State='Established';OwningProcess=17;RemotePort=12345;RemoteAddress='192.0.2.22'}
}
function Test-OtherGuard {return $otherGuard}
function Report {
    $json=Show-SetupStatus
    if ($json -match 'fixture|192\.0|12345|[a-z]:\\') {throw 'Sensitive report'}
    $json | ConvertFrom-Json
}
$existing=$running=$unknown=$busy=$conflict=$denied=$missing=$multiple=$false
$mode='global';$hasRoute=$true
$otherGuard=$true; Check (Report).Stage OtherInstallation; $otherGuard=$false
$r=Report
Check $r.NextStep ReviewSetup
Check $r.CoreChannel Alpha
Check $r.CoreSource Service
Check $r.Ingress Matched
Check (Get-SetupSelection).Live.Count 1
$existing=$true; Check (Report).NextStep ExistingOrLegacy; $existing=$false
$running=$true; Check (Report).NextStep WaitForIdle; $running=$false
$busy=$true; Check (Report).NextStep PortInUse; $busy=$false
$unknown=$true; Check (Report).NextStep CheckAdmin; $unknown=$false
$conflict=$true; Check (Report).NextStep ReviewExisting; $conflict=$false
$hasRoute=$false; Check (Report).NextStep CheckRoute; $hasRoute=$true
$denied=$true; Check (Report).NextStep CheckAdmin; $denied=$false
$mode='rule'; Check (Report).NextStep SelectGlobal; $mode='global'
$missing=$true; Check (Report).NextStep ConfigMissing; $missing=$false
$multiple=$true; Check (Report).NextStep MultiplePipes; $multiple=$false
'PASS simulated Inspect, conflicts, denied access and redaction'

$flow=@('proxies:','  - {type: ss, password: "abc,123", name: "香港, A", server: example.invalid, port: 443, cipher: aes-128-gcm}')
Check (Read-SetupProfile $flow '香港, A').password 'abc,123'
Reject {Read-SetupProfile ($flow -replace 'port: 443','port: 443, port: 80') '香港, A'}
Reject {Read-SetupProfile ($flow -replace 'port: 443','port: 443, arbitrary: x') '香港, A'}
Reject {Read-SetupProfile ($flow -replace 'port: 443','port: 443, plugin-opts: {mode: tls}') '香港, A'}
$block=@('proxies:','- name: A','  server: example.invalid','  type: ss','  port: 443','  cipher: aes-128-gcm','  password: fake','  plugin: obfs','  plugin-opts:','      host: example.invalid','      mode: tls')
Check (Read-SetupProfile $block A)['plugin-opts'].mode tls
Reject {Read-SetupProfile ($block -replace '      mode','    mode') A}
'PASS inline and indented profiles'
# Evaluate the installer's real hash gates with an in-memory copy and inert paths.
$verifySource={Assert-SetupCoreIdentity $selection.Core $current.Core $coreHash}
$verifyCopy={Assert-SetupCoreCopy $enginePath $coreHash}
function Get-GuardUpdateHash($Path) {if ($Path -eq $enginePath) {return $copied}; $original}
$enginePath='fixture-copy'
$selection=@{Core=@{Owner=42;Image='fixture-source'}}
$current=@{Core=@{Owner=42;Image='fixture-source'}}
$coreHash=$original=$copied='a'*64
& $verifySource
& $verifyCopy
$current.Core.Owner=43; Reject $verifySource; $current.Core.Owner=42
$current.Core.Image='changed'; Reject $verifySource; $current.Core.Image='fixture-source'
$original='b'*64; Reject $verifySource
$copied='c'*64; Reject $verifyCopy
'PASS source identity, source drift and copy digest'

# Both reads use the actual parser. A harmless change in field order is allowed.
function Read-FixtureSelection($lines) {
    $settings=Read-SetupProfile $lines A
    $server=$settings.server
    $settings.Remove('server')
    @{Node='A';Server=$server;Settings=$settings}
}
$before=Read-FixtureSelection $block
$reordered=$block[0,1,2,4,3,5,6,7,8,10,9]
Assert-SetupSelectionUnchanged $before (Read-FixtureSelection $reordered)
foreach ($change in @(
    @('fake','Fake'),@('aes-128-gcm','aes-256-gcm'),@('443','8443'),
    @('mode: tls','mode: http'),@('host: example','host: different'),
    @('server: example','server: different')
)) {
    $after=Read-FixtureSelection ($block -replace $change[0],$change[1])
    try {Assert-SetupSelectionUnchanged $before $after}
    catch {
        if ($_.Exception.Message -cne 'Selected node changed during setup.') {throw 'Unexpected or sensitive failure'}
        continue
    }
    throw 'Selection drift accepted'
}
$after=Read-FixtureSelection ($block+'  udp: true')
Reject {Assert-SetupSelectionUnchanged $before $after}
$after=Read-FixtureSelection $block[0..6]
Reject {Assert-SetupSelectionUnchanged $before $after}
$after=Read-FixtureSelection $block
$after.Node='B'
Reject {Assert-SetupSelectionUnchanged $before $after}
'PASS confirmation rejects changed credentials, plugin options, server, port and node'
