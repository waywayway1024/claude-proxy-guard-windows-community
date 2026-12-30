# Runs in a fresh PowerShell process with memory-only policy and temporary files.
$ErrorActionPreference='Stop'
$base=Split-Path $PSScriptRoot -Parent
. "$base\Guard-Setup.ps1"
. "$base\Guard-Update.ps1"
function Reject([scriptblock]$Operation) {
    try { $null=& $Operation } catch {return}
    throw "Unexpected success: $Operation"
}
$lines=@('proxies:','  - name: "测试 A"','    type: ss','    server: edge.invalid','    password: "fixture#123"','    port: 443','    cipher: aes-128-gcm','    plugin: obfs','    plugin-opts:','      mode: tls','      host: example.org','proxy-groups:','  - name: "测试 A"')
$node=Read-SetupProfile $lines '测试 A'
if ($node.password -cne 'fixture#123' -or $node['plugin-opts'].mode -cne 'tls') {throw 'Profile mismatch'}
$flat=$lines[0..6] -replace '^  ',''
if ((Read-SetupProfile $flat '测试 A').port -ne 443) {throw 'Flat profile failed'}
$last=@('proxies:','  - type: ss')+$lines[3..10]+'    name: "测试 A"'
$neighbors=@('proxies:','  - name: before','    type: vmess','    password: previous')+$last[1..10]+@('  - port: 80','    name: after','    password: following')
$chosen=Read-SetupProfile $neighbors '测试 A'
if ($chosen.password -cne 'fixture#123' -or $chosen.port -ne 443 -or $chosen['plugin-opts'].mode -cne 'tls' -or $chosen.ContainsKey('name')) {throw 'Node boundaries failed'}
$middle=@('proxies:','-   type: ss',"    name: '测试 A'")+$lines[3..6]
if ((Read-SetupProfile $middle '测试 A').server -cne 'edge.invalid') {throw 'Reordered flat node failed'}
Reject {Read-SetupProfile ($neighbors -notmatch 'fixture#123') '测试 A'}
Reject {Read-SetupProfile ($last+'    name: second') '测试 A'}
Reject {Read-SetupProfile ($last+'  - type: ss'+'    name: 测试 A') '测试 A'}
Reject {Read-SetupProfile ($last -replace '    name:', '      name:') '测试 A'}
Reject {Read-SetupProfile ($last -replace '    server:', '    unknown:') '测试 A'}
$quoted=$flat -replace '^- name:.*$',"- name: 'A''s #1' # label"
if ((Read-SetupProfile $quoted "A's #1").port -ne 443) {throw 'Quoted name failed'}
Reject {Read-SetupProfile ($flat+'- name: 测试 A # duplicate') '测试 A'}
Reject {Read-SetupProfile ($lines+$lines) '测试 A'}
Reject {Read-SetupProfile ($flat+'  password: duplicate') '测试 A'}
Reject {Read-SetupProfile ($flat -replace 'type: ss','type: vmess') '测试 A'}
Reject {Read-SetupProfile $flat 'missing'}
Reject {Assert-SetupNode 'foo" -File'}
$selection=@{Numeric=$true; Server='192.0.2.2'; Live=@('192.0.2.2','192.0.2.3');Node='测试 A';Settings=$node}
Reject {Confirm-SetupIngress $selection '192.0.2.3'}
$selection.Numeric=$false
Reject {Confirm-SetupIngress $selection '192.0.2.4'}
Reject {Confirm-SetupIngress $selection '127.0.0.1'}
$ok=Confirm-SetupIngress $selection '192.0.2.2'
if ($ok.Node -cne '测试 A') {throw 'Incorrect selection'}
Write-Output 'PASS setup profile, malformed inputs and pinned ingress'

$target=Join-Path $env:TEMP ('GuardSetup-'+[guid]::NewGuid().ToString('N'))
$state="$target\State"
$trialState="$target\TrialState"
$iso="$target\Isolated04"
$desktopLink="$target.lnk"
$strictLauncher="$target\Start-ClaudeGuard.ps1"
$enginePath="$iso\MihomoStrict.exe"
$probePath="$target\ProbeCurl.exe"
$appPolicy='app'; $ingressPolicy='ingress'; $probePolicy='probe'
$manifest=@{Setup='Community1';Owner=Get-SetupOwner;Node='测试 A';InstallId=[guid]::NewGuid().ToString('N');ProgramPaths=@('C:\fixture.exe')}
$archive=Join-Path $env:TEMP ('Removed-'+$manifest.InstallId)
$baseline=@{ClashNode=$manifest.Node;MihomoConfigHash='A'*64}
$form=@{Status='Ready';Baseline=$baseline}
$trial=@{Status='LOCKDOWN';Baseline=$baseline}
$evt=@{Type='Monitor';Result=@{Status='LOCKDOWN';Lease='Released';Processes='Stopped';ProxyStoppedUtc='now';Error='Clash no longer selects the approved node.'}}
Assert-SetupTrial $form $trial $evt
foreach($key in 'Lease','Processes','ProxyStoppedUtc','Error') {
    $val=$evt.Result[$key];$evt.Result[$key]=''
    Reject {Assert-SetupTrial $form $trial $evt}
    $evt.Result[$key]=$val
}
Add-Type -TypeDefinition 'public static class ClaudeGuardWfpPaths {
    public static string calls="";
    public static void Replace(string policy,string[] previous,string[] current){calls+=policy+current.Length;}
}'
function Test-GuardConnectionAuditPolicy { $auditReady }
function Assert-GuardUpdateIdle {}
function Invoke-GuardBrokerMihomo { @{mode='global';now='测试 A'} }
function Sync-GuardCurrentPaths { @{Paths=$manifest.ProgramPaths} }
function Assert-GuardPathScan {}
function Read-Host { 'REMOVE' }
try {
    foreach($dir in $target,$state,$trialState,$iso) {[void][IO.Directory]::CreateDirectory($dir)}
    $manifest | ConvertTo-Json | Set-Content "$target\install-manifest.json" -Encoding UTF8
    $form | ConvertTo-Json | Set-Content "$state\strict-state.json" -Encoding UTF8
    $trial | ConvertTo-Json | Set-Content "$trialState\strict-state.json" -Encoding UTF8
    $evt | ConvertTo-Json -Compress | Set-Content "$trialState\strict-events.jsonl" -Encoding UTF8
    foreach ($path in "$target\setup.pending",$strictLauncher,$enginePath,$probePath,"$iso\approved-node.json","$state\strict-version.lock") {
        [IO.File]::WriteAllText($path,'')
    }
    [IO.File]::WriteAllText("$target\setup.pending",$manifest.InstallId)
    $auditReady=$false
    Reject {Invoke-SetupMaintenance}
    Reject {Assert-StandaloneMaintenance $target}
    $auditReady=$true
    $held=[IO.File]::OpenRead("$state\strict-version.lock")
    try {Reject {Invoke-SetupMaintenance -Remove}} finally {$held.Dispose()}
    if ([ClaudeGuardWfpPaths]::calls) {throw 'Removed while running'}
    Invoke-SetupMaintenance
    if (!(Test-Path $desktopLink) -or (Test-Path "$target\setup.pending")) {throw 'No activation'}
    Reject {Invoke-SetupMaintenance}
    Assert-StandaloneMaintenance $target
    $wrong=$manifest.Clone()
    $wrong.Owner='fixture-foreign'
    $wrong | ConvertTo-Json | Set-Content "$target\install-manifest.json" -Encoding UTF8
    Reject {Assert-StandaloneMaintenance $target}
    $wrong.Owner=$manifest.Owner
    $wrong.Remove('Setup')
    $wrong | ConvertTo-Json | Set-Content "$target\install-manifest.json" -Encoding UTF8
    Reject {Assert-StandaloneMaintenance $target}
    $manifest | ConvertTo-Json | Set-Content "$target\install-manifest.json" -Encoding UTF8
    'PASS pending, foreign owner and legacy maintenance denied'
    $shell=New-Object -ComObject WScript.Shell
    $link=$shell.CreateShortcut($desktopLink)
    $desc=$link.Description
    $link.Description='foreign'
    $link.Save()
    Reject {Invoke-SetupMaintenance -Remove}
    $link.Description=$desc
    $link.Save()
    $stale='interrupted-'+[guid]::NewGuid().ToString('N')+'.json'
    [IO.File]::WriteAllText("$iso\$stale",'synthetic credential')
    [IO.File]::WriteAllText("$iso\interrupted-notes.json",'untouched')
    Invoke-SetupMaintenance -Remove
    if ((Test-Path "$archive\Isolated04\$stale") -or
        [IO.File]::ReadAllText("$archive\Isolated04\interrupted-notes.json") -cne 'untouched') {throw 'Incorrect archive cleanup'}
    'PASS removal of interrupted session credentials only'
    if ((Test-Path $target) -or (Test-Path $desktopLink) -or (Test-Path "$archive\Isolated04\approved-node.json") -or
        !(Test-Path "$archive\State\strict-state.json") -or [ClaudeGuardWfpPaths]::calls -cne 'app1ingress0probe0app0') {throw 'Incomplete removal'}
    Write-Output 'PASS trial, lock conflicts, shortcut ownership, activation and removal'
} finally {
    [IO.File]::Delete($desktopLink)
    foreach($root in $target,$archive) {
        if ([IO.Directory]::Exists($root)) {
            foreach($dir in "$root\State","$root\TrialState","$root\Isolated04",$root) {
                if ([IO.Directory]::Exists($dir)) {
                    foreach($file in [IO.Directory]::GetFiles($dir)) {[IO.File]::Delete($file)}
                    [IO.Directory]::Delete($dir)
                }
            }
        }
    }
}

# Exercise the exact enrollment observer with a mock probe and the real baseline validator.
$tokens=$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile("$base\Install-Strict.ps1",[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count) {throw 'Installer syntax error'}
$command=$ast.Find({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Confirm-ClaudeGuardStrictState'},$true)
$observer=$command.CommandElements[-1].ScriptBlock.GetScriptBlock()
Import-Module "$base\skill\ClaudeGuardStrict.psm1" -Force
function Get-ClaudeGuardIsolatedEvidence {
    param($Session,$Node,$ProbePath,$ProbePolicy,[switch]$CrossCheckIPv4)
    if (!$CrossCheckIPv4) {throw 'Dual IPv4 verification disabled'}
    @{ ProxyPublicIPv4='192.0.2.2'; SecondaryIPv4=$secondary; HostIPv6State='Unavailable'; ProxyIPv6State='Disabled'; ProxyPublicIPv6=''
       ASN='AS64500'; Country='US'; ClashMode='isolated'; ClashNode=$Node; ProxyEndpoint='127.0.0.1:27897'; DnsRoute='fixture'
       MihomoConfigHash='B'*64; ProxyVerified=$true; DnsVerified=$true }
}
$action='Setup'
$approved=@{Node='测试 A'}
$fixture=Join-Path $env:TEMP ('GuardEnrollment-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixture)
try {
    function Read-Host { $answer }
    $secondary='192.0.2.7'
    $answer='192.0.2.2'
    Reject {Confirm-ClaudeGuardStrictState $fixture -AcceptNewBaseline -Observe $observer}
    $secondary='192.0.2.2'
    $answer='cancel'
    Reject {Confirm-ClaudeGuardStrictState $fixture -AcceptNewBaseline -Observe $observer}
    if (Test-Path "$fixture\strict-state.json") {throw 'Unexpected baseline acceptance'}
    $answer='192.0.2.2'
    Confirm-ClaudeGuardStrictState $fixture -AcceptNewBaseline -Observe $observer
    if ((Get-Content "$fixture\strict-state.json" -Raw -Encoding UTF8 | ConvertFrom-Json).Baseline.ClashNode -cne $approved.Node) {throw 'Wrong approved node'}
    Write-Output 'PASS baseline cross-check, declining and approving'
} finally {
    foreach($file in [IO.Directory]::GetFiles($fixture)) {[IO.File]::Delete($file)}
    [IO.Directory]::Delete($fixture)
}
