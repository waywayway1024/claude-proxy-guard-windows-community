# Offline only. No live WFP, proxy, registry, installer or UAC.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$skill=Join-Path $root 'skill'
. "$skill\Start-ClaudeGuardStrictBroker.ps1"
Import-Module "$skill\ClaudeGuardStrict.psm1" -Force
function Reject($operation,$pattern) {
    try {$null=& $operation} catch {if ($_.Exception.Message -notmatch $pattern) {throw};return}
    throw "Unexpected success ($pattern)"
}
# Replace the close call inside an in-memory copy. Never pass a test handle to Windows.
$src=[IO.File]::ReadAllText("$skill\ClaudeGuardWfpPaths.cs")
$fixture=@"
    public static uint Code;
    public static int Calls;
    private static uint FakeClose(IntPtr h) { Calls++; return Code; }
    public static IDisposable Make() { return new ProxyLease(new IntPtr(42)); }
"@
if (!$src.Contains('CloseStatus = FwpmEngineClose0(handle);')) {throw 'Unexpected close site'}
$src=$src.Replace('CloseStatus = FwpmEngineClose0(handle);','CloseStatus = FakeClose(handle);')
Add-Type -TypeDefinition ($src.Insert($src.LastIndexOf('}'),$fixture))
foreach ($code in 0,5) {
    [ClaudeGuardWfpPaths]::Code=$code
    [ClaudeGuardWfpPaths]::Calls=0
    $lease=[ClaudeGuardWfpPaths]::Make()
    foreach ($attempt in 1,2) {
        if ($code) {Reject {$lease.Dispose()} 'release failed'}
        else {$lease.Dispose()}
    }
    if (!$lease.IsClosed -or [ClaudeGuardWfpPaths]::Calls -ne 1) {throw 'Close result not preserved'}
}
$proc=[pscustomobject]@{HasExited=$false;Waited=$false}
$proc | Add-Member ScriptMethod Kill {throw 'simulated failure'}
$proc | Add-Member ScriptMethod WaitForExit {param($ms) $this.Waited=$true;return $false}
$shutdown=@{}
Reject {Stop-GuardForwarding @{Process=$proc;Lease=$lease} $shutdown @{}} 'simulated failure'
if (!$shutdown.IngressReleaseError -or !$shutdown.ProxyKillError -or !$shutdown.ProxyWaitError -or !$proc.Waited -or $shutdown.ProxyStoppedUtc) {throw 'Incorrect shutdown evidence'}
'PASS native close status, single disposal and independent cleanup'

$tokens=$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile("$skill\Unlock-ClaudeGuardStrict.ps1",[ref]$tokens,[ref]$errors)
$assignment=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$observeRoute'},$true)
if ($errors.Count -or !$assignment) {throw 'Missing unlock check'}
$observe=$assignment.Right.Expression.ScriptBlock.GetScriptBlock()
$fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-GuardUnlockProbe'},$true)
. ([scriptblock]::Create($fn.Extent.Text))
function Test-ReleaseUnlock {
    $held=[IO.File]::Open("$dir\strict-session.lock",'OpenOrCreate','ReadWrite','None')
    try { Invoke-GuardUnlockProbe $dir $held {Start-ClaudeGuardIsolated04} $observe }
    finally {$held.Dispose()}
}
$sample=@{ProxyPublicIPv4='192.0.2.12';HostIPv6State='Disabled';ProxyIPv6State='Disabled';ProxyPublicIPv6=''
    ASN='AS64500';Country='US';ClashMode='isolated';ClashNode='demo';ProxyEndpoint='127.0.0.1:27897'
    DnsRoute='demo';DnsVerified=$true;ProxyVerified=$true;MihomoConfigHash='A'*64}
$approved=@{Node='demo';IngressAddress='192.0.2.10'}
$packages=@(@{PackageFullName='demo'})
$migrate=$false
function Start-ClaudeGuardIsolated04 {
    Reject {[IO.File]::Open("$dir\strict-session.lock",'Open','ReadWrite','None').Dispose()} 'Exception'
    @{}
}
function Invoke-GuardBrokerMihomo {@{mode='global';now='demo'}}
function Get-ClaudeGuardIsolatedEvidence {$sample}
function Sync-GuardCurrentPaths {@{Package=$packages[0]}}
function Assert-GuardPathScan {}
function Stop-ClaudeGuardIsolated04 {if ($fail) {throw 'cleanup refused'}}
function Get-Process {if ($busy) {[pscustomobject]@{ProcessName='Claude'}}}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('UnlockFixture-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($dir)
try {
    $file=Join-Path $dir 'strict-state.json'
    [IO.File]::WriteAllText($file,(@{Version=1;Status='LOCKDOWN';Baseline=$sample}|ConvertTo-Json))
    $fail=$true
    $busy=$false
    Reject {Test-ReleaseUnlock 6>$null} 'cleanup refused'
    $fail=$false
    $busy=$true
    Reject {Test-ReleaseUnlock 6>$null} 'no longer idle'
    if ((Get-Content $file -Raw | ConvertFrom-Json).Status -ne 'LOCKDOWN' -or (Test-Path "$dir\strict-events.jsonl")) {throw 'Premature unlock'}
    $busy=$false
    Test-ReleaseUnlock 6>$null
    if ((Get-Content $file -Raw | ConvertFrom-Json).Status -ne 'Ready') {throw 'Clean unlock failed'}
} finally {
    foreach ($name in 'strict-state.json','strict-session.lock','strict-events.jsonl') {[IO.File]::Delete((Join-Path $dir $name))}
    [IO.Directory]::Delete($dir)
}
'PASS unlock holds lock through probe and requires clean stop before Ready'

# Import just the test-result validator, never the administrator update entry.
$ast=[Management.Automation.Language.Parser]::ParseFile("$root\Test-AndUpdateStrict.ps1",[ref]$tokens,[ref]$errors)
$fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-UpdateFixture'},$false)
if ($errors.Count -or !$fn) {throw 'Update validator unavailable'}
. ([scriptblock]::Create($fn.Extent.Text))
$ps=Join-Path $PSHOME 'powershell.exe'
$log=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')+'.log')
$scriptPath=$log+'.ps1'
try {
    foreach($line in 'exit 0',"'PASS 27 isolated test scripts'","'PASS 40 isolated test scripts'; exit 2") {
        [IO.File]::WriteAllText($scriptPath,$line)
        Reject {Invoke-UpdateFixture $scriptPath 'PASS 40 isolated test scripts'} 'Incomplete or failed'
    }
    [IO.File]::WriteAllText($scriptPath,"'PASS 40 isolated test scripts'")
    Invoke-UpdateFixture $scriptPath 'PASS 40 isolated test scripts'
} finally {[IO.File]::Delete($scriptPath);[IO.File]::Delete($log)}
'PASS incomplete, stale and failed test output refused'
