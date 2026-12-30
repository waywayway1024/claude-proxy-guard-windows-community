$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\skill\ClaudeGuardEvidence.ps1')
$s = New-GuardSummary '192.0.2.5' 443
function Check-Report($Text) {
    $lines = Format-GuardSummary $s Completed fixture
    if (($lines -join ' ') -notlike "*$Text*") { throw "Expected $Text. $lines" }
}
function Add-Connection($Path,$Address,$Port,$Event=5156) {
    Update-GuardSummary $s WfpConnection @{EventId=$Event;Fields=@{
        Direction='%%14593';Protocol='6';Application=$Path;DestAddress=$Address;DestPort=$Port
    }}
}
$app = '\Device\HarddiskVolume4\WindowsApps\AnthropicPBC.Claude_fixture\app\claude.exe'
$code = '\Device\HarddiskVolume4\Claude-Data\AnthropicPBC.Claude_fixture\claude-code-spare\claude.exe'
Check-Report '证据不完整'
$s = New-GuardSummary '192.0.2.5' 443
Update-GuardSummary $s ProcessAcknowledged @{}
Update-GuardSummary $s ProcessAuditSummary @{Starts=2;Stops=2}
Update-GuardSummary $s AuditCoverage @{FromRecordId=10;ToRecordId=20;LagMs=0}
Update-GuardSummary $s ExitVerified @{Verified=$true;IPv4='192.0.2.17';ASN='AS64500';Country='US'}
Update-GuardSummary $s ProxyRoute @{Result='Forwarded';Chain='strict-04'}
Update-GuardSummary $s LeaseReleased @{}
Add-Connection $app 127.0.0.1 27897
Add-Connection $code '::ffff:127.0.0.1' 27897
Add-Connection '\test\MihomoStrict.exe' 192.0.2.5 443
Add-Connection $app '2001:db8::1' 443 5157
Update-GuardSummary $s RelatedProcessConnection @{Fields=@{Application='C:\Tools\git.exe'}}
Check-Report '未发现直接外连'
if ($s.Direct -or $s.Blocked -ne 1 -or $s.Code -ne 1 -or $s.Desktop -ne 1 -or $s.Related -ne 1) { throw 'Wrong attribution' }
Add-Connection $code '::ffff:127.0.0.1' 27897 5157
Check-Report '非回环阻断 1'
if ($s.Blocked -ne 2 -or $s.Direct -or $s.Code -ne 1) { throw 'Blocked loopback misclassified' }
Add-Connection $app 127.0.0.1 8001
Check-Report '预览服务'
Update-GuardSummary $s AuditCoverage @{FromRecordId=25;ToRecordId=55;LagMs=17}
Check-Report '连接记录不连续'
Check-Report '证据不完整'
Update-GuardSummary $s Lockdown @{Error='Observed a Windows DNS lookup';Lease='Released'}
Check-Report '是否外发待核实'
Add-Connection $app 127.0.0.1 3128
Check-Report '预期以外'
Add-Connection $code '2001:db8::2' 443
Check-Report '非本机连接'
if ($s.Direct -ne 1) { throw 'Direct connection count' }
$s=New-GuardSummary '' 0
$s.ReleaseAt=[datetimeoffset]'2026-01-01T00:00:01Z'
$s.ProxyStopped=$true
foreach ($second in 0,1,2) {
    $at=$s.ReleaseAt.AddSeconds($second-1).ToString('o')
    foreach ($address in '127.0.0.1','192.0.2.8') {
        Update-GuardSummary $s WfpConnection @{EventId=5156;Time=$at;Fields=@{
            Direction='%%14593';Protocol='6';Application=$code;DestAddress=$address;DestPort=27897
        }}
    }
    Update-GuardSummary $s ProxyRoute @{ObservedUtc=$at;Result='Forwarded';Chain='strict-04'}
}
if ($s.AfterLocal -ne 2 -or $s.AfterExternal -ne 2 -or $s.AfterForwarded -ne 2) { throw 'Cutoff classification' }
Update-GuardSummary $s Lockdown @{Error='Claude Code installation changed.';Lease='Released'}
Check-Report 'Claude Code 路径变化'
Check-Report '撤权后记录'
'PASS: report verdicts, gaps, DNS, IPv6, preview, Code, blocked versus allowed, external tools.'
