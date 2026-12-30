$ErrorActionPreference = 'Stop'
$skill = Join-Path $PSScriptRoot '..\skill'
. (Join-Path $skill 'Start-ClaudeGuardStrictBroker.ps1')
. (Join-Path $skill 'ClaudeGuardEvidence.ps1')
Import-Module (Join-Path $skill 'ClaudeGuardStrict.psm1') -Force

$sample = @{
    ProxyPublicIPv4 = '192.0.2.11'; ProxyPublicIPv6 = ''; HostIPv6State = 'Disabled'; ProxyIPv6State = 'Disabled'
    ASN = 'AS64500'; Country = 'US'; ClashMode = 'isolated'; ClashNode = 'fixture'; ProxyEndpoint = '127.0.0.1:27897'
    DnsRoute = 'fixture'; DnsVerified = $true; ProxyVerified = $true; MihomoConfigHash = 'A' * 64
}

# Synthetic objects only. A failed kill may race an independent process exit.
Add-Type -TypeDefinition @"
using System;
public sealed class B02Target : IDisposable {
    public bool HasExited, FailKill, FailLease, FailWait, Timeout, Recover;
    public int Waits;
    public string Calls="";
    public void Kill() {
        Calls+="K";
        if(FailKill) throw new InvalidOperationException("kill-"+Waits);
    }
    public void Dispose() {
        Calls+="L";
        if(FailLease) throw new InvalidOperationException("WFP lease release failed: 0x00000005");
    }
    public bool WaitForExit(int ms) {
        Calls+=(ms==1000?"W":"X");
        Waits++;
        if(FailWait) throw new InvalidOperationException("wait-"+Waits);
        HasExited=!Timeout || (Recover && Waits>1);
        return HasExited;
    }
}
"@
foreach($mode in 'Clean','Kill','Lease','KillLease','Timeout','LeaseTimeout','KillLeaseWait','Prior','Marker','Retry','Exited') {
    $dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardB02-'+[guid]::NewGuid().ToString('N'))
    $null=[IO.Directory]::CreateDirectory($dir)
    $target=[B02Target]::new()
    $target.FailKill=$mode -match 'Kill|Marker|Prior'
    $target.FailLease=$mode -match 'Lease|Marker|Prior'
    $target.FailWait=$mode -eq 'KillLeaseWait'
    $target.Timeout=$mode -match 'Timeout|Marker|Prior|Retry'
    $target.Recover=$mode -eq 'Retry'
    $target.HasExited=$mode -eq 'Exited'
    $isolation=@{Process=$target;Lease=$target}
    $desktop=[IO.MemoryStream]::new()
    $stats=New-GuardSummary '' 0
    $cap=@{}
    $stateFile="$dir\strict-state.json"
    try {
        Confirm-ClaudeGuardStrictState $dir {$sample} -AcceptNewBaseline
        try {
            Invoke-ClaudeGuardStrictSession -StateDirectory $dir -Observe {$sample} -AcquireProxyLease {$desktop} -StartClaude {
                if($mode -eq 'Marker'){$cap.Block=[IO.File]::OpenRead($stateFile)}
            } -TestRunning {
                if($mode -eq 'Prior'){throw 'prior-monitor'}
                $false
            } -StopForwarding {
                param($mark)
                if($desktop.CanRead -or !$mark.LeaseReleasedUtc){throw 'wrong cutoff order'}
                Stop-GuardForwarding $isolation $mark $stats
            } -StopClaude {$cap.Stopped=$true} -VerifyNormalExit {$cap.Verified=$true} -RecordEvidence {
                param($kind,$data)
                if($kind -eq 'LeaseReleased'){$cap.Success=$true}
                if($kind -eq 'Lockdown'){$cap.Result=$data}
            }
        } catch { $cap.Failure=$_.Exception.Message }
        finally { if($cap.Block){$cap.Block.Dispose()} }
        $status=(Get-Content $stateFile -Raw | ConvertFrom-Json).Status
        $calls=if($mode -eq 'Exited'){'LW'}elseif(($target.Timeout -or $target.FailWait) -and $mode -ne 'Prior'){'KLWKLW'}else{'KLW'}
        if($target.Calls -cne $calls){throw "$mode order/budget $($target.Calls) expected $calls"}
        if($mode -in 'Clean','Exited'){
            if(!$cap.Success -or !$cap.Verified -or $cap.Failure -or $status -ne 'Ready' -or !$stats.ProxyStopped){throw "$mode normal"}
        } else {
            $r=$cap.Result
            $primary=if($mode -eq 'Prior'){'prior-monitor'}elseif($target.FailKill){'kill-0'}elseif($target.FailLease){'0x00000005'}else{'shutdown unconfirmed'}
            if($cap.Success -or $cap.Verified -or !$cap.Stopped -or $cap.Failure -notmatch $primary -or $r.Error -notmatch $primary){throw "$mode primary/lockdown $($cap.Failure)"}
            $event=(Get-Content "$dir\strict-events.jsonl" -Encoding UTF8 -Tail 1 | ConvertFrom-Json).Result
            foreach($row in $r,$event){
                if($row.Lease -ne 'Released' -or !$row.LeaseReleasedUtc){throw "$mode desktop"}
                if([bool]$row.ProxyStoppedUtc -ne $target.HasExited){throw "$mode exit confirmation"}
                if(($row.ProxyKillError -match 'kill-0') -ne $target.FailKill){throw "$mode kill evidence"}
                if(($row.IngressReleaseError -match '0x00000005') -ne $target.FailLease){throw "$mode lease evidence"}
                if(($row.ProxyWaitError -match 'wait-1|shutdown unconfirmed') -ne ($target.Timeout -or $target.FailWait)){throw "$mode wait evidence"}
            }
            $report=New-GuardSummary '' 0
            Update-GuardSummary $report Lockdown $event
            if((Get-GuardReportLevel $report Failed) -ne '危险' -or [bool]$report.ProxyStopped -ne $target.HasExited){throw "$mode report"}
            if($target.FailLease -and ($report.ReleaseConfirmed -or $report.Lease -ne '撤销未确认' -or !$report.Gaps['未确认入口许可已撤销'])){throw "$mode release summary"}
            if($target.FailKill -and !$report.Gaps['独立代理停止请求失败']){throw "$mode kill summary"}
            if($r.ProxyWaitError -and !$report.Gaps['独立代理退出检查曾失败']){throw "$mode wait summary"}
            if($mode -eq 'Marker'){
                if(!$r.StateError -or $status -ne 'Monitoring' -or (Get-Item "$dir\strict-session.lock").Length -ne 1){throw 'fallback marker'}
            }elseif($status -ne 'LOCKDOWN'){throw "$mode unexpected state"}
            try{
                Invoke-ClaudeGuardStrictSession -StateDirectory $dir -Observe {throw 'preflight reached'} -AcquireProxyLease {throw 'acquired'} -StartClaude {} -TestRunning {$false} -StopClaude {}
                throw 'reopened'
            }catch{if($_.Exception.Message -notmatch 'LOCKDOWN'){throw}}
        }
        "PASS $mode calls=$calls state=$status exitConfirmed=$($target.HasExited)"
    } finally {
        $desktop.Dispose()
        foreach($name in 'strict-state.json','strict-events.jsonl','strict-session.lock'){[IO.File]::Delete("$dir\$name")}
        [IO.Directory]::Delete($dir)
    }
}
