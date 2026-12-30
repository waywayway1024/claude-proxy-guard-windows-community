param([ValidateRange(1,50000)][int]$Pairs=32000)
$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\skill\ClaudeGuardEvidence.ps1"
$script:GuardStats=New-GuardSummary '' 0
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardPerf-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $dir
try {
    Add-Type -TypeDefinition @"
public class SyntheticProcessRow {
    public int Id, Number;
    public System.DateTime TimeCreated=System.DateTime.Now;
    public string ToXml() {
        return "<Event><EventData><Data Name=\"ProcessID\">"+Number+"</Data><Data Name=\"ParentProcessID\">0</Data><Data Name=\"ImageName\">C:\\test\\claude.exe</Data><Data Name=\"PackageFullName\">fixture</Data><Data Name=\"CreateTime\">2026-12-20T03:00:00Z</Data></EventData></Event>";
    }
}
public sealed class SyntheticReader : System.IDisposable {
    int offset, count;
    public SyntheticReader(int pairs) { count=2*pairs; }
    public SyntheticProcessRow ReadEvent() {
        if (offset==count) return null;
        int n=offset++;
        return new SyntheticProcessRow { Id=1+n%2, Number=n/2+1 };
    }
    public void Dispose() {}
}
"@
    function New-GuardProcessReader($Path) { [SyntheticReader]::new($Pairs) }
    $trace=@{Tool={ $global:LASTEXITCODE=0 };Name='fixture';Path="$dir\fixture.etl"}
    Save-GuardProcessAudit $dir 'fixture' $trace 'fixture' 0
    $summary=$GuardStats.ProcessCounts
    $summary|ConvertTo-Json -Compress
    if ($summary.Starts -ne $Pairs -or $summary.Stops -ne $Pairs -or $summary.Unresolved -or $summary.Commits -ne [math]::Ceiling($Pairs*2/256)) {throw 'Incomplete process history'}
    $count=0
    foreach ($line in [IO.File]::ReadLines("$dir\Evidence\session-evidence.jsonl")) {
        $row=$line|ConvertFrom-Json
        if ($row.Type -eq 'ProcessAuditSummary') {continue}
        $expected=if($count%2){'ProcessExited'}else{'ProcessStarted'}
        if ($row.Type -ne $expected -or [int]$row.Data.PID -ne [math]::Floor($count/2)+1) {throw "Corrupt row $count"}
        $count++
    }
    if ($count -ne 2*$Pairs) {throw 'Lost events'}
    "PASS $count synthetic process records"
} finally {Remove-Item -LiteralPath $dir -Recurse -Force}
