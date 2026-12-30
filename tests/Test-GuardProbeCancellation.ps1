# Disposable console fixture. Ignores all curl arguments, never opens a socket.
$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot\..\skill\ClaudeGuardStrict.psm1" -Force
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardProbeFixture-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($dir)
$exe=Join-Path $dir 'Fixture.exe'
try {
    $source=@'
using System;
using System.Threading;
public class FixtureProbe {
    public static void Main(string[] args) {
        if (Array.Exists(args,a=>a.Contains("wrong.fixture"))) {Console.WriteLine("peer=192.0.2.99:80 status=200");return;}
        if (Array.Exists(args,a=>a.Contains("empty.fixture"))) {Console.WriteLine("peer=:-1 status=000");Environment.ExitCode=7;return;}
        if (Array.Exists(args, a=>a.Contains("cancel.fixture"))) Thread.Sleep(5000);
        Console.WriteLine("fixture");
        Console.WriteLine("peer=127.0.0.1:27897 status=200");
        Console.WriteLine("probe-details: CONNECT=200");
    }
}
'@
    # Compile without loading the executable into the test runner.
    $compiler=New-Object Microsoft.CSharp.CSharpCodeProvider
    try {
        $options=New-Object System.CodeDom.Compiler.CompilerParameters
        $options.GenerateExecutable=$true
        $options.OutputAssembly=$exe
        $build=$compiler.CompileAssemblyFromSource($options,$source)
        if ($build.Errors.HasErrors) { throw ($build.Errors -join ' ') }
    } finally { $compiler.Dispose() }
    & (Get-Module ClaudeGuardStrict) {
        param($path)
        $times=@{}
        $r=Get-StrictAsnReplies $path 27897 10 ([Net.IPAddress]::Loopback) 'fixture' -Timings $times
        if ($r.Count -ne 4) {throw 'Incomplete probe batch'}
        foreach ($key in $r.Keys) {if ($r[$key].Body[0] -ne 'fixture') {throw "Missing fixture body $key"}}
        foreach ($key in 'CymruMs','RipeMs','RouteViewsMs','MetadataMs') {
            if (!$times.ContainsKey($key) -or $times[$key] -lt 0) {throw "Missing timing $key"}
        }
        'PASS four parallel fixture replies and individual timings'
        $single=Invoke-StrictProxyHttps $path 'https://fixture/' @() 27897 10 'exit-IP/country'
        if ($single.Body[0] -ne 'fixture') {throw 'Single native response lost'}
        $r=Get-StrictAsnReplies $path 27897 10 ([Net.IPAddress]::Loopback) empty.fixture
        if (!$r['Team Cymru'].Error -or $r['Team Cymru'].Error -match 'Unexpected proxy peer') {throw 'Missing peer misclassified'}
        foreach ($mode in 'parallel','single') {
            $cts=[Threading.CancellationTokenSource]::new()
            try {
                $clock=[Diagnostics.Stopwatch]::StartNew()
                $cts.CancelAfter(700)
                if ($mode -eq 'parallel') {
                    $null=Get-StrictAsnReplies $path 27897 10 ([Net.IPAddress]::Loopback) wrong.fixture -Cancellation $cts.Token
                } else {
                    $null=Invoke-StrictProxyHttps $path 'https://cancel.fixture/' @() 27897 10 'exit-IP/country' -Cancellation $cts.Token
                }
                throw 'Missing probe failure'
            } catch {
                if ($mode -eq 'parallel') {
                    if (!$cts.IsCancellationRequested -or $_.Exception.Message -notmatch 'Unexpected proxy peer') {throw}
                } elseif ($_.Exception.GetBaseException() -isnot [OperationCanceledException] -or $clock.ElapsedMilliseconds -gt 3000) {throw}
                "PASS $mode cancellation precedence"
            } finally {$cts.Dispose()}
        }
        foreach ($delay in 300,1600) {
            $cts=[Threading.CancellationTokenSource]::new()
            try {
                $clock=[Diagnostics.Stopwatch]::StartNew()
                $cts.CancelAfter($delay)
                $null=Get-StrictAsnReplies $path 27897 10 ([Net.IPAddress]::Loopback) 'cancel.fixture' -Cancellation $cts.Token
                throw 'Cancelled parallel collection completed'
            } catch {
                if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) {throw}
                if ($clock.ElapsedMilliseconds -gt $delay+2000) {throw 'Cancellation delayed until child completed'}
                "PASS cancel at $delay ms, elapsed $($clock.ElapsedMilliseconds) ms"
            } finally {$cts.Dispose()}
        }
    } $exe
} finally {
    for ($i=0; [IO.File]::Exists($exe); $i++) {
        try { [IO.File]::Delete($exe) }
        catch { if ($i -ge 10) { throw }; Start-Sleep -Milliseconds 100 }
    }
    if ([IO.Directory]::Exists($dir)) {[IO.Directory]::Delete($dir)}
}
