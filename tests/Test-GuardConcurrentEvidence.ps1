param([ValidateRange(0,86400)][int]$Seconds=0)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$read=Join-Path $root 'Read-GuardEvidence.ps1'
$dir=Join-Path ([IO.Path]::GetTempPath()) ('GuardConcurrent-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($dir)
$file=Join-Path $dir 'events.jsonl'
$worker=[PowerShell]::Create()
try {
    . "$root\skill\ClaudeGuardEvidence.ps1"
    $ready=[Threading.ManualResetEventSlim]::new()
    try {
        $null=$worker.AddScript({
            param($path,$started)
            $gate=[string]::Intern([IO.Path]::GetFullPath($path).ToLowerInvariant())
            [Threading.Monitor]::Enter($gate)
            try { $started.Set(); Start-Sleep -Milliseconds 250 }
            finally { [Threading.Monitor]::Exit($gate) }
        }).AddArgument($file).AddArgument($ready)
        $hold=$worker.BeginInvoke()
        if (!$ready.Wait(3000)) {throw 'Fixture did not acquire evidence lock'}
        Write-GuardLines $file "{}`n"
        $null=$worker.EndInvoke($hold)
        $worker.Commands.Clear()
        if ([IO.File]::ReadAllText($file) -ne "{}`n") {throw 'Missing concurrent append'}
    } finally { $ready.Dispose() }
    'PASS bounded 250ms evidence contention'
    [IO.File]::WriteAllText($file,"")
    $cursor=@{}
    $null=& $read -Path $file -Cursor $cursor -Raw
    $null=$worker.AddScript({
        param($source,$path,$duration)
        $ErrorActionPreference='Stop'
        . $source
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $i=0
        $payload='x'*32768
        do {
            $i++
            Write-GuardLines $path ('{"n":'+$i+',"data":"'+$payload+'"}'+[Environment]::NewLine)
            if ($duration) { Start-Sleep -Milliseconds ([int]($duration*1000/4000)) }
            elseif ($i%64 -eq 0) { Start-Sleep -Milliseconds 50 }
        } while ($i -lt 3600 -or $timer.Elapsed.TotalSeconds -lt $duration)
        $i
    }).AddArgument("$root\skill\ClaudeGuardEvidence.ps1").AddArgument($file).AddArgument($Seconds)
    $pending=$worker.BeginInvoke()
    $count=0; $rotations=0
    do {
        $done=$pending.IsCompleted
        $old=$cursor.Id
        & $read -Path $file -Cursor $cursor -Raw | ForEach-Object {
            $count++
            if ($_ -cne ('{"n":'+$count+',"data":"'+'x'*32768+'"}')) { throw "Mismatch at $count" }
        }
        if ($old -ne $cursor.Id) { $rotations++ }
        if (!$done) { Start-Sleep -Milliseconds 100 }
    } until ($done)
    $written=$worker.EndInvoke($pending)
    if ($worker.HadErrors -or $written[0] -ne $count -or $rotations -lt 3) { throw "written=$written read=$count rotations=$rotations" }
    "PASS concurrent seconds=$Seconds events=$count rotations=$rotations"
} finally {
    $worker.Dispose()
    [IO.File]::Delete($file)
    [IO.File]::Delete($file+'.1')
    [IO.Directory]::Delete($dir)
}
