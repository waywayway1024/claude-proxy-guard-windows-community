$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\skill\Start-ClaudeGuardStrictBroker.ps1')
# Standalone fixture. Never open the real filtering engine or touch installed paths.
if ('ClaudeGuardWfpPaths' -as [type]) { throw 'Run this fixture in a fresh PowerShell process.' }
Add-Type -TypeDefinition 'public static class ClaudeGuardWfpPaths {
    public static string[] Previous, Blocked;
    public static void Replace(System.Guid policy, string[] previous, string[] current) {
        Previous = previous; Blocked = current;
    }
}'
$dir = Join-Path ([IO.Path]::GetTempPath()) ('GuardSync-' + [guid]::NewGuid().ToString('N'))
$first = Join-Path $dir 'old\app\Claude.exe'
$second = Join-Path $dir 'new\app\Claude.exe'
$code = Join-Path $dir 'claude-code\claude.exe'
$unsigned = Join-Path $dir 'claude-code-spare\claude.exe'
$manifest = Join-Path $dir 'install-manifest.json'
function Get-AppxPackage {
    [pscustomobject]@{ InstallLocation = (Join-Path $dir $script:version); PackageFullName = $script:version }
}
function Get-GuardCodeRoot { Join-Path $dir 'claude-code' }
function Assert-GuardCodePublisher($Path) {
    if ($Path -eq $unsigned) { throw 'Unsigned fixture' }
}
try {
    foreach ($file in $first,$second,$code,$unsigned) {
        $null = [IO.Directory]::CreateDirectory((Split-Path $file))
        [IO.File]::WriteAllText($file, 'fixture')
    }
    [IO.File]::WriteAllText($manifest, (@{ ProgramPaths = @($first) } | ConvertTo-Json))
    $script:version = 'old'
    $null = Sync-GuardCurrentPaths $dir -Trial
    if ([ClaudeGuardWfpPaths]::Blocked) { throw 'Trial wrote WFP paths' }
    $scan = Sync-GuardCurrentPaths $dir
    Assert-GuardPathScan $scan
    if ($unsigned -notin [ClaudeGuardWfpPaths]::Blocked -or $code -notin [ClaudeGuardWfpPaths]::Blocked -or
        $first -notin [ClaudeGuardWfpPaths]::Blocked -or $scan.Added.Count -ne 2) { throw 'Incomplete initial blocking' }
    try {
        foreach ($path in $scan.Code) { Assert-GuardCodePublisher $path }
        throw 'Unsigned code was permitted'
    } catch { if ($_.Exception.Message -ne 'Unsigned fixture') { throw } }
    $script:version = 'new'
    [IO.File]::Delete($first)
    $early = @{Error='Claude package changed during a protected session.'}
    & {
        $detected=Get-AppxPackage
        function Get-AppxPackage { throw 'Repeated AppX query during shutdown' }
        Add-GuardEmergencyBlocks $dir $early $null $detected
    }
    $kept = (Get-Content $manifest -Raw | ConvertFrom-Json).ProgramPaths
    if ($first -notin $kept -or $second -notin $kept -or [ClaudeGuardWfpPaths]::Previous.Count) { throw 'Early sync discarded previous paths' }
    $fresh = Sync-GuardCurrentPaths $dir
    if ($second -notin $early.EarlyAddedPaths -or $first -notin $fresh.Removed -or $second -notin [ClaudeGuardWfpPaths]::Blocked) {
        throw 'Package refresh or evidence delta failed'
    }
    & {
        function Get-AppxPackage { throw 'AppX query during Code shutdown' }
        foreach ($reason in 'Unexpected Claude Code link.','Unexpected Claude Code installation link.','Claude Code installation changed.') {
            $entry=@{Error=$reason}
            [IO.File]::WriteAllText($manifest,(@{ProgramPaths=@($second)}|ConvertTo-Json))
            Add-GuardEmergencyBlocks $dir $entry (Get-GuardCodeRoot) $null
            $paths=(Get-Content $manifest -Raw|ConvertFrom-Json).ProgramPaths
            if ($second -notin $paths -or $code -notin $entry.EarlyAddedPaths -or $unsigned -notin $entry.EarlyAddedPaths) { throw "Early block missing: $reason" }
        }
    }
    'PASS internal link, installation link and package drift preserve paths without AppX lookup'
    function Get-GuardCodeDirectoryPaths($Root, $Issues) {
        if ($Root -like '*-spare') { throw 'Unexpected link fixture' }
        $code
    }
    $partial = Sync-GuardCurrentPaths $dir
    $saved = (Get-Content $manifest -Raw | ConvertFrom-Json).ProgramPaths
    if ($unsigned -notin $saved -or [ClaudeGuardWfpPaths]::Previous.Count -or $second -notin [ClaudeGuardWfpPaths]::Blocked) {
        throw 'Partial scan would remove existing protection'
    }
    try { Assert-GuardPathScan $partial; throw 'Partial scan accepted' }
    catch { if ($_.Exception.Message -ne 'Unexpected link fixture') { throw } }
    'PASS: block before signature, trial isolation, fresh package, path delta and partial scan retention.'
} finally {
    foreach ($file in $first,$second,$code,$unsigned,$manifest) { [IO.File]::Delete($file) }
    foreach ($name in 'old\app','new\app','old','new','claude-code','claude-code-spare') {
        $folder = Join-Path $dir $name
        if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder) }
    }
    if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir) }
}
