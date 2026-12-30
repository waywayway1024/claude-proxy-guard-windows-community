function Initialize-GuardPipe {
    if ('GuardPipeIdentity' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class GuardPipeIdentity {
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;

    [DllImport("kernel32.dll")]
    public static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint id);
    [DllImport("kernel32.dll")]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint id);
    [DllImport("kernel32.dll")]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref uint size);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll")]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    public static string GetProcessImagePath(uint id) {
        IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, id);
        if (process == IntPtr.Zero) return null;
        try {
            var path = new StringBuilder(32768);
            uint size = (uint)path.Capacity;
            return QueryFullProcessImageName(process, 0, path, ref size) ? path.ToString() : null;
        } finally {
            CloseHandle(process);
        }
    }

    public static bool IsLocalSystemProcess(uint id) {
        IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, id);
        if (process == IntPtr.Zero) return false;
        try {
            IntPtr token;
            if (!OpenProcessToken(process, TokenQuery, out token)) return false;
            try {
                using (var identity = new WindowsIdentity(token)) {
                    return identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid);
                }
            } finally {
                CloseHandle(token);
            }
        } finally {
            CloseHandle(process);
        }
    }
}
'@
}

function Get-GuardMihomoPipeNames([string[]]$Entries = [IO.Directory]::GetFiles('\\.\pipe\')) {
    $prefix = '\\.\pipe\'
    foreach ($entry in $Entries) {
        if (!$entry.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $name = $entry.Substring($prefix.Length)
        if ($name -match '\Averge-mihomo(?:-(?:production|sidecar-release)-[0-9a-f]{64})?\z') { $name }
    }
}

function Test-GuardCoreAcl($Acl,[switch]$Ancestor) {
    $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $sid=[Security.Principal.SecurityIdentifier]
    if ($Acl.GetOwner($sid).Value -notin $trusted) {return $false}
    # An ancestor may allow creating siblings, but never replacing a protected child.
    $mask=if ($Ancestor) {0xD0040} else {0xD0156}
    $rules=$Acl.GetAccessRules($true,$true,$sid)
    if (!$rules.Count) {return $false}
    foreach($ace in $rules) {
        if ($ace.AccessControlType -eq 'Allow' -and !($ace.PropagationFlags -band 2) -and
            $ace.IdentityReference.Value -notin $trusted -and ([int]$ace.FileSystemRights -band $mask)) {return $false}
    }
    return $true
}

function Test-GuardCorePath([string]$Image) {
    try {
        if ($Image -notmatch '^[a-z]:\\' -or [IO.Path]::GetFullPath($Image) -ine $Image -or
            [IO.DriveInfo]::new($Image.Substring(0,3)).DriveType -ne 'Fixed') {return $false}
        $directory=[IO.Path]::GetDirectoryName($Image)
        $path=$Image
        while ($path) {
            if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) {return $false}
            $parent=[IO.Path]::GetDirectoryName($path)
            if (!(Test-GuardCoreAcl (Get-Acl -LiteralPath $path -ErrorAction Stop) -Ancestor:($path -ne $Image -and $path -ne $directory))) {return $false}
            $path=$parent
        }
        return $true
    } catch {return $false}
}

function Get-GuardRegisteredClashRoots {
    foreach ($branch in 'SOFTWARE','SOFTWARE\WOW6432Node') {
        foreach ($name in 'Clash Verge','Clash Verge Rev') {
            $key="Registry::HKEY_LOCAL_MACHINE\$branch\Microsoft\Windows\CurrentVersion\Uninstall\$name"
            $app=Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if ($app.DisplayName -in 'Clash Verge','Clash Verge Rev' -and $app.InstallLocation -match '^[a-z]:\\') {
                $app.InstallLocation.TrimEnd('\')
            }
        }
    }
}

function Get-GuardCoreKind([string]$Image,[uint32]$ServerId) {
    if (!$Image -or [IO.Path]::GetFileName($Image) -notin 'verge-mihomo.exe','verge-mihomo-alpha.exe') {return}
    $directory=[IO.Path]::GetDirectoryName($Image)
    if ($directory -ieq (Join-Path $env:ProgramFiles 'Clash Verge')) {return 'Standard'}
    if ($directory -ieq (Join-Path $env:ProgramData 'clash-verge-service\cores')) {
        if ([GuardPipeIdentity]::IsLocalSystemProcess($ServerId)) {return 'Service'}
        return
    }
    if ($directory -in @(Get-GuardRegisteredClashRoots) -and (Test-GuardCorePath $Image)) {return 'Registered'}
}

function Get-GuardPipeCore($Pipe) {
    [uint32]$serverId=0
    if (![GuardPipeIdentity]::GetNamedPipeServerProcessId($Pipe.SafePipeHandle,[ref]$serverId)) {return}
    $image=[GuardPipeIdentity]::GetProcessImagePath($serverId)
    $kind=Get-GuardCoreKind $image $serverId
    if ($kind) {[pscustomobject]@{Kind=$kind;Image=$image;Owner=$serverId}}
}

function Test-GuardMihomoServer($Pipe) {
    return [bool](Get-GuardPipeCore $Pipe)
}

function Open-GuardMihomoPipe {
    $names = @(Get-GuardMihomoPipeNames | Sort-Object -Unique)
    if (!$names.Count) { throw 'No supported Mihomo control pipe is active.' }
    Initialize-GuardPipe
    $verified = $null
    try {
        foreach ($name in $names) {
            # The server is untrusted until its process path has been verified.
            $candidate = [IO.Pipes.NamedPipeClientStream]::new('.', $name, 'InOut', 'Asynchronous',
                [Security.Principal.TokenImpersonationLevel]::Anonymous)
            try {
                try { $candidate.Connect(500) }
                catch [TimeoutException], [UnauthorizedAccessException], [IO.IOException] { continue }
                if (!(Test-GuardMihomoServer $candidate)) { continue }
                if ($verified) { throw 'Multiple trusted Mihomo control pipes are active.' }
                $verified = $candidate
                $candidate = $null
            } finally {
                if ($candidate) { $candidate.Dispose() }
            }
        }
        if (!$verified) { throw 'Could not connect to a Mihomo control pipe with a trusted server path.' }
        $verified
        $verified = $null
    } finally {
        if ($verified) { $verified.Dispose() }
    }
}

function Invoke-GuardBrokerMihomo([string]$Path) {
    $pipe = Open-GuardMihomoPipe
    try {
        $request = [Text.Encoding]::ASCII.GetBytes("GET $Path HTTP/1.0`r`nHost: localhost`r`nConnection: close`r`n`r`n")
        $pipe.Write($request, 0, $request.Length)
        $reader = [IO.StreamReader]::new($pipe, [Text.Encoding]::UTF8)
        $response = $reader.ReadToEndAsync()
        if (!$response.Wait(700)) { throw 'Mihomo API timeout.' }
        $parts = $response.Result -split '\r\n\r\n', 2
        if ($parts.Count -ne 2 -or $parts[0] -notmatch '^HTTP/\d\.\d 200 ') { throw 'Mihomo API rejected the request.' }
        $parts[1] | ConvertFrom-Json -ErrorAction Stop
    } finally { $pipe.Dispose() }
}
