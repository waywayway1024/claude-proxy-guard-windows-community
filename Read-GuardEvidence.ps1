# Read complete UTF-8 JSONL records without denying the broker write or rename access.
param(
    [string]$Path = "$env:ProgramFiles\ClaudeProxyGuardCommunity\Strict\State\Evidence\session-evidence.jsonl",
    [hashtable]$Cursor = @{},
    [switch]$Follow,
    [switch]$Raw
)
$ErrorActionPreference = 'Stop'
if (!('GuardLogIdentity' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class GuardLogIdentity {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, [Out] uint[] info);
    public static string Read(SafeFileHandle h) {
        uint[] info = new uint[13];
        if (!GetFileInformationByHandle(h,info))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return info[7]+"-"+info[11]+"-"+info[12]+"-"+info[1]+"-"+info[2];
    }
}
"@
}
function Read-GuardSegment($File, $Expected, $Position) {
    # Rotation briefly removes the active name. Keep the existing cursor and
    # retry only open failures. A genuinely missing generation remains an error.
    $delays = @(10,25,50,100,200,400)
    for ($i=0; ; $i++) {
        try {
            $stream = [IO.File]::Open($File, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete')
            break
        } catch {
            $code = $_.Exception.GetBaseException().HResult -band 65535
            if ($code -notin 2,32,33 -or $i -ge $delays.Count) { throw }
            Start-Sleep -Milliseconds $delays[$i]
        }
    }
    try {
        $identity = [GuardLogIdentity]::Read($stream.SafeFileHandle)
        if ($Expected -and $identity -ne $Expected) { return }
        if ($Position -gt $stream.Length) { throw 'Evidence truncated. Coverage cannot be verified.' }
        $stream.Position = $Position
        $data = [byte[]]::new($stream.Length - $Position)
        $n = 0
        while ($n -lt $data.Length) {
            $read = $stream.Read($data,$n,$data.Length-$n)
            if (!$read) { throw 'Evidence changed during read.' }
            $n += $read
        }
    } finally { $stream.Dispose() }
    $length = 1 + [Array]::LastIndexOf($data, [byte]10)
    @{ Id=$identity; Bytes=$data; Length=$length; Offset=$Position }
}
function Write-GuardSegment($Segment) {
    $Cursor.Id = $Segment.Id
    $Cursor.Offset = $Segment.Offset
    if (!$Segment.Length) { return }
    $text = [Text.UTF8Encoding]::new($false,$true).GetString($Segment.Bytes,0,$Segment.Length)
    foreach ($line in $text.Split([char]10)) {
        if (!$line.Length) { continue }
        $record = if ($Raw) { $line.TrimEnd([char]13) } else { $line | ConvertFrom-Json -ErrorAction Stop }
        $Cursor.Offset += [Text.Encoding]::UTF8.GetByteCount($line) + 1
        $record
    }
}
do {
    try {
        $part = Read-GuardSegment $Path $Cursor.Id ([long]$Cursor.Offset)
        if (!$part) {
            $part = Read-GuardSegment ($Path + '.1') $Cursor.Id ([long]$Cursor.Offset)
            if (!$part -or $part.Length -ne $part.Bytes.Length) { throw 'Evidence rotation gap. Cannot resume safely.' }
            $next = Read-GuardSegment $Path $null 0
            $check = Read-GuardSegment ($Path + '.1') $Cursor.Id ($part.Offset+$part.Length)
            if (!$check -or $check.Bytes.Length) { throw 'Evidence rotated twice. Cannot verify continuity.' }
            Write-GuardSegment $part
            $part = $next
        }
        Write-GuardSegment $part
    } catch {
        if (!$Follow -or ($_.Exception.GetBaseException().HResult -band 65535) -notin 2,32,33) { throw }
        Write-Warning 'Evidence temporarily inaccessible. Cursor retained.'
    }
    if ($Follow) { Start-Sleep -Milliseconds 500 }
} while ($Follow)
