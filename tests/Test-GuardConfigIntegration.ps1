# End-to-end configuration only. No installer, service, listener, real registry or network access.
$ErrorActionPreference='Stop'
$base=Split-Path $PSScriptRoot -Parent
. "$base\skill\ClaudeGuardMihomo.ps1"
. "$base\Guard-Setup.ps1"
Import-Module "$base\skill\ClaudeGuardIsolated04.psm1" -Force
if ('GuardPipeIdentity' -as [type]) {throw 'Requires a fresh process'}
Add-Type -TypeDefinition @"
public static class GuardPipeIdentity {
    public static string Image;
    public static bool SystemService;
    public static bool GetNamedPipeServerProcessId(object handle,out uint id) {id=91; return true;}
    public static string GetProcessImagePath(uint id) {return Image;}
    public static bool IsLocalSystemProcess(uint id) {return SystemService;}
}
"@
function Open-GuardMihomoPipe {return [IO.MemoryStream]::new()}
function Invoke-GuardBrokerMihomo($Path) {
    switch ($Path) {
        '/configs' {@{mode='global'}}
        '/proxies/GLOBAL' {@{now='测试 [A], 1'}}
        default {throw 'Unexpected request'}
    }
}
function Get-NetTCPConnection {
    foreach($owner in 91,92) {
        [pscustomobject]@{State='Established';OwningProcess=$owner;RemotePort=8443;RemoteAddress="192.0.2.$owner"}
    }
}
function Get-ItemProperty($LiteralPath) {
    if ($LiteralPath -eq 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Clash Verge') {
        @{DisplayName='Clash Verge';InstallLocation=$custom}
    }
}
function Get-Acl($LiteralPath) {
    $acl=[Security.AccessControl.FileSecurity]::new()
    $admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl.SetOwner($admin)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($admin,'FullControl','Allow'))
    if ($LiteralPath -eq $unsafe) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Modify','Allow'))
    }
    return $acl
}
function ExpectFailure($action,$message) {
    try {$null=& $action} catch {if ($_.Exception.Message -cne $message) {throw}; return}
    throw 'Unsafe selection accepted'
}
$root=Join-Path ([IO.Path]::GetTempPath()) ('GuardConfig-'+[guid]::NewGuid().ToString('N'))
$old=@($env:APPDATA,$env:ProgramFiles,$env:ProgramData)
$dirs=@()
$files=@()
try {
    $env:APPDATA=$env:ProgramFiles=$env:ProgramData=$root
    $custom=Join-Path $root '应用 [A] 目录'
    $config=Get-SetupConfigPath
    $dirs=@($root,[IO.Path]::GetDirectoryName($config),$custom,"$root\Clash Verge","$root\clash-verge-service","$root\clash-verge-service\cores")
    foreach($dir in $dirs) {$null=[IO.Directory]::CreateDirectory($dir)}
    $files+=$config
    [IO.File]::WriteAllLines($config,[string[]]@('proxies:','  - {type: ss, password: "demo,123", name: "测试 [A], 1", server: 192.0.2.91, port: 8443, cipher: aes-128-gcm}'))
    $unsafe=''
    foreach ($kind in 'Standard','Registered','Service') {
        $path=switch($kind) {
            Standard {"$root\Clash Verge\verge-mihomo.exe"}
            Registered {"$custom\verge-mihomo-alpha.exe"}
            Service {"$root\clash-verge-service\cores\verge-mihomo.exe"}
        }
        $files+=$path
        [IO.File]::WriteAllText($path,'inert')
        [GuardPipeIdentity]::Image=$path
        if ($kind -eq 'Service') {
            ExpectFailure {Get-SetupCore} 'Cannot verify Mihomo control pipe owner.'
            [GuardPipeIdentity]::SystemService=$true
        }
        $selection=Get-SetupSelection
        if ($selection.Core.Kind -ne $kind -or $selection.Live.Count -ne 1) {throw 'Incorrect controller selection'}
        $approved=Confirm-SetupIngress $selection '192.0.2.91'
        $saved=$approved | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $node=@{}
        foreach ($prop in $saved.Settings.PSObject.Properties) {$node[$prop.Name]=$prop.Value}
        $runtime=New-ClaudeGuardIsolated04Config $node ([ipaddress]$saved.IngressAddress) 27897
        if ($runtime.listeners[0].listen -ne '127.0.0.1' -or $runtime.listeners[0].port -ne 27897 -or
            $runtime.proxies[0].password -cne 'demo,123' -or $runtime.proxies[0].server -ne '192.0.2.91' -or
            $runtime.proxies[0].port -ne 8443 -or $runtime.proxies[0].udp) {throw 'Unexpected isolated configuration'}
        $unsafe=$path
        if (Test-GuardCorePath $path) {throw 'Writable core accepted'}
        $unsafe=''
        "PASS $kind simulated controller to isolated configuration"
    }
} finally {
    $env:APPDATA,$env:ProgramFiles,$env:ProgramData=$old
    foreach($file in $files) {if ([IO.File]::Exists($file)) {[IO.File]::Delete($file)}}
    [array]::Reverse($dirs)
    foreach($dir in $dirs) {if ([IO.Directory]::Exists($dir)) {[IO.Directory]::Delete($dir)}}
}
