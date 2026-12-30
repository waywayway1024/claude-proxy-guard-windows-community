# Run only under elevation. Never follow links into unrelated directories.
function Protect-GuardIsolation([string]$Path) {
    $admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $pending = [Collections.Generic.Queue[string]]::new()
    $pending.Enqueue([IO.Path]::GetFullPath($Path))
    while ($pending.Count) {
        $item = Get-Item -LiteralPath $pending.Dequeue() -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected isolation directory link.' }
        if ($item.PSIsContainer) {
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        } else {
            $acl = [Security.AccessControl.FileSecurity]::new()
            $inherit = [Security.AccessControl.InheritanceFlags]::None
        }
        $acl.SetOwner($admin)
        $acl.SetAccessRuleProtection($true,$false)
        foreach ($sid in $system,$admin) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))
        }
        Set-Acl -LiteralPath $item.FullName -AclObject $acl -ErrorAction Stop
        $actual = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
        $rules = @($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        if (!$actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]) -ne $admin -or
            $rules.Count -ne 2) { throw 'Isolation ACL verification failed.' }
        foreach ($sid in $system,$admin) {
            $matchesSid = @($rules | Where-Object {
                $_.IdentityReference -eq $sid -and $_.AccessControlType -eq 'Allow' -and
                $_.FileSystemRights -eq 'FullControl' -and $_.InheritanceFlags -eq $inherit -and $_.PropagationFlags -eq 'None'
            })
            if ($matchesSid.Count -ne 1) { throw 'Isolation ACL grant mismatch.' }
        }
        if ($item.PSIsContainer) {
            foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($item.FullName)) { $pending.Enqueue($entry) }
        }
    }
}