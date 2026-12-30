# Pure decision functions shared by the local wizard and offline tests.
function Get-CommunityAction($Report) {
    if ($Report.Version -cne '2.6.0-rc.9' -or !$Report.WindowsPowerShell51) {return 'Stop'}
    if ($Report.Running -ne $false) {return 'Stop'}
    switch ($Report.Stage) {
        'New' {
            if ($Report.ExistingInstall -ne $false) {return 'Stop'}
            if ($Report.NextStep -in 'ReviewSetup','ConfirmWithProvider','ReviewAudit','CheckAdmin') {return 'Setup'}
        }
        'PendingTrial' {if ($Report.ExistingInstall -eq $true) {return 'Trial'}}
        'TrialPassed' {if ($Report.ExistingInstall -eq $true) {return 'Activate'}}
        'Active' {if ($Report.ExistingInstall -eq $true) {return 'Verify'}}
    }
    'Stop'
}

function Assert-CommunityPreflight($Report) {
    if (!$Report.Elevated -or $Report.Stage -cne 'New' -or (Get-CommunityAction $Report) -ne 'Setup' -or
        $Report.Package -cne 'Found' -or !$Report.CurlInstalled -or !$Report.CoreInstalled -or !$Report.PhysicalIPv4 -or
        $Report.RuleConflict -ne $false -or $Report.ShortcutExists -ne $false -or $Report.PortBusy -ne $false -or
        $Report.Audit -cnotin 'Disabled','Enabled' -or $Report.Profile -cne 'Shadowsocks' -or
        $Report.Ingress -cnotin 'Matched','ConfirmWithProvider' -or $Report.Reason -cne 'None') {
        throw 'Preflight incomplete. Run CheckAdmin and resolve all unknown or conflicting items first.'
    }
}
