# Loaded by Run-Tests.ps1. Never invoke live configuration setters.
Test-Case 'Profile-free plans allow selections but preserve prerequisite checks' {
    param($module)
    & $module {
        function script:Read-IoTControl($Control) { [pscustomobject]@{Present=$true;Kind='DWord';Value=0} }
    }
    $catalog=Get-IoTHardeningControls
    $plan=@(Get-IoTHardeningPlan -Catalog $catalog -SelectedIds @('UAC') -Profile $null)
    Assert ($plan[0].Status -eq 'WouldChange') 'Missing profile blocked selected control'
    $plan=@(Get-IoTHardeningPlan -Catalog $catalog -SelectedIds @('UAC-Prompt') -Profile $null)
    Assert ($plan[0].Status -eq 'Blocked') 'Unselected prerequisite was bypassed'
}
Test-Case 'Account policy reader accepts spacing and refuses missing recovery values' {
    param($module)
    & $module {
        $script:policyText=" minimumPasswordLength = 14`r`nLockoutBadCount = 0`r`n LockoutDuration = -1`r`nResetLockoutCount = 15`r`n"
        function script:Invoke-IoTNative($File,$Arguments) {
            if ($File -ne 'secedit.exe' -or $Arguments[0] -ne '/export') { throw 'Unexpected native invocation' }
            Set-Content -LiteralPath $Arguments[2] -Value $script:policyText -Encoding Unicode
        }
    }
    $control=Get-IoTHardeningControls | Where-Object Id -eq 'Account-Policy'
    $state=Read-IoTControl $control
    Assert ($state.MinimumPasswordLength -eq 14 -and $state.LockoutDuration -eq -1) 'Policy parsing failed'
    & $module { $script:policyText="MinimumPasswordLength = 14`r`nLockoutBadCount = 0`r`nResetLockoutCount = 15" }
    $message=''
    try { Read-IoTControl $control | Out-Null } catch { $message=$_.Exception.Message }
    Assert ($message -like '*LockoutDuration*' -and $message -like '*No value was assumed*') 'Missing policy value was guessed'
}
Test-Case 'Apply entry point rejects missing approval and mixed preflight mode' {
    param($module)
    $scriptPath=Join-Path $root 'Harden-WindowsIoT.ps1'
    foreach ($arguments in @(@{Apply=$true},@{Apply=$true;Preflight=$true})) {
        $message=''
        try { & $scriptPath @arguments } catch { $message=$_.Exception.Message }
        Assert ($message -match 'requires|separately') 'Apply guard did not reject unsafe invocation'
    }
}
Test-Case 'Real journal persistence rejects wrong implementation and duplicate controls' {
    param($module)
    $path=Join-Path ([IO.Path]::GetTempPath()) ('iot-journal-test-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $path
    try {
        $journal=New-Journal
        $journal | Add-Member -NotePropertyMembers @{SchemaVersion=2;Computer=$env:COMPUTERNAME;CatalogHash='test';MinimumPasswordLength=14;LockoutThreshold=10}
        Save-IoTJournal $journal $path
        $loaded=Read-IoTHardeningJournal $path 'test'
        Assert ($loaded.Entries.Count -eq 2) 'Journal round trip failed'
        $failed=$false
        try { Read-IoTHardeningJournal $path 'wrong' | Out-Null } catch { $failed=$true }
        Assert $failed 'Wrong implementation accepted'
        $journal.Entries[1].Id='UAC'
        Save-IoTJournal $journal $path
        $failed=$false
        try { Read-IoTHardeningJournal $path 'test' | Out-Null } catch { $failed=$true }
        Assert $failed 'Duplicate control accepted'
    } finally {
        Get-ChildItem -LiteralPath $path -File | ForEach-Object { Remove-Item -LiteralPath $_.FullName }
        Remove-Item -LiteralPath $path
    }
}
Test-Case 'Menu routes every workflow with preserved maintenance arguments' {
    param($module)
    $menuPath=Join-Path $root 'Start-IoTMenu.ps1'
    $source=(Get-Content -LiteralPath $menuPath -Raw).Replace('& $Path @Arguments | & $display | Out-Host','$script:routes.Add(@{Path=$Path;Arguments=$Arguments.Clone()})').Replace('param()','param(); $PSScriptRoot = Split-Path -Parent $menuPath')
    $source=$source.Replace('$PSScriptRoot','$menuRoot')
    $selectionTestPath=Join-Path ([IO.Path]::GetTempPath()) ('iot-selection-test-'+[guid]::NewGuid().ToString('N')+'.json')
    $source=$source.Replace('$selectionPath=Join-Path $menuRoot ''selected-controls.json''','$selectionPath=$selectionTestPath')
    $script:routes=New-Object 'Collections.Generic.List[object]'
    $script:answers=New-Object 'Collections.Generic.Queue[string]'
    $fixture=Join-Path $root 'OT-DependencyProfile.example.json'
    $output=Join-Path ([IO.Path]::GetTempPath()) ('iot-menu-test-'+[guid]::NewGuid().ToString('N')+'.html')
    foreach ($answer in @('invalid','2','0','3','','2','invalid','2','1','0','1','2','2','N','R','999','5,7','R','','2','3',$fixture,'MAINTENANCE','APPLY','2','5',$root,'','RESTORE','MAINTENANCE','2','4',$root,'','MAINTENANCE','3','1','','2','1','R','3','2','1',$fixture,$output,'0')) { $script:answers.Enqueue($answer) }
    function Read-Host { param($Prompt) if (-not $script:answers.Count) { throw 'Unexpected prompt' }; $script:answers.Dequeue() }
    function Write-Host { param($Object,$ForegroundColor) if ($ForegroundColor -eq 'Red') { [Console]::WriteLine([string]$Object) } }
    try {
        & ([scriptblock]::Create($source))
        $savedSelection=Get-Content -LiteralPath $selectionTestPath -Raw | ConvertFrom-Json
        Assert (($savedSelection.ControlIds -join ',') -eq 'UAC,WDigest') 'Selection did not persist across reopening'
    } finally { if (Test-Path -LiteralPath $selectionTestPath) { Remove-Item -LiteralPath $selectionTestPath } }
    Assert ($script:routes.Count -eq 8 -and $script:answers.Count -eq 0) 'Missing menu route'
    Assert ($script:routes[0].Arguments.Profile -eq 'ActiveOT') 'Wrong monitoring profile'
    Assert ($script:routes[1].Arguments.ControlId.Count -eq 2 -and -not $script:routes[1].Arguments.ContainsKey('Apply')) 'Preview routed to apply'
    foreach ($index in @(2,4,5)) { Assert $script:routes[$index].Arguments.MaintenanceWindow 'Missing maintenance argument' }
    Assert (-not $script:routes[3].Arguments.ContainsKey('Apply') -and $script:routes[4].Arguments.Apply) 'Rollback skipped preview'
    Assert $script:routes[6].Arguments.Preflight 'Missing preflight flag'
    Assert ($script:routes[7].Arguments.OutputPath -eq $output) 'Wrong export destination'
}
Test-Case 'Bounded worker returns data and terminates a timed-out synthetic command' {
    param($module)
    $path=Join-Path ([IO.Path]::GetTempPath()) ('iot-worker-test-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $path
    try {
        $worker=Join-Path $root 'Invoke-BoundedIoTCheck.ps1'
        $result=& $worker -Directory $path -TimeoutSeconds 8 -Command { 'synthetic-result' }
        Assert ($result.Success -and $result.Data -eq 'synthetic-result' -and $result.Priority -eq 'Idle') 'Incorrect worker result'
        $result=& $worker -Directory $path -TimeoutSeconds 8 -Command { throw 'Synthetic failure' }
        Assert (-not $result.Success -and $result.Error -eq 'Synthetic failure') 'Worker swallowed command failure'
        $message=''
        $timer=[Diagnostics.Stopwatch]::StartNew()
        try { & $worker -Directory $path -TimeoutSeconds 1 -Command { Start-Sleep -Seconds 20 } | Out-Null } catch { $message=$_.Exception.Message }
        Assert ($message -like '*deadline*') "Timeout not reported: $message"
        Assert ($timer.Elapsed.TotalSeconds -lt 10) 'Worker termination exceeded expected bound'
    } finally {
        Get-ChildItem -LiteralPath $path -File | ForEach-Object { Remove-Item -LiteralPath $_.FullName }
        Remove-Item -LiteralPath $path
    }
}
Test-Case 'All catalog controls have unique IDs and valid dependencies' {
    param($module)
    $catalog=@(Get-IoTHardeningControls)
    Assert (($catalog.Id | Select-Object -Unique).Count -eq $catalog.Count) 'Duplicate IDs'
    Assert (@($catalog | Where-Object Default).Count -eq 11) 'Default selection changed'
    foreach ($control in $catalog) {
        foreach ($dependency in $control.DependsOn) { Assert ($dependency -in $catalog.Id) 'Unknown dependency' }
    }
}
Test-Case 'Stronger account policy and log capacity are preserved' {
    param($module)
    $catalog=Get-IoTHardeningControls
    $control=$catalog | Where-Object Id -eq 'Account-Policy'
    $before=[pscustomobject]@{MinimumPasswordLength=20;LockoutBadCount=3;LockoutDuration=-1;ResetLockoutCount=30}
    Assert (Test-IoTStateEqual $before (Get-IoTDesiredState $control $before)) 'Stronger policy weakened'
    $control=$catalog | Where-Object Id -eq 'Security-Log'
    Assert ((Get-IoTDesiredState $control ([pscustomobject]@{MaximumSizeInBytes=256MB})).MaximumSizeInBytes -eq 256MB) 'Log shrunk'
    $control=$catalog | Where-Object Id -eq 'UAC-Prompt'
    foreach ($value in @(1,2)) { Assert (Test-IoTControlState $control ([pscustomobject]@{Present=$true;Kind='DWord';Value=$value})) 'Stronger UAC rejected' }
}
Test-Case 'Template blocks unreviewed dependencies and required remote access' {
    param($module)
    $profile=Read-IoTDependencyProfile (Join-Path $root 'OT-DependencyProfile.example.json')
    foreach ($id in @('SMB-Guest','SMB1-Server','Firewall','Defender','Account-Policy','AutoLogon-Off','LLMNR-Off','PS-Logging','RDP-Off','Service-Spooler','Service-WinRM')) {
        $control=Get-IoTHardeningControls | Where-Object Id -eq $id
        Assert (@(Get-IoTDependencyIssues $control $profile).Count -gt 0) "Unreviewed $id accepted"
    }
}
Test-Case 'Reviewed profile still blocks incompatible SMB and service dependencies' {
    param($module)
    $profile=Read-IoTDependencyProfile (Join-Path $root 'OT-DependencyProfile.example.json')
    $profile.ReviewedBy='Test';$profile.ReviewedAtUtc=(Get-Date).AddMinutes(-1).ToString('o');$profile.ChangeTicket='TEST'
    $profile.Dependencies.RecoveryAccessTested=$true
    $profile.Dependencies.SmbInventoryComplete=$true
    $profile.Dependencies.SmbPeers=@([pscustomobject]@{Name='legacy';RequiresGuest=$true;RequiresSmb1=$true;SupportsSigning=$false})
    $profile.Dependencies.RequiredServices=@('RemoteRegistry')
    foreach ($id in @('SMB-Guest','SMB1-Server','SMB-Signing','Service-RemoteRegistry')) {
        $control=Get-IoTHardeningControls | Where-Object Id -eq $id
        Assert (@(Get-IoTDependencyIssues $control $profile).Count -gt 0) "$id dependency bypassed"
    }
}
Test-Case 'Missing post-change snapshot blocks recovery' {
    param($module)
    Initialize-Engine $module
    $journal=New-Journal
    $journal.Entries[0].Attempted=$true
    & $module { $script:state.UAC=1 }
    $result=@(Invoke-IoTRollbackEngine (Get-IoTHardeningControls) $journal 'unused' -Execute)
    Assert ($result[0].Status -eq 'Conflict') 'Unknown post-change state restored'
    Assert ((& $module { $script:writes }) -eq 0) 'Unexpected recovery write'
}
Test-Case 'Rollback preview does not write' {
    param($module)
    Initialize-Engine $module
    $journal=New-Journal
    $journal.Entries[0].Attempted=$true;$journal.Entries[0].After=[pscustomobject]@{Value=1}
    & $module { $script:state.UAC=1 }
    $result=@(Invoke-IoTRollbackEngine (Get-IoTHardeningControls) $journal 'unused')
    Assert ($result[0].Status -eq 'WouldRestore') 'Preview failed'
    Assert ((& $module { $script:writes }) -eq 0) 'Preview wrote settings'
}
Test-Case 'Rollback preserves prerequisites of unselected changed dependents' {
    param($module)
    Initialize-Engine $module
    $journal=New-Journal
    $journal.Entries[1].Id='UAC-Prompt'
    foreach ($entry in $journal.Entries) { $entry.Attempted=$true;$entry.After=[pscustomobject]@{Value=1} }
    & $module { $script:state.UAC=1;$script:state['UAC-Prompt']=1 }
    $result=@(Invoke-IoTRollbackEngine (Get-IoTHardeningControls) $journal 'unused' -ControlId UAC -Execute)
    Assert ($result[0].Status -eq 'Conflict') 'Prerequisite restored while dependent remains changed'
}
Test-Case 'Journal failure prevents configuration writes' {
    param($module)
    Initialize-Engine $module
    & $module { function script:Save-IoTJournal { throw 'Disk failure' } }
    $failed=$false
    try { Invoke-IoTApplyEngine (Get-IoTHardeningControls) (New-Journal) 'unused' } catch { $failed=$true }
    Assert $failed 'Journal failure ignored'
    Assert ((& $module { $script:writes }) -eq 0) 'Write occurred without journal'
}
Test-Case 'Runtime verification failure stops apply' {
    param($module)
    Initialize-Engine $module
    & $module { function script:Test-IoTEffectiveControl { [pscustomobject]@{Status='Failed';Detail='Policy conflict'} } }
    $journal=New-Journal
    try { Invoke-IoTApplyEngine (Get-IoTHardeningControls) $journal 'unused' } catch {}
    Assert ($journal.Status -eq 'Failed' -and -not $journal.Entries[1].Attempted) 'Runtime failure ignored'
}
Test-Case 'Service setter rejects transitioning states before commands' {
    param($module)
    $control=Get-IoTHardeningControls | Where-Object Id -eq 'Service-Spooler'
    $state=[pscustomobject]@{StartType='Disabled';Status='Stopped';DelayedAutoStart=0}
    $current=[pscustomobject]@{StartType='Automatic';Status='StopPending';DelayedAutoStart=0}
    & $module {
        $script:called=$false
        function script:Set-Service { $script:called=$true }
        function script:Stop-Service { $script:called=$true }
    }
    $failed=$false
    try { Set-IoTControlState $control $state $current } catch { $failed=$true }
    Assert ($failed -and -not (& $module { $script:called })) 'Transitioning service modified'
}
Test-Case 'Firewall setter changes only owned fields' {
    param($module)
    & $module {
        $script:arguments=$null
        function script:Set-NetFirewallProfile { param($Profile,$PolicyStore,$Enabled,$DefaultInboundAction) $script:arguments=@{}+$PSBoundParameters }
    }
    $control=Get-IoTHardeningControls | Where-Object Id -eq 'Firewall'
    Set-IoTControlState $control @([pscustomobject]@{Name='Domain';Enabled='True';DefaultInboundAction='Block'}) @([pscustomobject]@{Name='Domain';Enabled='True';DefaultInboundAction='Allow'})
    $arguments=& $module { $script:arguments }
    Assert ($arguments.Count -eq 3 -and -not $arguments.ContainsKey('Enabled') -and $arguments.DefaultInboundAction -eq 'Block') 'Unchanged firewall fields overwritten'
}
Test-Case 'Workflow rejects stale future duplicate and failed attestations' {
    param($module)
    $profile=Read-IoTDependencyProfile (Join-Path $root 'OT-DependencyProfile.example.json')
    $boot=(Get-Date).AddHours(-1)
    foreach ($mode in @('valid','stale','future','duplicate','failed')) {
        $evidence=@(foreach ($check in $profile.WorkflowChecks) {
            [pscustomobject]@{Id=$check.Id;Passed=$true;ReviewedBy='Test';Evidence='Synthetic';ObservedAtUtc=(Get-Date).AddMinutes(-1).ToString('o')}
        })
        switch ($mode) {
            stale { $evidence[0].ObservedAtUtc=$boot.AddMinutes(-1).ToString('o') }
            future { $evidence[0].ObservedAtUtc=(Get-Date).AddHours(1).ToString('o') }
            duplicate { $evidence+= $evidence[0] }
            failed { $evidence[0].Passed=$false }
        }
        $results=@(Test-IoTWorkflow -Profile $profile -Evidence $evidence -BootTime $boot)
        $failures=@($results | Where-Object Status -ne 'Passed').Count
        Assert (($mode -eq 'valid' -and $failures -eq 0) -or ($mode -ne 'valid' -and $failures -gt 0)) "Wrong attestation outcome: $mode"
    }
}
Test-Case 'Alert planning identifies changes and absent baseline without sending alerts' {
    param($module)
    $report=[pscustomobject]@{Changes=@([pscustomobject]@{Check='FirewallProfiles';Change='Changed';Before=$null;After=[pscustomobject]@{Status='Finding'}})}
    $alerts=@(& (Join-Path $root 'Get-IoTAlertPlan.ps1') -PreviousReport $report)
    Assert (4101 -in $alerts.EventId -and 4104 -in $alerts.EventId) 'Missing change/baseline alert'
    $baseline=[pscustomobject]@{ChangeCount=1;Changes=$report.Changes}
    $alerts=@(& (Join-Path $root 'Get-IoTAlertPlan.ps1') -PreviousReport $report -BaselineReport $baseline)
    Assert (4102 -in $alerts.EventId -and 4104 -notin $alerts.EventId) 'Wrong baseline alert'
}
Test-Case 'Evidence comparison detects changes and excludes deferred checks' {
    param($module)
    $paths=@(1,2 | ForEach-Object { Join-Path ([IO.Path]::GetTempPath()) ('iot-evidence-test-'+[guid]::NewGuid().ToString('N')) })
    try {
        foreach ($path in $paths) {
            $null=New-Item -ItemType Directory -Path $path
            [pscustomobject]@{Check='FirewallProfiles';Status='Pass';Error=''} | Export-Csv -LiteralPath (Join-Path $path 'Summary.csv') -NoTypeInformation
            [pscustomobject]@{Enabled=$true} | Export-Clixml -LiteralPath (Join-Path $path 'FirewallProfiles.xml')
        }
        $scriptPath=Join-Path $root 'Compare-IoTEvidence.ps1'
        $result=& $scriptPath -CurrentRun $paths[1] -PreviousRun $paths[0]
        Assert ($result.ChangeCount -eq 0) 'Identical snapshots differ'
        [pscustomobject]@{Enabled=$false} | Export-Clixml -LiteralPath (Join-Path $paths[1] 'FirewallProfiles.xml')
        $result=& $scriptPath -CurrentRun $paths[1] -PreviousRun $paths[0]
        Assert ($result.ChangeCount -eq 1) 'Changed evidence ignored'
        [pscustomobject]@{Check='FirewallProfiles';Status='Deferred';Error=''} | Export-Csv -LiteralPath (Join-Path $paths[1] 'Summary.csv') -NoTypeInformation
        $result=& $scriptPath -CurrentRun $paths[1] -PreviousRun $paths[0]
        Assert ($result.ChangeCount -eq 0 -and 'FirewallProfiles' -in $result.DeferredChecks) 'Deferred check treated as drift'
    } finally {
        foreach ($path in $paths) {
            foreach ($name in @('Summary.csv','FirewallProfiles.xml')) {
                $file=Join-Path $path $name
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
            }
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
        }
    }
}
