# Loaded by Run-Tests.ps1. Never invoke live configuration setters.
Test-Case 'Organized checkout and flat deployment resolve their required files' {
    param($module)
    $scripts=Join-Path $root 'scripts'
    $checks=@(& (Join-Path $scripts 'Verify-WindowsIoT.ps1') -Profile Maintenance -ListChecks)
    Assert ($checks.Count -eq 28 -and @($checks | Where-Object { -not $_.Selected }).Count -eq 0) 'Checkout full scan inventory failed'
    $controls=@(& (Join-Path $scripts 'Harden-WindowsIoT.ps1') -ListControls)
    Assert ($controls.Count -eq 24) 'Checkout module resolution failed'
    $flat=Join-Path ([IO.Path]::GetTempPath()) ('iot-layout-test-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $flat
    try {
        Get-ChildItem -LiteralPath $scripts -Filter '*.ps1' | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $flat }
        Copy-Item -LiteralPath (Join-Path $root 'modules/Hardening.Core.psm1') -Destination $flat
        Copy-Item -LiteralPath (Join-Path $root 'templates/Findings.csv') -Destination $flat
        $checks=@(& (Join-Path $flat 'Verify-WindowsIoT.ps1') -ListChecks)
        Assert ($checks.Count -eq 28 -and @($checks | Where-Object Selected).Count -eq 6) 'Flat deployment inventory failed'
        $controls=@(& (Join-Path $flat 'Harden-WindowsIoT.ps1') -ListControls)
        Assert ($controls.Count -eq 24) 'Archived adjacent module resolution failed'
    } finally {
        Remove-Module Hardening.Core -ErrorAction SilentlyContinue
        Get-ChildItem -LiteralPath $flat -File | ForEach-Object { Remove-Item -LiteralPath $_.FullName }
        Remove-Item -LiteralPath $flat
    }
}
Test-Case 'Firewall verification survives worker serialization and detects actual findings' {
    param($module)
    if (-not ('IoTTestFirewallEnabled' -as [type])) {
        Add-Type 'public enum IoTTestFirewallEnabled { False=0, True=1 } public enum IoTTestFirewallAction { NotConfigured=0, Allow=2, Block=4 }'
    }
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Verify-WindowsIoT.ps1'),[ref]$tokens,[ref]$errors)
    $check=$ast.Find({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Add-Check' -and $node.CommandElements[1].Value -eq 'FirewallProfiles'},$true)
    $blocks=@($check.CommandElements | Where-Object {$_ -is [Management.Automation.Language.ScriptBlockExpressionAst]})
    $collect=[scriptblock]::Create($blocks[0].ScriptBlock.Extent.Text.Trim().TrimStart('{').TrimEnd('}'))
    $evaluate=[scriptblock]::Create($blocks[1].ScriptBlock.Extent.Text.Trim().TrimStart('{').TrimEnd('}'))
    $script:firewallEnabled=[IoTTestFirewallEnabled]::True
    $script:firewallAction=[IoTTestFirewallAction]::Block
    function Get-NetFirewallProfile {
        param($PolicyStore)
        foreach ($name in @('Domain','Private','Public')) {
            [pscustomobject]@{Name=$name;Enabled=$script:firewallEnabled;DefaultInboundAction=$script:firewallAction;DefaultOutboundAction=[IoTTestFirewallAction]::Allow}
        }
    }
    foreach ($mode in @('good','disabled','allow','unset')) {
        $script:firewallEnabled=if ($mode -eq 'disabled') {[IoTTestFirewallEnabled]::False} else {[IoTTestFirewallEnabled]::True}
        $script:firewallAction=switch ($mode) { allow {[IoTTestFirewallAction]::Allow} unset {[IoTTestFirewallAction]::NotConfigured} default {[IoTTestFirewallAction]::Block} }
        $collected=@(& $collect)
        $worker=[Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize([pscustomobject]@{Data=$collected},12))
        $expected=if ($mode -eq 'good') {'Pass'} elseif ($mode -eq 'unset') {'Unknown'} else {'Vulnerable'}
        Assert ((& $evaluate $worker.Data) -eq $expected) "Wrong serialized firewall result: $mode"
    }
    Assert ((& $evaluate @()) -eq 'Unknown') 'Empty firewall data accepted'
}
Test-Case 'Registry setter creates missing parents before the logging key' {
    param($module)
    & $module {
        $script:keys=@{'HKLM:\SOFTWARE\Policies\Microsoft\Windows'=$true}
        $script:createdKeys=New-Object 'Collections.Generic.List[string]'
        function script:Test-Path { param($LiteralPath) $script:keys.ContainsKey($LiteralPath) }
        function script:New-Item {
            param($Path,$ErrorAction)
            if (-not $script:keys.ContainsKey((Split-Path -Parent $Path))) { throw 'Parent does not exist' }
            if ($script:keys.ContainsKey($Path)) { throw 'Existing key would be replaced' }
            $script:keys[$Path]=$true;$script:createdKeys.Add($Path)
        }
        function script:New-ItemProperty {
            param($LiteralPath,$Name,$Value,$PropertyType,[switch]$Force)
            if (-not $script:keys.ContainsKey($LiteralPath)) { throw 'Target key does not exist' }
        }
    }
    $control=Get-IoTHardeningControls | Where-Object Id -eq 'PS-Logging'
    Set-IoTControlState $control ([pscustomobject]$control.Desired) $null
    $created=@(& $module {$script:createdKeys.ToArray()})
    Assert ($created.Count -eq 2 -and $created[0] -like '*\PowerShell' -and $created[1] -like '*\ScriptBlockLogging') 'Incorrect registry parent creation order'
}
Test-Case 'Registry setter preserves existing keys and creates missing keys without Force' {
    param($module)
    & $module {
        $script:keyExists=$true;$script:created=0;$script:values=0
        function script:Test-Path { param($LiteralPath) return $script:keyExists -or $LiteralPath -eq 'HKLM:\SYSTEM\CurrentControlSet\Control' }
        function script:New-Item {
            param($Path,$ErrorAction,[switch]$Force)
            if ($Force -or $script:keyExists) { throw 'Attempt to replace registry key' }
            $script:created++
        }
        function script:New-ItemProperty {
            param($LiteralPath,$Name,$Value,$PropertyType,[switch]$Force)
            if ($Name -ne 'fDenyTSConnections' -or $Value -ne 1 -or $PropertyType -ne 'DWord') { throw 'Unexpected registry value' }
            $script:values++
        }
    }
    $control=Get-IoTHardeningControls | Where-Object Id -eq 'RDP-Off'
    Set-IoTControlState $control ([pscustomobject]$control.Desired) $null
    Assert ((& $module { $script:created }) -eq 0) 'Existing key recreated'
    & $module { $script:keyExists=$false }
    Set-IoTControlState $control ([pscustomobject]$control.Desired) $null
    Assert ((& $module { $script:created }) -eq 1 -and (& $module { $script:values }) -eq 2) 'Missing key or named value not created'
}
Test-Case 'Apply persists absent and supplied profiles for hashing and validation' {
    param($module)
    $tokens=$null; $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Harden-WindowsIoT.ps1'),[ref]$tokens,[ref]$errors)
    $assignment=$ast.Find({param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$profileJson'},$true)
    $writer=$ast.Find({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Set-Content' -and $node.Extent.Text -like '*dependency-profile.json*'},$true)
    Assert ($null -ne $assignment -and $null -ne $writer) 'Profile persistence statements missing'
    $runDirectory=Join-Path ([IO.Path]::GetTempPath()) ('iot-profile-test-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $runDirectory
    $path=Join-Path $runDirectory 'dependency-profile.json'
    try {
        foreach ($profile in @($null,[pscustomobject]@{SchemaVersion=1;Name='Synthetic'})) {
            & ([scriptblock]::Create($assignment.Extent.Text+"`n"+$writer.Extent.Text))
            Assert (Test-Path -LiteralPath $path -PathType Leaf) 'No profile file created'
            $hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            Assert ($hash.Length -eq 64) 'Profile cannot be hashed'
            $saved=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            Assert (Test-IoTStateEqual $saved $profile) 'Profile did not round trip'
            Remove-Item -LiteralPath $path
        }
    } finally {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
        Remove-Item -LiteralPath $runDirectory
    }
}
Test-Case 'Recovery directory creation accepts hidden parents such as ProgramData' {
    param($module)
    $parent=Join-Path ([IO.Path]::GetTempPath()) ('iot-hidden-test-'+[guid]::NewGuid().ToString('N'))
    $child=Join-Path $parent 'run'
    $null=New-Item -ItemType Directory -Path $parent
    try {
        [IO.File]::SetAttributes($parent,[IO.FileAttributes]::Directory -bor [IO.FileAttributes]::Hidden)
        & $module {
            $script:aclAttempted=$false
            function script:Set-Acl { param($LiteralPath,$AclObject) $script:aclAttempted=$true }
        }
        $created=New-IoTProtectedDirectory $child
        Assert ($created -eq $child -and (Test-Path -LiteralPath $child)) 'Hidden parent prevented run creation'
        Assert (& $module { $script:aclAttempted }) 'ACL setup skipped'
    } finally {
        if (Test-Path -LiteralPath $child) { Remove-Item -LiteralPath $child }
        [IO.File]::SetAttributes($parent,[IO.FileAttributes]::Directory)
        Remove-Item -LiteralPath $parent
    }
}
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
Test-Case 'Account policy reader falls back for omitted values and fails closed if both readers fail' {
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
    & $module {
        function script:Read-IoTNativeAccountPolicy { ConvertFrom-IoTNativeAccountPolicy -MinimumLength 14 -Threshold 0 -DurationSeconds 1800 -WindowSeconds 1800 }
    }
    $state=Read-IoTControl $control
    Assert ($state.LockoutDuration -eq 30 -and $state.ResetLockoutCount -eq 30 -and $state.LockoutBadCount -eq 0) 'Fallback did not preserve native policy'
    & $module { function script:Read-IoTNativeAccountPolicy { throw 'Access denied' } }
    $message=''
    try { Read-IoTControl $control | Out-Null } catch { $message=$_.Exception.Message }
    Assert ($message -like '*LockoutDuration*' -and $message -like '*No value was assumed*') 'Missing policy value was guessed'
}
Test-Case 'Native policy conversion preserves indefinite lockout and rejects lossy durations' {
    param($module)
    $state=ConvertFrom-IoTNativeAccountPolicy 14 10 ([uint32]::MaxValue) 900
    Assert ($state.LockoutDuration -eq -1 -and $state.ResetLockoutCount -eq 15) 'Indefinite duration lost'
    foreach ($seconds in @(0,61)) {
        $failed=$false
        try { ConvertFrom-IoTNativeAccountPolicy 14 0 $seconds 900 | Out-Null } catch { $failed=$true }
        Assert $failed 'Unrestorable duration accepted'
    }
}
Test-Case 'Apply entry point rejects missing approval and mixed preflight mode' {
    param($module)
    $scriptPath=Join-Path $root 'scripts/Harden-WindowsIoT.ps1'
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
    $source=$source.Replace('$selectionPath=Join-Path $menuRoot ''config/selected-controls.json''','$selectionPath=$selectionTestPath')
    $planTestPath=Join-Path ([IO.Path]::GetTempPath()) ('iot-plan-test-'+[guid]::NewGuid().ToString('N')+'.json')
    $source=$source.Replace("(Join-Path `$menuRoot 'config/reviewed-plan.json')",'$planTestPath')
    $script:routes=New-Object 'Collections.Generic.List[object]'
    $script:answers=New-Object 'Collections.Generic.Queue[string]'
    $fixture=Join-Path $root 'templates/OT-DependencyProfile.example.json'
    $output=Join-Path ([IO.Path]::GetTempPath()) ('iot-menu-test-'+[guid]::NewGuid().ToString('N')+'.html')
    foreach ($answer in @('invalid','2','0','3','','2','invalid','2','1','0','1','','2','2','N','R','999','5,7','R','','2','3',$fixture,'y','2','5',(Join-Path $root 'scripts'),'','RESTORE','MAINTENANCE','2','4',(Join-Path $root 'scripts'),'','MAINTENANCE','3','1','','2','1','R','3','2','1',$fixture,$output,'2','3','','R','1','2','0')) { $script:answers.Enqueue($answer) }
    function Read-Host { param($Prompt) if (-not $script:answers.Count) { throw 'Unexpected prompt' }; $script:answers.Dequeue() }
    function Write-Host { param($Object,$ForegroundColor) if ($ForegroundColor -eq 'Red') { [Console]::WriteLine([string]$Object) } }
    try {
        & ([scriptblock]::Create($source))
        $savedSelection=Get-Content -LiteralPath $selectionTestPath -Raw | ConvertFrom-Json
        Assert (($savedSelection.ControlIds -join ',') -eq 'UAC,WDigest') 'Selection did not persist across reopening'
    } finally { if (Test-Path -LiteralPath $selectionTestPath) { Remove-Item -LiteralPath $selectionTestPath } }
    Assert ($script:routes.Count -eq 10 -and $script:answers.Count -eq 0) 'Missing menu route'
    Assert ($script:routes[8].Arguments.ExportPlan -eq $planTestPath -and -not $script:routes[8].Arguments.ContainsKey('Apply')) 'Missing plan was not exported for review only'
    Assert ($script:routes[0].Arguments.Profile -eq 'ActiveOT') 'Wrong monitoring profile'
    Assert ($script:routes[9].Arguments.Profile -eq 'Maintenance') 'Full scan did not select all checks'
    Assert ($script:routes[1].Arguments.ControlId.Count -eq 2 -and -not $script:routes[1].Arguments.ContainsKey('Apply')) 'Preview routed to apply'
    Assert ($script:routes[1].Arguments.ExportPlan -eq $planTestPath) 'Enter did not select the default export path'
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
        $worker=Join-Path $root 'scripts/Invoke-BoundedIoTCheck.ps1'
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
    $profile=Read-IoTDependencyProfile (Join-Path $root 'templates/OT-DependencyProfile.example.json')
    foreach ($id in @('SMB-Guest','SMB1-Server','Firewall','Defender','Account-Policy','AutoLogon-Off','LLMNR-Off','PS-Logging','RDP-Off','Service-Spooler','Service-WinRM')) {
        $control=Get-IoTHardeningControls | Where-Object Id -eq $id
        Assert (@(Get-IoTDependencyIssues $control $profile).Count -gt 0) "Unreviewed $id accepted"
    }
}
Test-Case 'Reviewed profile still blocks incompatible SMB and service dependencies' {
    param($module)
    $profile=Read-IoTDependencyProfile (Join-Path $root 'templates/OT-DependencyProfile.example.json')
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
    $profile=Read-IoTDependencyProfile (Join-Path $root 'templates/OT-DependencyProfile.example.json')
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
    $alerts=@(& (Join-Path $root 'scripts/Get-IoTAlertPlan.ps1') -PreviousReport $report)
    Assert (4101 -in $alerts.EventId -and 4104 -in $alerts.EventId) 'Missing change/baseline alert'
    $baseline=[pscustomobject]@{ChangeCount=1;Changes=$report.Changes}
    $alerts=@(& (Join-Path $root 'scripts/Get-IoTAlertPlan.ps1') -PreviousReport $report -BaselineReport $baseline)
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
        $scriptPath=Join-Path $root 'scripts/Compare-IoTEvidence.ps1'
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
Test-Case 'Disconnected patch check keeps installed evidence and searches offline only' {
    param($module)
    . (Join-Path $root 'scripts/Verify-WindowsIoT.ps1') -ListChecks -OutputRoot $root -FindingsPath (Join-Path $root 'templates/Findings.csv') | Out-Null
    $hotfix = $checks | Where-Object Name -eq Hotfixes
    function Get-HotFix { [pscustomobject]@{ HotFixID='KB-test'; Description='Fixture'; InstalledOn=(Get-Date) } }
    $searcherFixture = [pscustomobject]@{ Online=$true }
    $searcherFixture | Add-Member ScriptMethod Search {
        param($criteria)
        if ($this.Online) { throw 'Unexpected online search' }
        throw 'Local catalog unavailable'
    }
    function New-Object {
        param($ComObject)
        $sessionFixture = [pscustomobject]@{ Searcher=$searcherFixture }
        $sessionFixture | Add-Member ScriptMethod CreateUpdateSearcher { $this.Searcher }
        $sessionFixture
    }
    $records = @(& $hotfix.Command)
    Assert ($records[0].HotFixID -eq 'KB-test') 'Lost installed patch inventory'
    Assert ($records[1].OfflineCatalogError -like '*Local catalog unavailable*') 'Expected offline lookup failure'
    Assert ((& $hotfix.Evaluate $records) -eq 'Unknown') 'Unavailable catalog produced a patch verdict'
}
Test-Case 'Registry summary distinguishes informational policies, weaknesses, and missing evidence' {
    param($module)
    . (Join-Path $root 'scripts/Verify-WindowsIoT.ps1') -ListChecks -OutputRoot $root -FindingsPath (Join-Path $root 'templates/Findings.csv') | Out-Null
    $check = $checks | Where-Object Name -eq RegistryPolicies
    function Read-RegistryValue { return $null }
    function Get-Item {
        $item = [pscustomobject]@{ Name='Test Winlogon' }
        $item | Add-Member ScriptMethod GetValueNames { @() }
        $item
    }
    $collected = @(& $check.Command)
    $usb = $collected | Where-Object Policy -eq 'USB storage'
    Assert ($usb.Status -eq 'Informational') 'USB storage without a site policy was graded'
    Assert ((& $check.Evaluate $collected) -eq 'Unknown') 'Missing registry values passed'
    foreach ($status in @('Pass','Unknown','Vulnerable')) {
        $rows = @($usb, [pscustomobject]@{ Status=$status })
        Assert ((& $check.Evaluate $rows) -eq $status) "Wrong registry summary for $status"
    }
    Assert ((& $check.Evaluate @($usb)) -eq 'Unknown') 'Inventory alone passed'
}
