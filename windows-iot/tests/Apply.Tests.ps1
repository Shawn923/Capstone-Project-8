# End-to-end orchestration with real plan files, archived scripts, and journals.
# Windows setters are replaced inside the module; no host configuration changes.
Test-Case 'All 24 controls export and apply through real setters with mocked Windows commands' {
    param($module)
    $catalog=@(Get-IoTHardeningControls)
    & $module {
        $script:catalog=@(Get-IoTHardeningControls)
        $script:states=@{}
        $script:commands=New-Object 'Collections.Generic.List[string]'
        foreach ($control in $script:catalog) {
            $state=switch ($control.Kind) {
                Registry { [pscustomobject]@{Present=$false;Kind=$null;Value=$null} }
                SmbClient { [pscustomobject]@{EnableInsecureGuestLogons=$true} }
                SmbServer { [pscustomobject]@{EnableSMB1Protocol=$true} }
                SmbSigning { [pscustomobject]@{Client=$false;Server=$false} }
                Firewall { @('Domain','Private','Public') | ForEach-Object { [pscustomobject]@{Name=$_;Enabled='False';DefaultInboundAction='Allow'} } }
                Defender { [pscustomobject]@{DisableRealtimeMonitoring=$true} }
                Guest { [pscustomobject]@{SID='S-1-5-21-1-2-3-501';Enabled=$true} }
                EventLog { [pscustomobject]@{MaximumSizeInBytes=20MB} }
                Signatures { [pscustomobject]@{Updated=(Get-Date).AddDays(-10)} }
                Service { [pscustomobject]@{StartType='Automatic';Status='Running';DelayedAutoStart=0} }
                AccountPolicy { [pscustomobject]@{MinimumPasswordLength=0;LockoutBadCount=0;LockoutDuration=30;ResetLockoutCount=30} }
                default { throw "Unhandled test kind $($control.Kind)" }
            }
            $script:states[$control.Id]=$state
        }
        function script:Read-IoTControl($Control) { return ,$script:states[$Control.Id] }
        function script:Assert-IoTMaintenanceHost { param([switch]$ForWrite) [pscustomobject]@{LastBootUpTime=(Get-Date).AddDays(-1)} }
        function script:New-IoTProtectedDirectory($Path) { [IO.Directory]::CreateDirectory($Path) | Out-Null; return $Path }
        function script:Test-IoTEffectiveControl { [pscustomobject]@{Status='Verified';Detail='Simulated runtime'} }
        function script:Test-Path { param($LiteralPath) if ($LiteralPath -like 'HKLM:*') { return $LiteralPath -eq 'HKLM:\' }; Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath }
        function script:New-Item { param($Path,$ErrorAction) if ($Path -notlike 'HKLM:*') { throw 'Unexpected New-Item target' } }
        function script:New-ItemProperty {
            param($LiteralPath,$Name,$Value,$PropertyType,[switch]$Force)
            $control=@($script:catalog | Where-Object { $_.Kind -eq 'Registry' -and $_.Target.Path -eq $LiteralPath -and $_.Target.Name -eq $Name })
            if ($control.Count -ne 1) { throw 'Unexpected registry target' }
            $script:states[$control[0].Id]=[pscustomobject]@{Present=$true;Kind=$PropertyType;Value=$Value}
            $script:commands.Add($control[0].Id)
        }
        function script:Set-SmbClientConfiguration {
            param($EnableInsecureGuestLogons,$RequireSecuritySignature,[switch]$Force)
            if ($PSBoundParameters.ContainsKey('EnableInsecureGuestLogons')) { $script:states['SMB-Guest'].EnableInsecureGuestLogons=$EnableInsecureGuestLogons;$script:commands.Add('SMB-Guest') }
            if ($PSBoundParameters.ContainsKey('RequireSecuritySignature')) { $script:states['SMB-Signing'].Client=$RequireSecuritySignature;$script:commands.Add('SMB-Signing') }
        }
        function script:Set-SmbServerConfiguration {
            param($EnableSMB1Protocol,$RequireSecuritySignature,[switch]$Force)
            if ($PSBoundParameters.ContainsKey('EnableSMB1Protocol')) { $script:states['SMB1-Server'].EnableSMB1Protocol=$EnableSMB1Protocol;$script:commands.Add('SMB1-Server') }
            if ($PSBoundParameters.ContainsKey('RequireSecuritySignature')) { $script:states['SMB-Signing'].Server=$RequireSecuritySignature;$script:commands.Add('SMB-Signing') }
        }
        function script:Set-NetFirewallProfile {
            param($Profile,$PolicyStore,$Enabled,$DefaultInboundAction)
            if ($PolicyStore -ne 'PersistentStore') { throw 'Unexpected firewall store' }
            $row=$script:states.Firewall | Where-Object Name -eq $Profile
            if ($PSBoundParameters.ContainsKey('Enabled')) { $row.Enabled=$Enabled }
            if ($PSBoundParameters.ContainsKey('DefaultInboundAction')) { $row.DefaultInboundAction=$DefaultInboundAction }
            $script:commands.Add('Firewall')
        }
        function script:Set-MpPreference { param($DisableRealtimeMonitoring) $script:states.Defender.DisableRealtimeMonitoring=$DisableRealtimeMonitoring;$script:commands.Add('Defender') }
        function script:Get-LocalUser { param($SID) [pscustomobject]@{SID=$SID} }
        function script:Disable-LocalUser { process { $script:states['Guest-Account'].Enabled=$false;$script:commands.Add('Guest-Account') } }
        function script:Update-MpSignature { $script:states['Defender-Signatures'].Updated=Get-Date;$script:commands.Add('Defender-Signatures') }
        function script:Set-Service { param($Name,$StartupType) $script:states["Service-$Name"].StartType=$StartupType;$script:commands.Add("Service-$Name") }
        function script:Stop-Service { param($Name) $script:states["Service-$Name"].Status='Stopped' }
        function script:Invoke-IoTNative {
            param($File,$Arguments)
            switch ($File) {
                wevtutil.exe {
                    if ($Arguments[0] -ne 'sl' -or $Arguments[1] -ne 'Security') { throw 'Unexpected event log command' }
                    $script:states['Security-Log'].MaximumSizeInBytes=[long]$Arguments[2].Substring(4)
                    $script:commands.Add('Security-Log')
                }
                net.exe {
                    if ($Arguments[0] -ne 'accounts') { throw 'Unexpected net command' }
                    $mapping=@{minpwlen='MinimumPasswordLength';lockoutthreshold='LockoutBadCount';lockoutduration='LockoutDuration';lockoutwindow='ResetLockoutCount'}
                    foreach ($argument in $Arguments[1..($Arguments.Count-1)]) {
                        $parts=$argument.TrimStart('/').Split(':')
                        if (-not $mapping.ContainsKey($parts[0])) { throw 'Unexpected account policy field' }
                        $value=[int]$parts[1]
                        if ($parts[0] -eq 'lockoutduration' -and $value -eq 0) { $value=-1 }
                        $script:states['Account-Policy'].($mapping[$parts[0]])=$value
                    }
                    $script:commands.Add('Account-Policy')
                }
                default { throw "Unexpected native command $File" }
            }
        }
    }
    # Keep the already mocked module loaded when running the real entry script.
    $source=(Get-Content -LiteralPath (Join-Path $root 'scripts/Harden-WindowsIoT.ps1') -Raw).Replace('Import-Module $modulePath -Force -DisableNameChecking','')
    $source=$source.Replace('$PSScriptRoot','$testRoot')
    $testRoot=Join-Path $root 'scripts'
    function Assert-IoTMaintenanceHost { param([switch]$ForWrite) & $module { Assert-IoTMaintenanceHost -ForWrite } }
    function New-IoTProtectedDirectory { param($Path) & $module { param($Target) New-IoTProtectedDirectory $Target } $Path }
    function Get-CimInstance { param($ClassName) if ($ClassName -ne 'Win32_ComputerSystem') { throw 'Unexpected CIM read' }; [pscustomobject]@{PartOfDomain=$false} }
    $tempRoot=Join-Path ([IO.Path]::GetTempPath()) ('iot-apply-test-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $tempRoot
    $planPath=Join-Path $tempRoot 'plan.json'
    $runner=[scriptblock]::Create($source)
    try {
        & $runner -ControlId $catalog.Id -ExportPlan $planPath | Out-Null
        $plan=Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
        Assert ($plan.Entries.Count -eq 24 -and @($plan.Entries | Where-Object Status -ne 'WouldChange').Count -eq 0) 'Full plan did not export cleanly'
        & $runner -Apply -MaintenanceWindow -ApprovedPlan $planPath -OutputRoot $tempRoot -WhatIf | Out-Null
        Assert ((& $module { $script:commands.Count }) -eq 0) 'WhatIf changed configuration'
        & $runner -Apply -MaintenanceWindow -ApprovedPlan $planPath -OutputRoot $tempRoot | Out-Null
        $runs=@(Get-ChildItem -LiteralPath $tempRoot -Directory)
        Assert ($runs.Count -eq 1) 'Unexpected run count'
        $journal=Import-Clixml -LiteralPath (Join-Path $runs[0].FullName 'journal.xml')
        Assert ($journal.Status -eq 'AppliedPendingRebootValidation') 'Apply did not finish'
        Assert (@($journal.Entries | Where-Object Status -ne 'Applied').Count -eq 0) 'Not every selected control was applied'
        $executed=@(& $module { $script:commands | Select-Object -Unique })
        foreach ($id in $catalog.Id) { Assert ($id -in $executed) "Setter not exercised: $id" }
        foreach ($name in @('approved-plan.json','dependency-profile.json','Hardening.Core.psm1','Restore-IoTHardening.ps1','Test-IoTHardening.ps1')) {
            Assert (Test-Path -LiteralPath (Join-Path $runs[0].FullName $name)) "Missing recovery artifact $name"
        }
        Assert ((Get-FileHash -LiteralPath (Join-Path $runs[0].FullName 'dependency-profile.json')).Hash -eq $journal.ProfileHash) 'Profile evidence hash mismatch'
        $failed=$false
        try { & $runner -Apply -MaintenanceWindow -ApprovedPlan $planPath -OutputRoot $tempRoot | Out-Null } catch { $failed=$true }
        Assert $failed 'Stale plan accepted after state changed'
    } finally {
        # Delete only known test files and empty directories, never recurse.
        foreach ($directory in @(Get-ChildItem -LiteralPath $tempRoot -Directory)) {
            Get-ChildItem -LiteralPath $directory.FullName -File | ForEach-Object { Remove-Item -LiteralPath $_.FullName }
            Remove-Item -LiteralPath $directory.FullName
        }
        Get-ChildItem -LiteralPath $tempRoot -File | ForEach-Object { Remove-Item -LiteralPath $_.FullName }
        Remove-Item -LiteralPath $tempRoot
    }
}
