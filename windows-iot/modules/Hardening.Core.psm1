Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-IoTStableValue {
    param($Value)
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]) { return $Value }
    if ($Value -is [Collections.IDictionary]) {
        $ordered = [ordered]@{}
        foreach ($key in ($Value.Keys | Sort-Object)) { $ordered[$key] = ConvertTo-IoTStableValue $Value[$key] }
        return $ordered
    }
    if ($Value -is [Collections.IEnumerable]) { return ,@($Value | ForEach-Object { ConvertTo-IoTStableValue $_ }) }
    $ordered = [ordered]@{}
    foreach ($property in ($Value.PSObject.Properties | Sort-Object Name)) { $ordered[$property.Name] = ConvertTo-IoTStableValue $property.Value }
    return $ordered
}

function Test-IoTStateEqual {
    param($Left,$Right)
    (ConvertTo-Json -InputObject (ConvertTo-IoTStableValue $Left) -Depth 30 -Compress) -ceq
        (ConvertTo-Json -InputObject (ConvertTo-IoTStableValue $Right) -Depth 30 -Compress)
}

function Get-IoTField {
    param($Object,[string]$Name)
    if ($Object -is [Collections.IDictionary]) { return ,$Object[$Name] }
    if ($null -eq $Object -or -not $Object.PSObject.Properties[$Name]) { throw "Missing field: $Name" }
    return ,$Object.$Name
}

function Invoke-IoTNative {
    param([string]$File,[string[]]$Arguments)
    $output = & $File @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$File failed ($LASTEXITCODE): $output" }
    $output
}

function Get-IoTHardeningControls {
    param([int]$MinimumPasswordLength=14,[int]$LockoutThreshold=10)
    $catalog = New-Object 'System.Collections.Generic.List[object]'
    function Add-Definition {
        param($Id,$Kind,$Target,$Desired,[bool]$Default=$false,[string[]]$DependsOn=@(),[string]$Rollback='Automatic')
        $catalog.Add([pscustomobject]@{ Id=$Id; Kind=$Kind; Target=$Target; Desired=$Desired; Default=$Default; DependsOn=$DependsOn; Rollback=$Rollback; Critical=$true })
    }
    function Add-Registry {
        param($Id,$Path,$Name,$Value,[bool]$Default=$false,[string[]]$DependsOn=@(),[string]$Type='DWord')
        Add-Definition $Id Registry @{Path=$Path;Name=$Name} @{Present=$true;Kind=$Type;Value=$Value} $Default $DependsOn
    }
    Add-Definition SMB-Guest SmbClient EnableInsecureGuestLogons @{EnableInsecureGuestLogons=$false} $true
    Add-Definition SMB1-Server SmbServer EnableSMB1Protocol @{EnableSMB1Protocol=$false} $true
    Add-Definition Firewall Firewall $null @{Enabled='True';DefaultInboundAction='Block'} $true
    Add-Definition Defender Defender $null @{DisableRealtimeMonitoring=$false} $true
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Add-Registry UAC $system EnableLUA 1 $true
    Add-Registry UAC-Prompt $system ConsentPromptBehaviorAdmin 5 $true @('UAC')
    Add-Registry WDigest 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential 0 $true
    Add-Registry RDP-NLA 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 1 $true
    Add-Registry AutoRun 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun 255 $true
    Add-Definition Guest-Account Guest $null @{Enabled=$false} $true
    Add-Definition Security-Log EventLog Security @{MinimumBytes=134217728} $true @() 'Manual: reducing log capacity can discard retained events.'
    Add-Definition SMB-Signing SmbSigning $null @{Client=$true;Server=$true} $false @('SMB-Guest')
    Add-Definition Account-Policy AccountPolicy $null @{MinimumPasswordLength=$MinimumPasswordLength;LockoutBadCount=$LockoutThreshold;LockoutDuration=15;ResetLockoutCount=15}
    Add-Registry RDP-Off 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 1
    Add-Registry RA-Off 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' fAllowToGetHelp 0
    Add-Registry RA-Policy 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' fAllowToGetHelp 0
    Add-Registry RA-Unsolicited 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' fAllowUnsolicited 0
    Add-Registry AutoLogon-Off 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoAdminLogon '0' $false @() String
    Add-Registry LLMNR-Off 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast 0
    Add-Registry PS-Logging 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging 1
    Add-Definition Defender-Signatures Signatures $null @{MaximumAgeDays=2} $false @() 'Unavailable: signature updates are not reverted by this tool.'
    foreach ($name in @('Spooler','RemoteRegistry','WinRM')) {
        Add-Definition "Service-$name" Service $name @{StartType='Disabled';Status='Stopped'}
    }
    $catalog.ToArray()
}

function Read-IoTNativeAccountPolicy {
    # Local SAM query only. No account policy is modified by this API.
    if (-not ('IoTHardening.AccountPolicyReader' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace IoTHardening {
    public static class AccountPolicyReader {
        [DllImport("netapi32.dll", CharSet=CharSet.Unicode)]
        private static extern uint NetUserModalsGet(string server, uint level, out IntPtr buffer);
        [DllImport("netapi32.dll")]
        private static extern uint NetApiBufferFree(IntPtr buffer);
        public static uint[] Read(uint level) {
            if (level != 0 && level != 3) throw new ArgumentOutOfRangeException("level");
            IntPtr buffer = IntPtr.Zero;
            try {
                uint status = NetUserModalsGet(null, level, out buffer);
                if (status != 0) throw new Win32Exception((int)status);
                if (buffer == IntPtr.Zero) throw new InvalidOperationException("Empty account policy buffer.");
                uint[] values = new uint[level == 0 ? 5 : 3];
                for (int i = 0; i < values.Length; i++)
                    values[i] = unchecked((uint)Marshal.ReadInt32(buffer, i * 4));
                return values;
            } finally { if (buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
        }
    }
}
'@
    }
    $password=[IoTHardening.AccountPolicyReader]::Read(0)
    $lockout=[IoTHardening.AccountPolicyReader]::Read(3)
    ConvertFrom-IoTNativeAccountPolicy -MinimumLength $password[0] -Threshold $lockout[2] -DurationSeconds $lockout[0] -WindowSeconds $lockout[1]
}

function ConvertFrom-IoTNativeAccountPolicy {
    param([uint32]$MinimumLength,[uint32]$Threshold,[uint32]$DurationSeconds,[uint32]$WindowSeconds)
    # net accounts restores whole minutes. Refuse lossy snapshots.
    if (($DurationSeconds -ne [uint32]::MaxValue -and ($DurationSeconds -eq 0 -or $DurationSeconds % 60 -ne 0)) -or $WindowSeconds % 60 -ne 0) {
        throw 'Native account-policy times cannot be restored exactly with net accounts; no values were rounded or assumed.'
    }
    [pscustomobject]@{
        MinimumPasswordLength=[int]$MinimumLength
        LockoutBadCount=[int]$Threshold
        LockoutDuration=$(if ($DurationSeconds -eq [uint32]::MaxValue) { -1 } else { [int]($DurationSeconds/60) })
        ResetLockoutCount=[int]($WindowSeconds/60)
    }
}

function Read-IoTControl {
    param($Control)
    switch ($Control.Kind) {
        Registry {
            $target = $Control.Target
            $present = (Test-Path -LiteralPath $target.Path) -and ((Get-Item -LiteralPath $target.Path).GetValueNames() -contains $target.Name)
            return [pscustomobject]@{ Present=$present; Kind=$(if ($present) { (Get-Item -LiteralPath $target.Path).GetValueKind($target.Name).ToString() } else { $null }); Value=$(if ($present) { (Get-Item -LiteralPath $target.Path).GetValue($target.Name) } else { $null }) }
        }
        SmbClient { return [pscustomobject]@{ EnableInsecureGuestLogons=(Get-SmbClientConfiguration).EnableInsecureGuestLogons } }
        SmbServer { return [pscustomobject]@{ EnableSMB1Protocol=(Get-SmbServerConfiguration).EnableSMB1Protocol } }
        SmbSigning { return [pscustomobject]@{ Client=(Get-SmbClientConfiguration).RequireSecuritySignature; Server=(Get-SmbServerConfiguration).RequireSecuritySignature } }
        Firewall { return @(Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Name=$_.Name;Enabled=$_.Enabled.ToString();DefaultInboundAction=$_.DefaultInboundAction.ToString() } }) }
        Defender { return [pscustomobject]@{ DisableRealtimeMonitoring=(Get-MpPreference).DisableRealtimeMonitoring } }
        Guest {
            $guest = @(Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' })
            if ($guest.Count -ne 1) { throw 'Built-in Guest account could not be identified.' }
            return [pscustomobject]@{ SID=$guest[0].SID.Value;Enabled=$guest[0].Enabled }
        }
        EventLog { return [pscustomobject]@{ MaximumSizeInBytes=(Get-WinEvent -ListLog Security).MaximumSizeInBytes } }
        Signatures {
            $status = Get-MpComputerStatus
            return [pscustomobject]@{ Version=$status.AntivirusSignatureVersion; Updated=$status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') }
        }
        Service {
            $service = Get-Service -Name $Control.Target
            $key = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($Control.Target)"
            return [pscustomobject]@{ StartType=$service.StartType.ToString();Status=$service.Status.ToString();DelayedAutoStart=$key.GetValue('DelayedAutoStart',$null) }
        }
        AccountPolicy {
            $file = Join-Path $env:TEMP ('iot-policy-' + [guid]::NewGuid().ToString('N') + '.inf')
            try {
                Invoke-IoTNative secedit.exe @('/export','/cfg',$file,'/areas','SECURITYPOLICY','/quiet') | Out-Null
                $content = Get-Content -LiteralPath $file -Raw
                $state = [ordered]@{}
                foreach ($name in @('MinimumPasswordLength','LockoutBadCount','LockoutDuration','ResetLockoutCount')) {
                    $match = [regex]::Match($content,"(?im)^[\t ]*$name[\t ]*=[\t ]*(-?\d+)[\t ]*\r?$")
                    if (-not $match.Success) { throw "The Windows policy export did not provide a readable $name value. Account-policy changes are blocked because a complete rollback snapshot is unavailable. Deselect Account-Policy to check other controls, or review the local account policy during maintenance. No value was assumed." }
                    $state[$name] = [int]$match.Groups[1].Value
                }
                return [pscustomobject]$state
            } catch {
                $exportError=$_.Exception.Message
                try { return Read-IoTNativeAccountPolicy }
                catch { throw "Account policy could not be read for safe recovery. Export: $exportError Native API: $($_.Exception.Message)" }
            } finally { if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file } }
        }
        default { throw "Unsupported control kind $($Control.Kind)" }
    }
}

function Test-IoTControlState {
    param($Control,$State)
    if ($null -eq $State) { return $false }
    if ($Control.Id -eq 'UAC-Prompt' -and $State.Present -and $State.Kind -eq 'DWord' -and $State.Value -in @(1,2)) { return $true }
    switch ($Control.Kind) {
        AccountPolicy { return $State.MinimumPasswordLength -ge $Control.Desired.MinimumPasswordLength -and $State.LockoutBadCount -ge 1 -and $State.LockoutBadCount -le $Control.Desired.LockoutBadCount -and ($State.LockoutDuration -eq -1 -or $State.LockoutDuration -ge 15) -and $State.ResetLockoutCount -ge 15 }
        Firewall { return @($State).Count -eq 3 -and @($State | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' }).Count -eq 0 }
        EventLog { return $State.MaximumSizeInBytes -ge $Control.Desired.MinimumBytes }
        Signatures { return [datetime]$State.Updated -ge (Get-Date).AddDays(-$Control.Desired.MaximumAgeDays) }
        default {
            foreach ($name in $Control.Desired.Keys) {
                if (-not (Test-IoTStateEqual (Get-IoTField $State $name) $Control.Desired[$name])) { return $false }
            }
            return $true
        }
    }
}

function Get-IoTDesiredState {
    param($Control,$Before)
    switch ($Control.Kind) {
        AccountPolicy {
            $reset = [Math]::Max(15,$Before.ResetLockoutCount)
            return [pscustomobject]@{
                MinimumPasswordLength=[Math]::Max($Before.MinimumPasswordLength,$Control.Desired.MinimumPasswordLength)
                LockoutBadCount=$(if ($Before.LockoutBadCount -gt 0) { [Math]::Min($Before.LockoutBadCount,$Control.Desired.LockoutBadCount) } else { $Control.Desired.LockoutBadCount })
                LockoutDuration=$(if ($Before.LockoutDuration -eq -1) { -1 } else { [Math]::Max($reset,$Before.LockoutDuration) })
                ResetLockoutCount=$reset
            }
        }
        Firewall { return @($Before | ForEach-Object { [pscustomobject]@{Name=$_.Name;Enabled='True';DefaultInboundAction='Block'} }) }
        EventLog { return [pscustomobject]@{MaximumSizeInBytes=[Math]::Max(134217728,$Before.MaximumSizeInBytes)} }
        Service { return [pscustomobject]@{StartType='Disabled';Status='Stopped';DelayedAutoStart=$Before.DelayedAutoStart} }
        Guest { return [pscustomobject]@{ SID=$Before.SID;Enabled=$false } }
        default { return [pscustomobject]$Control.Desired }
    }
}

function Set-IoTControlState {
    param($Control,$State,$Current)
    switch ($Control.Kind) {
        Registry {
            if ($State.Present) {
                # Never recreate an existing registry key: -Force can replace
                # the key and disturb values/subkeys that this control does not own.
                if (-not (Test-Path -LiteralPath $Control.Target.Path)) {
                    $missing=New-Object 'Collections.Generic.List[string]'
                    $keyPath=$Control.Target.Path
                    while (-not (Test-Path -LiteralPath $keyPath)) {
                        $missing.Add($keyPath)
                        $parent=Split-Path -Parent $keyPath
                        if (-not $parent -or $parent -eq $keyPath) { throw 'Registry path has no accessible existing root.' }
                        $keyPath=$parent
                    }
                    for ($index=$missing.Count-1; $index -ge 0; $index--) {
                        # If another writer creates this key, fail rather than replace it.
                        New-Item -Path $missing[$index] -ErrorAction Stop | Out-Null
                    }
                }
                New-ItemProperty -LiteralPath $Control.Target.Path -Name $Control.Target.Name -Value $State.Value -PropertyType $State.Kind -Force | Out-Null
            } elseif ((Get-Item -LiteralPath $Control.Target.Path).GetValueNames() -contains $Control.Target.Name) {
                Remove-ItemProperty -LiteralPath $Control.Target.Path -Name $Control.Target.Name
            }
        }
        SmbClient { Set-SmbClientConfiguration -EnableInsecureGuestLogons $State.EnableInsecureGuestLogons -Force }
        SmbServer { Set-SmbServerConfiguration -EnableSMB1Protocol $State.EnableSMB1Protocol -Force }
        SmbSigning {
            if ($State.Client -ne $Current.Client) { Set-SmbClientConfiguration -RequireSecuritySignature $State.Client -Force }
            if ($State.Server -ne $Current.Server) { Set-SmbServerConfiguration -RequireSecuritySignature $State.Server -Force }
        }
        Firewall {
            foreach ($profile in $State) {
                $existing = @($Current | Where-Object Name -eq $profile.Name)
                if ($existing.Count -ne 1) { throw 'Firewall profile inventory changed.' }
                $arguments = @{Profile=$profile.Name;PolicyStore='PersistentStore'}
                if ($existing[0].Enabled -ne $profile.Enabled) { $arguments.Enabled = $profile.Enabled }
                if ($existing[0].DefaultInboundAction -ne $profile.DefaultInboundAction) { $arguments.DefaultInboundAction = $profile.DefaultInboundAction }
                if ($arguments.Count -gt 2) { Set-NetFirewallProfile @arguments }
            }
        }
        Defender { Set-MpPreference -DisableRealtimeMonitoring $State.DisableRealtimeMonitoring }
        Guest {
            $account = Get-LocalUser -SID $State.SID
            if ($State.Enabled) { $account | Enable-LocalUser } else { $account | Disable-LocalUser }
        }
        EventLog { Invoke-IoTNative wevtutil.exe @('sl','Security',"/ms:$($State.MaximumSizeInBytes)") | Out-Null }
        Signatures { Update-MpSignature }
        Service {
            if ($State.Status -notin @('Running','Stopped')) { throw 'Only running/stopped service states can be restored automatically.' }
            if ($Current.Status -notin @('Running','Stopped')) { throw 'Service is paused or transitioning; wait for a stable state before changing it.' }
            if ($State.StartType -ne $Current.StartType) { Set-Service -Name $Control.Target -StartupType $State.StartType }
            if ($State.DelayedAutoStart -ne $Current.DelayedAutoStart) {
                $path = "HKLM:\SYSTEM\CurrentControlSet\Services\$($Control.Target)"
                if ($null -eq $State.DelayedAutoStart) { Remove-ItemProperty -LiteralPath $path -Name DelayedAutoStart }
                else { New-ItemProperty -LiteralPath $path -Name DelayedAutoStart -Value $State.DelayedAutoStart -PropertyType DWord -Force | Out-Null }
            }
            if ($State.Status -ne $Current.Status) {
                if ($State.Status -eq 'Running') { Start-Service -Name $Control.Target }
                elseif ($State.Status -eq 'Stopped') { Stop-Service -Name $Control.Target }
                else { throw 'Only running/stopped service states can be restored automatically.' }
            }
        }
        AccountPolicy {
            $arguments = @('accounts')
            $mapping = @{MinimumPasswordLength='minpwlen';LockoutBadCount='lockoutthreshold';LockoutDuration='lockoutduration';ResetLockoutCount='lockoutwindow'}
            foreach ($name in @('MinimumPasswordLength','LockoutDuration','ResetLockoutCount','LockoutBadCount')) {
                $value = Get-IoTField $State $name
                if ($value -ne (Get-IoTField $Current $name)) {
                    if ($name -eq 'LockoutDuration' -and $value -eq -1) { $value = 0 }
                    $arguments += '/' + $mapping[$name] + ':' + $value
                }
            }
            if ($arguments.Count -gt 1) { Invoke-IoTNative net.exe $arguments | Out-Null }
        }
        default { throw 'Unsupported setter.' }
    }
}

function Test-IoTEffectiveControl {
    param($Control)
    switch ($Control.Kind) {
        Firewall {
            $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
            return [pscustomobject]@{Status=$(if ($profiles.Count -eq 3 -and @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' }).Count -eq 0) {'Verified'} else {'Failed'});Detail='ActiveStore firewall profiles.'}
        }
        Defender {
            $status = Get-MpComputerStatus
            return [pscustomobject]@{Status=$(if ($status.AntivirusEnabled -and $status.RealTimeProtectionEnabled) {'Verified'} else {'Failed'});Detail='Defender antivirus and real-time runtime status.'}
        }
        Registry { return [pscustomobject]@{Status='Review';Detail='Post-reboot value checked; effective policy and feature behavior require the effective-policy workflow attestation.'} }
        AccountPolicy { return [pscustomobject]@{Status='Review';Detail='Local account policy checked; effective account behavior requires the effective-policy workflow attestation.'} }
        default { return [pscustomobject]@{Status=$(if (Test-IoTControlState $Control (Read-IoTControl $Control)) {'Verified'} else {'Failed'});Detail='Live configuration/service query; does not prove remote reachability or workflow success.'} }
    }
}

function Save-IoTJournal {
    param($Journal,[string]$Directory)
    $temporary = Join-Path $Directory ('journal-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $Journal | Export-Clixml -LiteralPath $temporary -Depth 30
    Move-Item -LiteralPath $temporary -Destination (Join-Path $Directory 'journal.xml') -Force
}

function Invoke-IoTApplyEngine {
    param($Controls,$Journal,[string]$Directory)
    foreach ($entry in $Journal.Entries) {
        $control = @($Controls | Where-Object Id -eq $entry.Id)[0]
        try {
            $current = Read-IoTControl $control
            if (-not (Test-IoTStateEqual $current $entry.Before)) { throw 'State changed since the approved plan; no write attempted for this control.' }
            foreach ($dependency in $control.DependsOn) {
                $required = @($Controls | Where-Object Id -eq $dependency)[0]
                if (-not (Test-IoTControlState $required (Read-IoTControl $required))) { throw "Dependency $dependency is not compliant." }
            }
            if (Test-IoTControlState $control $current) { $entry.Status='AlreadyCompliant'; Save-IoTJournal $Journal $Directory; continue }
            $entry.Status='Applying'
            $entry.Attempted=$true
            Save-IoTJournal $Journal $Directory
            Set-IoTControlState $control (Get-IoTDesiredState $control $current) $current
            $entry.After = Read-IoTControl $control
            if (-not (Test-IoTControlState $control $entry.After)) { throw 'Setting verification failed.' }
            $effective = Test-IoTEffectiveControl $control
            if ($effective.Status -eq 'Failed') { throw "Effective-state verification failed: $($effective.Detail)" }
            $entry.Status='Applied'
            Save-IoTJournal $Journal $Directory
        } catch {
            $entry.Error=$_.Exception.Message
            if ($entry.Attempted) {
                try { $entry.After=Read-IoTControl $control } catch { $entry.After=$null }
            }
            $entry.Status='Failed'
            $Journal.Status='Failed'
            Save-IoTJournal $Journal $Directory
            throw "Stopped at $($entry.Id): $($entry.Error). Remaining controls were not run."
        }
    }
    $Journal.Status='AppliedPendingRebootValidation'
    Save-IoTJournal $Journal $Directory
}

function Invoke-IoTRollbackEngine {
    param($Controls,$Journal,[string]$Directory,[string[]]$ControlId=@(),[switch]$Execute)
    $entries = @($Journal.Entries | Where-Object { $_.Attempted -and (-not $ControlId.Count -or $_.Id -in $ControlId) })
    [array]::Reverse($entries)
    $results = New-Object 'System.Collections.Generic.List[object]'
    $stopped = $false
    foreach ($entry in $entries) {
        $status='NotRun'; $detail=''
        if (-not $stopped) {
            try {
                $control = @($Controls | Where-Object Id -eq $entry.Id)[0]
                $current = Read-IoTControl $control
                if (Test-IoTStateEqual $current $entry.Before) { $status='AlreadyRestored' }
                elseif ($control.Rollback -ne 'Automatic') { $status='ManualRequired';$detail=$control.Rollback }
                elseif ($null -eq $entry.After) { $status='Conflict';$detail='No reliable post-change snapshot; automatic restoration refused.' }
                elseif (-not (Test-IoTStateEqual $current $entry.After)) { $status='Conflict';$detail='Intervening changes detected; automatic restoration refused.' }
                elseif (@($Journal.Entries | Where-Object {
                    $other=$_
                    $definition=@($Controls | Where-Object Id -eq $other.Id)[0]
                    $other.Attempted -and $other.Id -notin $entries.Id -and $entry.Id -in $definition.DependsOn -and
                        -not (Test-IoTStateEqual (Read-IoTControl $definition) $other.Before)
                }).Count) { $status='Conflict';$detail='A changed dependent control is outside this rollback selection. Restore dependent controls first.' }
                elseif (-not $Execute) { $status='WouldRestore' }
                else {
                    $entry.RollbackStatus='Restoring'
                    Save-IoTJournal $Journal $Directory
                    Set-IoTControlState $control $entry.Before $current
                    if (-not (Test-IoTStateEqual (Read-IoTControl $control) $entry.Before)) { throw 'Restored state failed verification.' }
                    $status='Restored'
                    $entry.RollbackStatus=$status
                    Save-IoTJournal $Journal $Directory
                }
            } catch { $status='Failed';$detail=$_.Exception.Message }
            if ($Execute -and $status -in @('Conflict','Failed','ManualRequired')) { $stopped=$true }
        }
        $results.Add([pscustomobject]@{Id=$entry.Id;Status=$status;Detail=$detail;Before=$entry.Before;ExpectedCurrent=$entry.After})
    }
    $results.ToArray()
}

function Assert-IoTMaintenanceHost {
    param([switch]$ForWrite)
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Use an elevated maintenance session.' }
    $os = Get-CimInstance Win32_OperatingSystem
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 19044 -or $edition -notmatch '^IoTEnterprise') { throw 'Requires Windows IoT Enterprise desktop build 19044 or later.' }
    if ($ForWrite) {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName Client-UnifiedWriteFilter
        if ($feature.State -eq 'Enabled') {
            $filter = Get-CimInstance -Namespace root\standardcimv2\embedded -ClassName UWF_Filter
            if (-not $filter -or $filter.CurrentEnabled -or $filter.NextEnabled) { throw 'Use the approved UWF maintenance procedure and disable the filter for current/next boot.' }
        } elseif ($feature.State -notin @('Disabled','DisabledWithPayloadRemoved')) { throw 'Unknown/pending UWF state.' }
    }
    return $os
}

function New-IoTProtectedDirectory {
    param([string]$Path)
    $fullPath = [IO.Path]::GetFullPath($Path)
    if ($fullPath.StartsWith('\\')) { throw 'Use local maintenance evidence storage.' }
    $existing = $fullPath
    while (-not (Test-Path -LiteralPath $existing)) { $existing=Split-Path -Parent $existing }
    for ($ancestor=Get-Item -LiteralPath $existing -Force; $null -ne $ancestor; $ancestor=$ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Evidence directories must not use links.' }
    }
    New-Item -ItemType Directory -Path $fullPath | Out-Null
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
    }
    Set-Acl -LiteralPath $fullPath -AclObject $acl
    return $fullPath
}

function Read-IoTDependencyProfile {
    param([string]$Path)
    $profile = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($profile.SchemaVersion -ne 1) { throw 'Unsupported dependency profile version.' }
    foreach ($name in @('Name','ReviewedBy','ReviewedAtUtc','ChangeTicket')) { $null=Get-IoTField $profile $name }
    foreach ($name in @('SmbInventoryComplete','AutoLogonRequired','PrintingRequired','LlmnrRequired','AccountPolicyTested','DefenderCompatibilityTested','FirewallRulesReviewed','LogCollectionReviewed','RecoveryAccessTested')) {
        if ((Get-IoTField $profile.Dependencies $name) -isnot [bool]) { throw "Dependency $name must be a JSON boolean." }
    }
    foreach ($name in @('SmbPeers','RequiredRemoteAccess','RequiredServices','ServiceAccounts')) {
        if ((Get-IoTField $profile.Dependencies $name) -isnot [array]) { throw "Dependency $name must be a JSON array." }
    }
    foreach ($peer in $profile.Dependencies.SmbPeers) {
        if (-not $peer.Name) { throw 'Each SMB peer needs a name.' }
        foreach ($name in @('RequiresGuest','RequiresSmb1','SupportsSigning')) {
            if ((Get-IoTField $peer $name) -isnot [bool]) { throw "SMB peer $name must be boolean." }
        }
    }
    foreach ($access in $profile.Dependencies.RequiredRemoteAccess) {
        if ($access -notin @('RDP','RemoteAssistance','WinRM','RemoteRegistry')) { throw "Unknown remote-access dependency $access" }
    }
    $ids = @{}
    foreach ($check in $profile.WorkflowChecks) {
        if ($check.Id -notmatch '^[A-Za-z0-9-]+$' -or $ids.ContainsKey($check.Id)) { throw 'Workflow check IDs must be unique simple identifiers.' }
        $ids[$check.Id]=$true
        if ($check.Kind -notin @('Manual','Process','Service','FileTransfer')) { throw 'Workflow checks cannot contain arbitrary commands.' }
        if (-not $check.Description) { throw 'Workflow description required.' }
        switch ($check.Kind) {
            Process { if (-not $check.Name -or -not [IO.Path]::IsPathRooted($check.Path)) { throw 'Process check requires a name and absolute executable path.' } }
            Service { if (-not $check.Name -or $check.ExpectedState -notin @('Running','Stopped')) { throw 'Invalid service workflow check.' } }
            FileTransfer {
                if (-not [IO.Path]::IsPathRooted($check.SourcePath) -or -not [IO.Path]::IsPathRooted($check.DestinationPath)) { throw 'File-transfer check requires explicit absolute source and received-file paths.' }
                if ($check.ExpectedSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'File-transfer check requires the approved test file SHA-256 hash.' }
            }
        }
    }
    foreach ($required in @('effective-policy','application-startup','file-transfer')) {
        if (-not $ids.ContainsKey($required)) { throw "Workflow check $required is required." }
    }
    if (@($profile.WorkflowChecks | Where-Object { $_.Id -eq 'effective-policy' -and $_.Kind -ne 'Manual' }).Count) { throw 'Effective policy review requires an operator attestation.' }
    return $profile
}

function Get-IoTDependencyIssues {
    param($Control,$Profile)
    if ($null -eq $Profile) { return }
    if (-not $Profile.ReviewedBy -or -not $Profile.ChangeTicket) { 'Profile must name its reviewer and change ticket.' }
    $reviewed = [datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse($Profile.ReviewedAtUtc,[ref]$reviewed) -or $reviewed -gt [datetimeoffset]::Now) { 'Profile review timestamp is absent, invalid, or in the future.' }
    $dependency = $Profile.Dependencies
    if (-not $dependency.RecoveryAccessTested) { 'Recovery access has not been confirmed.' }
    switch ($Control.Id) {
        'SMB-Guest' {
            if (-not $dependency.SmbInventoryComplete) { 'SMB peer inventory is incomplete.' }
            if (@($dependency.SmbPeers | Where-Object RequiresGuest).Count) { 'A required SMB peer needs insecure guest access.' }
        }
        'SMB1-Server' {
            if (-not $dependency.SmbInventoryComplete) { 'SMB peer inventory is incomplete.' }
            if (@($dependency.SmbPeers | Where-Object RequiresSmb1).Count) { 'A required SMB peer needs SMBv1.' }
        }
        'SMB-Signing' {
            if (-not $dependency.SmbInventoryComplete) { 'SMB peer inventory is incomplete.' }
            if (@($dependency.SmbPeers | Where-Object { -not $_.SupportsSigning -or $_.RequiresGuest }).Count) { 'An SMB peer does not support authenticated signing.' }
        }
        'Firewall' { if (-not $dependency.FirewallRulesReviewed) { 'Required firewall flows have not been reviewed.' } }
        'Defender' { if (-not $dependency.DefenderCompatibilityTested) { 'Defender/application compatibility has not been tested.' } }
        'Account-Policy' { if (-not $dependency.AccountPolicyTested) { 'Account policy has not been tested against the listed service accounts.' } }
        'AutoLogon-Off' { if ($dependency.AutoLogonRequired) { 'Automatic logon is required by the operator workflow.' } }
        'LLMNR-Off' { if ($dependency.LlmnrRequired) { 'LLMNR is required by the network workflow.' } }
        'PS-Logging' { if (-not $dependency.LogCollectionReviewed) { 'Sensitive-data handling and log capacity have not been reviewed.' } }
        'RDP-Off' { if ('RDP' -in $dependency.RequiredRemoteAccess) { 'RDP is required.' } }
        { $_ -in @('RA-Off','RA-Policy','RA-Unsolicited') } { if ('RemoteAssistance' -in $dependency.RequiredRemoteAccess) { 'Remote Assistance is required.' } }
        'Service-Spooler' { if ($dependency.PrintingRequired) { 'Printing is required.' } }
        'Service-WinRM' { if ('WinRM' -in $dependency.RequiredRemoteAccess) { 'WinRM is required.' } }
        'Service-RemoteRegistry' { if ('RemoteRegistry' -in $dependency.RequiredRemoteAccess) { 'RemoteRegistry is required.' } }
    }
    if ($Control.Kind -eq 'Service' -and $Control.Target -in $dependency.RequiredServices) { "Service $($Control.Target) is required." }
}

function Get-IoTHardeningPlan {
    param($Catalog,[string[]]$SelectedIds,$Profile)
    foreach ($control in ($Catalog | Where-Object { $_.Id -in $SelectedIds })) {
        $before=$null; $desired=$null; $issues=@(); $status='Unknown'
        try {
            $before=Read-IoTControl $control
            $desired=Get-IoTDesiredState $control $before
            if (Test-IoTControlState $control $before) { $status='AlreadyCompliant';$desired=$before }
            else {
                $issues=@(Get-IoTDependencyIssues $control $Profile)
                if ($control.Kind -eq 'Service' -and $before.Status -notin @('Running','Stopped')) { $issues+='Service is paused or transitioning; stable state is required for recoverable changes.' }
                foreach ($id in $control.DependsOn) {
                    $required=@($Catalog | Where-Object Id -eq $id)[0]
                    if ($id -notin $SelectedIds -and -not (Test-IoTControlState $required (Read-IoTControl $required))) { $issues += "Required control $id is neither selected nor compliant." }
                }
                $status=if ($issues.Count) {'Blocked'} else {'WouldChange'}
            }
        } catch { $issues=@($_.Exception.Message);$status='Unknown' }
        [pscustomobject]@{Id=$control.Id;Status=$status;Before=$before;Desired=$desired;Issues=$issues;DependsOn=$control.DependsOn;Rollback=$control.Rollback;Critical=$control.Critical}
    }
}

function Read-IoTHardeningJournal {
    param([string]$Directory,[string]$CatalogHash)
    $item=Get-Item -LiteralPath $Directory -Force
    if (-not $item.PSIsContainer -or $item.FullName.StartsWith('\\')) { throw 'Use a local maintenance run directory.' }
    for ($ancestor=$item;$null -ne $ancestor;$ancestor=$ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Recovery journal paths must not use links.' }
    }
    $journalFile=Get-Item -LiteralPath (Join-Path $Directory 'journal.xml') -Force
    if ($journalFile.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Journal must not be a link.' }
    $journal = Import-Clixml -LiteralPath $journalFile.FullName
    if ($journal.SchemaVersion -ne 2 -or $journal.Computer -ne $env:COMPUTERNAME -or $journal.CatalogHash -ne $CatalogHash) { throw 'Journal version, computer or control implementation does not match. Use the matching deployment version for recovery.' }
    if (-not @($journal.Entries).Count) { throw 'Journal contains no controls.' }
    $catalog=@(Get-IoTHardeningControls -MinimumPasswordLength $journal.MinimumPasswordLength -LockoutThreshold $journal.LockoutThreshold)
    $ids=@{}
    foreach ($entry in $journal.Entries) {
        if ($entry.Id -notin $catalog.Id -or $ids.ContainsKey($entry.Id)) { throw 'Invalid journal control list.' }
        $ids[$entry.Id]=$true
    }
    return $journal
}

function Test-IoTWorkflow {
    param($Profile,$Evidence,[datetime]$BootTime,[switch]$ExecuteReadChecks)
    foreach ($check in $Profile.WorkflowChecks) {
        $status='Pending';$detail='Not executed or attested.'
        try {
            if ($check.Kind -eq 'Manual') {
                $rows=@($Evidence | Where-Object Id -eq $check.Id)
                if ($rows.Count -eq 1) {
                    $row=$rows[0]
                    $observed=[datetimeoffset]::MinValue
                    if ($row.Passed -isnot [bool] -or -not $row.ReviewedBy -or -not $row.Evidence -or
                        -not [datetimeoffset]::TryParse($row.ObservedAtUtc,[ref]$observed) -or $observed.UtcDateTime -lt $BootTime.ToUniversalTime() -or $observed -gt [datetimeoffset]::Now) { throw 'Attestation must include boolean Passed, reviewer, evidence reference and a post-boot timestamp.' }
                    $status=if ($row.Passed) {'Passed'} else {'Failed'}
                    $detail="Operator attestation: $($row.ReviewedBy); $($row.Evidence)"
                } elseif ($rows.Count -gt 1) { throw 'Duplicate attestation IDs.' }
            } elseif ($ExecuteReadChecks) {
                switch ($check.Kind) {
                    Process {
                        $processes=@(Get-Process -Name $check.Name -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $check.Path })
                        $status=if ($processes.Count) {'Passed'} else {'Failed'}
                        $detail='Expected executable process presence; no process was launched.'
                    }
                    Service { $status=if ((Get-Service -Name $check.Name).Status.ToString() -eq $check.ExpectedState) {'Passed'} else {'Failed'};$detail='Expected service state; service was not changed.' }
                    FileTransfer {
                        $source=Get-Item -LiteralPath $check.SourcePath
                        $destination=Get-Item -LiteralPath $check.DestinationPath
                        if ($source.PSIsContainer -or $destination.PSIsContainer -or $source.Length -gt 16MB -or $destination.Length -gt 16MB -or $source.FullName -eq $destination.FullName) { throw 'Use two distinct approved test files, each no larger than 16 MiB.' }
                        $sourceHash=(Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash
                        $receivedHash=(Get-FileHash -LiteralPath $destination.FullName -Algorithm SHA256).Hash
                        $status=if ($sourceHash -eq $check.ExpectedSha256 -and $receivedHash -eq $check.ExpectedSha256) {'Passed'} else {'Failed'}
                        $detail='Read-only comparison of source and received file against the approved hash; no transfer or machine actuation was performed.'
                    }
                }
            }
        } catch { $status='Failed';$detail=$_.Exception.Message }
        [pscustomobject]@{Id=$check.Id;Kind=$check.Kind;Status=$status;Detail=$detail}
    }
}

function Test-IoTValidationAcceptance {
    param([bool]$Rebooted,[string]$RunStatus,$Controls,$Workflow)
    if (-not $Rebooted -or $RunStatus -ne 'AppliedPendingRebootValidation' -or -not @($Controls).Count) { return $false }
    if (@($Controls | Where-Object { $_.Status -notin @('Verified','Review') }).Count) { return $false }
    foreach ($required in @('effective-policy','application-startup','file-transfer')) {
        if (@($Workflow | Where-Object Id -eq $required).Count -ne 1) { return $false }
    }
    return @($Workflow | Where-Object Status -ne 'Passed').Count -eq 0
}

function Get-IoTHardeningPreflight {
    param($Catalog,[string[]]$SelectedIds,[string]$DependencyProfile)
    # Each probe reports independently so one unavailable API does not hide other blockers.
    $probes = [ordered]@{
        PowerShell = {
            if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) { throw 'Apply requires 64-bit Windows PowerShell.' }
            '64-bit Windows PowerShell.'
        }
        Administrator = {
            $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
            if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open an elevated maintenance session before apply.' }
            'Session is elevated.'
        }
        OperatingSystem = {
            $os = Get-CimInstance Win32_OperatingSystem
            $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
            if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 19044 -or $edition -notmatch '^IoTEnterprise') { throw 'Requires Windows IoT Enterprise desktop build 19044 or later.' }
            "$edition build $($os.BuildNumber)."
        }
        UnifiedWriteFilter = {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName Client-UnifiedWriteFilter
            if ($feature.State -eq 'Enabled') {
                $filter = Get-CimInstance -Namespace root\standardcimv2\embedded -ClassName UWF_Filter
                if (-not $filter -or $filter.CurrentEnabled -or $filter.NextEnabled) { throw 'Disable UWF for current and next boot using the approved maintenance procedure.' }
            } elseif ($feature.State -notin @('Disabled','DisabledWithPayloadRemoved')) { throw 'Unknown or pending UWF state.' }
            'UWF is disabled for current and next boot, or the feature is disabled.'
        }
    }
    foreach ($name in $probes.Keys) {
        try { $detail = & $probes[$name]; $status = 'Pass' }
        catch { $detail = $_.Exception.Message; $status = 'Blocked' }
        [pscustomobject]@{ Check=$name; Status=$status; Detail=[string]$detail }
    }
    if ('Account-Policy' -in $SelectedIds) {
        try {
            if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Use approved domain policy for joined devices.' }
            $status='Pass'; $detail='Standalone device.'
        } catch { $status='Blocked'; $detail=$_.Exception.Message }
        [pscustomobject]@{Check='AccountPolicyHost';Status=$status;Detail=$detail}
    }
    $profile = $null
    try {
        if (-not $DependencyProfile) { throw 'No dependency profile supplied. Application compatibility and recovery readiness are not assessed by this check.' }
        $profile = Read-IoTDependencyProfile $DependencyProfile
        $issues = @(Get-IoTDependencyIssues -Control ([pscustomobject]@{Id='Preflight';Kind='Review'}) -Profile $profile)
        if ($issues.Count) { throw ($issues -join '; ') }
        $status='Pass'; $detail='Profile review fields and declared tested recovery access are present; this does not test recovery.'
    } catch { $status=if ($DependencyProfile) {'Blocked'} else {'Review'}; $detail=$_.Exception.Message }
    [pscustomobject]@{Check='DependencyProfileAndRecovery';Status=$status;Detail=$detail}
    foreach ($entry in @(Get-IoTHardeningPlan -Catalog $Catalog -SelectedIds $SelectedIds -Profile $profile)) {
        $status=$entry.Status
        $detail=@($entry.Issues) -join '; '
        if ($status -eq 'WouldChange') {
            $status='Selected'
            $detail='Selected for change; not applied yet.'
        }
        [pscustomobject]@{Check=$entry.Id;Status=$status;Detail=$detail}
    }
    [pscustomobject]@{Check='MaintenanceApproval';Status='Review';Detail='Preflight does not authorize apply. Review an exported plan and confirm the maintenance window separately.'}
}

function Export-IoTHardeningHtml {
    param([Parameter(Mandatory)]$Plan,$Journal,[Parameter(Mandatory)][string]$OutputPath)
    if ($Plan.SchemaVersion -ne 2) { throw 'Unsupported plan schema.' }
    if ($Journal -and ($Journal.SchemaVersion -ne 2 -or $Journal.Computer -ne $Plan.Computer -or $Journal.CatalogHash -ne $Plan.CatalogHash)) { throw 'Plan and journal do not match.' }
    function Encode($Value) { [System.Net.WebUtility]::HtmlEncode([string]$Value) }
    $rows = foreach ($entry in $Plan.Entries) {
        $status=$entry.Status; $after='Not recorded'; $errorText=''
        if ($Journal) {
            $matches=@($Journal.Entries | Where-Object Id -eq $entry.Id)
            if ($matches.Count -ne 1) { throw "Missing or duplicate journal entry: $($entry.Id)" }
            $status=$matches[0].Status
            $after=ConvertTo-Json -InputObject $matches[0].After -Depth 15
            $errorText=$matches[0].Error
        }
        '<tr><td>{0}</td><td>{1}</td><td><pre>{2}</pre></td><td><pre>{3}</pre></td><td><pre>{4}</pre></td><td>{5}</td><td>{6}</td></tr>' -f (Encode $entry.Id),(Encode $status),(Encode (ConvertTo-Json -InputObject $entry.Before -Depth 15)),(Encode (ConvertTo-Json -InputObject $entry.Desired -Depth 15)),(Encode $after),(Encode ((@($entry.Issues)+@($errorText)) -join '; ')),(Encode $entry.Rollback)
    }
    $state=if ($Journal) { "Run $($Journal.RunId): $($Journal.Status)" } else { 'Plan preview: no application results included' }
    $html=@"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Windows IoT hardening report</title>
<style>body{font:16px system-ui;margin:2rem;color:#172536}table{border-collapse:collapse;width:100%}th,td{border:1px solid #bac5ce;padding:.6rem;text-align:left;vertical-align:top}th{background:#e9f0f5}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:.85rem} .notice{padding:1rem;background:#fff4cf}@media print{body{margin:0}thead{display:table-header-group}}</style></head><body>
<h1>Windows IoT hardening report</h1><p>Computer: $(Encode $Plan.Computer) | Plan created: $(Encode $Plan.Created)</p><p>$(Encode $state)</p>
<p class="notice">This report summarizes recorded evidence, not authenticated approval or current machine health. Apply results require separate post-reboot validation and operator workflow review. Review validation.json for acceptance. Configuration snapshots are not full backups.</p>
<table><thead><tr><th>Control</th><th>Status</th><th>Before</th><th>Desired</th><th>Recorded after</th><th>Issues / errors</th><th>Recovery limits</th></tr></thead><tbody>$($rows -join "`n")</tbody></table>
<p>Remaining review: approved reboot, effective policy, application startup, and file-transfer workflow evidence. OS/application updates, encryption, firmware, permissions, and equipment safety require their separate procedures.</p></body></html>
"@
    # CreateNew prevents replacing plans, journals, or an existing report.
    $path=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes($html)
        $stream.Write($bytes,0,$bytes.Length)
    } finally { $stream.Dispose() }
}

Export-ModuleMember -Function *-IoT*
