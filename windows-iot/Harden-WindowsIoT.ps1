#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$Apply,
    [switch]$RequireSmbSigning,
    [switch]$SetAccountPolicy,
    [switch]$DisableRemoteAccess,
    [switch]$DisableAutoLogon,
    [switch]$DisableLlmnr,
    [switch]$DisablePrinting,
    [switch]$EnableScriptBlockLogging,
    [switch]$UpdateDefenderSignatures,
    [ValidateRange(8,14)][int]$MinimumPasswordLength = 14,
    [ValidateRange(5,20)][int]$LockoutThreshold = 10,
    [string]$OutputRoot = "$env:ProgramData\WindowsIoT-Hardening"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$controls = New-Object 'System.Collections.Generic.List[object]'
$results = New-Object 'System.Collections.Generic.List[object]'

function Add-Control {
    param([string]$Id, [string]$Finding, [string]$Action, [scriptblock]$Read,
        [scriptblock]$Write, [scriptblock]$Test)
    $controls.Add([pscustomobject]@{ Id=$Id; Finding=$Finding; Action=$Action; Read=$Read; Write=$Write; Test=$Test })
}

function Add-RegistryControl {
    param([string]$Id, [string]$Finding, [string]$Path, [string]$Name, [int]$Value)
    $read = {
        $exists = Test-Path -LiteralPath $Path
        $present = $exists -and ((Get-Item -LiteralPath $Path).GetValueNames() -contains $Name)
        [pscustomobject]@{
            Path=$Path; Name=$Name; Present=$present
            Value=$(if ($present) { (Get-Item -LiteralPath $Path).GetValue($Name) } else { $null })
            Kind=$(if ($present) { (Get-Item -LiteralPath $Path).GetValueKind($Name).ToString() } else { $null })
        }
    }.GetNewClosure()
    $write = {
        New-Item -Path $Path -Force | Out-Null
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    }.GetNewClosure()
    $test = {
        (Get-ItemPropertyValue -LiteralPath $Path -Name $Name) -eq $Value
    }.GetNewClosure()
    Add-Control $Id $Finding "Set $Path\$Name = $Value (DWORD)" $read $write $test
}

function Add-ServiceControl {
    param([string]$Name)
    $read = { Get-Service -Name $Name | Select-Object Name, Status, StartType }.GetNewClosure()
    $write = {
        Set-Service -Name $Name -StartupType Disabled
        Stop-Service -Name $Name -ErrorAction Stop
    }.GetNewClosure()
    $test = {
        $service = Get-Service -Name $Name
        $service.StartType -eq 'Disabled' -and $service.Status -eq 'Stopped'
    }.GetNewClosure()
    Add-Control "Service-$Name" 'Remote management / printing' "Stop and disable $Name" $read $write $test
}

function Invoke-Native {
    param([string]$File, [string[]]$Arguments)
    $output = & $File @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$File failed ($LASTEXITCODE): $output" }
    $output
}

Add-Control 'SMB-Guest' 'SMB client insecure guest logons' 'Disable insecure SMB guest authentication' {
    Get-SmbClientConfiguration | Select-Object EnableInsecureGuestLogons
} {
    Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force
} { -not (Get-SmbClientConfiguration).EnableInsecureGuestLogons }

Add-Control 'SMB1-Server' 'SMBv1 server protocol' 'Keep SMBv1 server protocol disabled' {
    Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol
} {
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
} { -not (Get-SmbServerConfiguration).EnableSMB1Protocol }

Add-Control 'Firewall' 'Domain / Private / Public profile' 'Enable firewall and block unsolicited inbound traffic on all profiles' {
    Get-NetFirewallProfile -PolicyStore PersistentStore | Select-Object Name, Enabled, DefaultInboundAction
} {
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block
} {
    @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object {
        $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block'
    }).Count -eq 0
}

Add-Control 'Defender' 'Microsoft Defender real-time protection' 'Enable Defender real-time monitoring' {
    Get-MpPreference | Select-Object DisableRealtimeMonitoring
} {
    Set-MpPreference -DisableRealtimeMonitoring $false
} {
    $status = Get-MpComputerStatus
    $status.AntivirusEnabled -and $status.RealTimeProtectionEnabled
}

$systemPolicy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Add-RegistryControl 'UAC' 'User Account Control' $systemPolicy 'EnableLUA' 1
Add-RegistryControl 'UAC-Prompt' 'User Account Control' $systemPolicy 'ConsentPromptBehaviorAdmin' 5
Add-RegistryControl 'WDigest' 'WDigest plaintext credentials' 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
Add-RegistryControl 'RDP-NLA' 'RDP Network Level Authentication' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 1
Add-RegistryControl 'AutoRun' 'AutoRun and removable media' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255

Add-Control 'Guest-Account' 'Built-in Guest account' 'Disable built-in Guest account by SID' {
    Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' } | Select-Object Name, SID, Enabled
} {
    Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' } | Disable-LocalUser
} {
    $guest = @(Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' })
    $guest.Count -eq 1 -and -not $guest[0].Enabled
}

Add-Control 'Security-Log' 'Security event log capacity' 'Increase Security log capacity to at least 128 MiB' {
    Get-WinEvent -ListLog Security | Select-Object LogName, MaximumSizeInBytes, LogMode, IsEnabled
} {
    $size = [Math]::Max(134217728, (Get-WinEvent -ListLog Security).MaximumSizeInBytes)
    Invoke-Native wevtutil.exe @('sl','Security',"/ms:$size") | Out-Null
} { (Get-WinEvent -ListLog Security).MaximumSizeInBytes -ge 134217728 }

if ($RequireSmbSigning) {
    Add-Control 'SMB-Signing' 'SMB client / server signing requirement' 'Require SMB signing on client and server' {
        [pscustomobject]@{ Client=(Get-SmbClientConfiguration).RequireSecuritySignature; Server=(Get-SmbServerConfiguration).RequireSecuritySignature }
    } {
        Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
        Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
    } { (Get-SmbClientConfiguration).RequireSecuritySignature -and (Get-SmbServerConfiguration).RequireSecuritySignature }
}
if ($SetAccountPolicy) {
    Add-Control 'Account-Policy' 'Local minimum password length / account lockout threshold' "Set minimum length $MinimumPasswordLength, lockout threshold $LockoutThreshold, duration and reset window 15 minutes" {
        Invoke-Native net.exe @('accounts')
    } {
        Invoke-Native net.exe @('accounts',"/minpwlen:$MinimumPasswordLength",'/lockoutduration:15','/lockoutwindow:15',"/lockoutthreshold:$LockoutThreshold") | Out-Null
    } {
        $verifyPath = Join-Path $runDirectory 'account-policy-after.inf'
        Invoke-Native secedit.exe @('/export','/cfg',$verifyPath,'/areas','SECURITYPOLICY','/quiet') | Out-Null
        $policy = Get-Content -LiteralPath $verifyPath -Raw
        ($policy -match "(?m)^MinimumPasswordLength\s*=\s*$MinimumPasswordLength\s*$") -and
        ($policy -match "(?m)^LockoutBadCount\s*=\s*$LockoutThreshold\s*$") -and
        ($policy -match '(?m)^LockoutDuration\s*=\s*15\s*$') -and
        ($policy -match '(?m)^ResetLockoutCount\s*=\s*15\s*$')
    }
}
if ($DisableRemoteAccess) {
    Add-RegistryControl 'RDP-Off' 'Remote Desktop / RDP TCP/3389' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 1
    Add-RegistryControl 'RA-Off' 'Remote Assistance' 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
    Add-RegistryControl 'RA-Policy' 'Remote Assistance' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp' 0
    Add-RegistryControl 'RA-Unsolicited' 'Remote Assistance' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowUnsolicited' 0
    Add-ServiceControl 'RemoteRegistry'
    Add-ServiceControl 'WinRM'
}
if ($DisableAutoLogon) {
    Add-Control 'AutoLogon-Off' 'Automatic logon / stored credentials' 'Disable automatic logon (leave stored secrets for separate cleanup)' {
        $path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        [pscustomobject]@{ Path=$path; Name='AutoAdminLogon'; Present=((Get-Item $path).GetValueNames() -contains 'AutoAdminLogon'); Value=(Get-Item $path).GetValue('AutoAdminLogon') }
    } {
        New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name AutoAdminLogon -Value '0' -PropertyType String -Force | Out-Null
    } { (Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoAdminLogon) -eq '0' }
}
if ($DisableLlmnr) {
    Add-RegistryControl 'LLMNR-Off' 'LLMNR multicast name resolution' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
}
if ($DisablePrinting) { Add-ServiceControl 'Spooler' }
if ($EnableScriptBlockLogging) {
    Add-RegistryControl 'PS-Logging' 'PowerShell audit logging policies' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
}
if ($UpdateDefenderSignatures) {
    Add-Control 'Defender-Signatures' 'Defender signature age' 'Update Defender signatures using configured sources' {
        Get-MpComputerStatus | Select-Object AntivirusSignatureVersion, AntivirusSignatureLastUpdated
    } { Update-MpSignature } {
        (Get-MpComputerStatus).AntivirusSignatureLastUpdated -ge (Get-Date).AddDays(-2)
    }
}

if (-not $Apply) {
    $controls | Select-Object Id, Finding, Action
    return
}
if (-not [Environment]::Is64BitProcess) { throw 'Run 64-bit Windows PowerShell 5.1.' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Apply requires an elevated Windows PowerShell session.' }
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 19044) { throw 'Requires Windows IoT Enterprise desktop build 19044 or later, not IoT Core or Windows Server.' }
$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
if ($edition -notmatch '^IoTEnterprise') { throw "Unsupported edition $edition. This script targets IoT Enterprise." }
if ($SetAccountPolicy -and (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Account policy option is limited to standalone devices. Use approved domain policy on joined devices.' }
$uwfFeature = Get-WindowsOptionalFeature -Online -FeatureName Client-UnifiedWriteFilter
if ($uwfFeature.State -eq 'Enabled') {
    $uwf = Get-CimInstance -Namespace root\standardcimv2\embedded -ClassName UWF_Filter
    if (-not $uwf -or $uwf.CurrentEnabled -or $uwf.NextEnabled) {
        throw 'UWF is enabled now or next boot, or its state is unknown. Use the approved UWF maintenance procedure, reboot, and retry with the filter disabled.'
    }
} elseif ($uwfFeature.State -notin @('Disabled','DisabledWithPayloadRemoved')) {
    throw "UWF state $($uwfFeature.State) requires maintenance and reboot before applying changes."
}
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Create protected backup and apply selected hardening controls')) { return }

$runDirectory = Join-Path $OutputRoot (Get-Date -Format 'yyyyMMdd-HHmmss-ffff')
New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $identity = New-Object Security.Principal.SecurityIdentifier($sid)
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $runDirectory -AclObject $acl
Invoke-Native netsh.exe @('advfirewall','export',(Join-Path $runDirectory 'firewall-before.wfw')) | Out-Null
Invoke-Native secedit.exe @('/export','/cfg',(Join-Path $runDirectory 'security-policy-before.inf'),'/areas','SECURITYPOLICY','/quiet') | Out-Null
[pscustomobject]@{ Computer=$env:COMPUTERNAME; OS=$os.Caption; Build=$os.BuildNumber; Edition=$edition; Time=(Get-Date); Options=$PSBoundParameters } |
    Export-Clixml -LiteralPath (Join-Path $runDirectory 'run.xml')

foreach ($control in $controls) {
    $status = 'Failed'
    $detail = ''
    try {
        $before = & $control.Read
        if ($null -eq $before) { throw 'No pre-change state returned; control will not be modified.' }
        $before | Export-Clixml -LiteralPath (Join-Path $runDirectory "$($control.Id)-before.xml")
        & $control.Write | Out-Null
        if (-not (& $control.Test)) { throw 'Post-change verification failed. Check GPO/MDM, tamper protection, dependencies, and effective configuration.' }
        $status = 'Verified'
    } catch {
        $detail = $_.Exception.Message
        Write-Warning "$($control.Id): $detail"
    }
    $results.Add([pscustomobject]@{ Id=$control.Id; Finding=$control.Finding; Status=$status; Detail=$detail })
    $results | Export-Csv -LiteralPath (Join-Path $runDirectory 'results.csv') -NoTypeInformation
}
$results | Format-Table -AutoSize
Write-Host "Backups and results: $runDirectory"
Write-Host 'No reboot requested. Reboot in an approved maintenance window and rerun the original assessment; registry checks do not prove runtime enforcement.'
if (@($results | Where-Object Status -eq 'Failed').Count -gt 0) { throw 'One or more controls failed; successful changes remain applied. See results.csv and recovery instructions.' }
