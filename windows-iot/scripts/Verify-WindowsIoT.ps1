#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('ActiveOT','Maintenance')][string]$Profile = 'ActiveOT',
    [ValidateRange(1,30)][int]$CheckTimeoutSeconds = 8,
    [ValidateRange(10,300)][int]$CollectionBudgetSeconds = 60,
    [ValidateRange(100,5000)][int]$CheckDelayMilliseconds = 500,
    [ValidateRange(256,102400)][int]$MinimumFreeSpaceMB = 2048,
    [string]$OutputRoot = $(if (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'Start-IoTMenu.ps1')) { Join-Path (Split-Path -Parent $PSScriptRoot) 'Verification' } else { Join-Path $PSScriptRoot 'Verification' }),
    [string]$FindingsPath = $(if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'Findings.csv')) { Join-Path $PSScriptRoot 'Findings.csv' } else { Join-Path (Split-Path -Parent $PSScriptRoot) 'templates/Findings.csv' }),
    [string[]]$ManufacturingPaths = @(),
    [ValidateRange(1,30)][int]$MaximumSignatureAgeDays = 2,
    [ValidateRange(8,14)][int]$MinimumPasswordLength = 14,
    [switch]$ListChecks,
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$checks = New-Object 'System.Collections.Generic.List[object]'
$results = New-Object 'System.Collections.Generic.List[object]'

function Add-Check {
    param([string]$Name, [string[]]$Findings, [scriptblock]$Command, [scriptblock]$Evaluate, [string]$Limit)
    $checks.Add([pscustomobject]@{ Name=$Name; Findings=$Findings; Command=$Command; Evaluate=$Evaluate; Limit=$Limit })
}

function Read-RegistryValue {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    (Get-Item -LiteralPath $Path).GetValue($Name, $null)
}

function Invoke-NativeRead {
    param([string]$File, [string[]]$Arguments)
    $nativeOutput = & $File @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$File exited $LASTEXITCODE : $nativeOutput" }
    $nativeOutput
}

Add-Check 'OperatingSystem' @('OS identification','Windows 10 servicing status') {
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,LastBootUpTime
    Get-CimInstance Win32_ComputerSystem | Select-Object Name,PartOfDomain,Domain
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select-Object EditionID,DisplayVersion,CurrentBuild,UBR
} { 'Unknown' } 'Verify lifecycle for the exact licensed IoT/LTSC release; standard Windows 10 dates are insufficient.'

Add-Check 'DefenderProtection' @('Microsoft Defender real-time protection') {
    Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AMRunningMode
} { param($data) if ($data.AntivirusEnabled -and $data.RealTimeProtectionEnabled) { 'Pass' } elseif ($data.AMRunningMode -eq 'Normal' -and ($false -eq $data.AntivirusEnabled -or $false -eq $data.RealTimeProtectionEnabled)) { 'Vulnerable' } else { 'Unknown' } } 'Other antivirus products require separate verification.'
Add-Check 'DefenderSignatures' @('Defender signature age') {
    Get-MpComputerStatus | Select-Object AntivirusSignatureVersion,AntivirusSignatureLastUpdated
} { param($data) if (-not $data.AntivirusSignatureLastUpdated) { 'Unknown' } elseif ($data.AntivirusSignatureLastUpdated -ge (Get-Date).AddDays(-$MaximumSignatureAgeDays)) { 'Pass' } else { 'Vulnerable' } } 'Reads installed signatures only; does not download updates.'
Add-Check 'FirewallProfiles' @('Domain profile','Private profile','Public profile') {
    # Preserve enum labels across the ActiveOT worker's CLIXML boundary.
    Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        [pscustomobject]@{
            Name=[string]$_.Name
            Enabled=$_.Enabled.ToString()
            DefaultInboundAction=$_.DefaultInboundAction.ToString()
            DefaultOutboundAction=$_.DefaultOutboundAction.ToString()
        }
    }
} { param($data) if (@($data).Count -ne 3) { 'Unknown' } elseif (@($data | Where-Object { $_.Enabled -eq 'False' -or $_.DefaultInboundAction -eq 'Allow' }).Count) { 'Vulnerable' } elseif (@($data | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' }).Count) { 'Unknown' } else { 'Pass' } } 'Existing inbound allow exceptions remain effective; this does not prove network isolation.'
Add-Check 'BitLocker' @('OS drive encryption') {
    Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage,EncryptionMethod
} { param($data) if ($data.ProtectionStatus -eq 'On' -and $data.VolumeStatus -eq 'FullyEncrypted') { 'Pass' } elseif ($data.ProtectionStatus -eq 'Off' -or $data.VolumeStatus -eq 'FullyDecrypted') { 'Vulnerable' } else { 'Unknown' } } 'Recovery keys and key protectors are deliberately excluded.'
Add-Check 'TPM' @('TPM') { Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated } {
    param($data) if ($null -eq $data.TpmPresent -or $null -eq $data.TpmReady) { 'Unknown' } elseif ($data.TpmPresent -and $data.TpmReady) { 'Pass' } else { 'Vulnerable' }
} 'No TPM changes or owner authorization collection.'
Add-Check 'SecureBoot' @('Secure Boot') { Confirm-SecureBootUEFI } {
    param($data) if ($data -isnot [bool]) { 'Unknown' } elseif ($data) { 'Pass' } else { 'Vulnerable' }
} 'Unsupported firmware or access errors are Unknown, not proof Secure Boot is disabled.'

Add-Check 'RegistryPolicies' @('User Account Control','WDigest plaintext credentials','Remote Desktop','RDP Network Level Authentication','Remote Assistance','Automatic logon / stored credentials','LLMNR multicast name resolution','AutoRun and removable media','USB mass-storage driver','PowerShell audit logging policies') {
    $specifications = @(
        @('UAC','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableLUA',1),
        @('UAC prompt','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','ConsentPromptBehaviorAdmin',5),
        @('WDigest','HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest','UseLogonCredential',0),
        @('RDP disabled','HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server','fDenyTSConnections',1),
        @('RDP NLA','HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp','UserAuthentication',1),
        @('Remote Assistance','HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance','fAllowToGetHelp',0),
        @('Solicited assistance policy','HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','fAllowToGetHelp',0),
        @('Unsolicited assistance policy','HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','fAllowUnsolicited',0),
        @('Automatic logon','HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon','AutoAdminLogon',0),
        @('LLMNR','HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient','EnableMulticast',0),
        @('AutoRun','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','NoDriveTypeAutoRun',255),
        @('USB storage','HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR','Start',$null),
        @('Script block logging','HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging','EnableScriptBlockLogging',1),
        @('Module logging','HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging','EnableModuleLogging',1),
        @('Transcription','HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription','EnableTranscripting',1)
    )
    foreach ($specification in $specifications) {
        $actual = Read-RegistryValue $specification[1] $specification[2]
        $status = if ($null -eq $specification[3]) { 'Informational' }
        elseif ($null -eq $actual) { 'Unknown' }
        elseif ("$actual" -eq "$($specification[3])") { 'Pass' }
        elseif (($specification[2] -eq 'EnableLUA' -and "$actual" -eq '0') -or
                ($specification[2] -eq 'UseLogonCredential' -and "$actual" -eq '1') -or
                ($specification[2] -eq 'ConsentPromptBehaviorAdmin' -and "$actual" -eq '0')) { 'Vulnerable' }
        else { 'Unknown' }
        [pscustomobject]@{ Policy=$specification[0]; Path=$specification[1]; Name=$specification[2]; Value=$actual; Expected=$specification[3]; Status=$status }
    }
    $winlogon = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $passwordPresent = $winlogon.GetValueNames() -contains 'DefaultPassword'
    [pscustomobject]@{ Policy='DefaultPassword present (value not read)'; Path=$winlogon.Name; Name='DefaultPassword'; Value=$passwordPresent; Expected=$false; Status=$(if ($passwordPresent) { 'Vulnerable' } else { 'Pass' }) }
} {
    param($data)
    $assessed = @($data | Where-Object Status -ne 'Informational')
    if (@($assessed | Where-Object Status -eq 'Vulnerable').Count) { 'Vulnerable' }
    elseif ($assessed.Count -and -not @($assessed | Where-Object Status -ne 'Pass').Count) { 'Pass' }
    else { 'Unknown' }
} 'See RegistryPolicies.txt for each policy value and status. USB storage requires a site policy. Unset policies require effective-policy review; registry values do not prove runtime enforcement. No stored passwords or LSA secrets are read.'

Add-Check 'SmbServer' @('SMBv1 server protocol','SMB signing requirement') {
    Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature
} { param($data) if ($null -eq $data.EnableSMB1Protocol -or $null -eq $data.RequireSecuritySignature) { 'Unknown' } elseif (-not $data.EnableSMB1Protocol -and $data.RequireSecuritySignature) { 'Pass' } else { 'Vulnerable' } } 'Signing must be validated against required manufacturing peers.'
Add-Check 'SmbClient' @('SMB client insecure guest logons','SMB client signing requirement') {
    Get-SmbClientConfiguration | Select-Object EnableInsecureGuestLogons,RequireSecuritySignature
} { param($data) if ($null -eq $data.EnableInsecureGuestLogons -or $null -eq $data.RequireSecuritySignature) { 'Unknown' } elseif (-not $data.EnableInsecureGuestLogons -and $data.RequireSecuritySignature) { 'Pass' } else { 'Vulnerable' } } 'Guest access and signing are checked together; inspect individual values.'
Add-Check 'Shares' @('Custom SMB shares','SMB share permission inventory') {
    foreach ($share in Get-SmbShare | Where-Object { -not $_.Special }) {
        [pscustomobject]@{ Name=$share.Name; Path=$share.Path; Access=@(Get-SmbShareAccess -Name $share.Name) }
    }
} { param($data) if (-not $data) { 'Pass' } else { 'Unknown' } } 'Review share permissions together with NTFS ACLs and approved production data flows.'
Add-Check 'GuestAccount' @('Built-in Guest account') {
    Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' } | Select-Object Name,Enabled,SID
} { param($data) if ($null -eq $data) { 'Unknown' } elseif ($data.Enabled) { 'Vulnerable' } else { 'Pass' } } 'Identifies the built-in account by SID, regardless of localized or renamed account name.'
Add-Check 'LocalGroups' @('Local Administrators membership','Remote Desktop Users group') {
    foreach ($groupSid in @('S-1-5-32-544','S-1-5-32-555')) {
        $group = Get-LocalGroup -SID $groupSid
        [pscustomobject]@{ Group=$group.Name; SID=$groupSid; Members=@(Get-LocalGroupMember -Group $group | Select-Object Name,SID,ObjectClass,PrincipalSource) }
    }
} { 'Unknown' } 'Compare collected group members with the approved administrator and remote-access rosters.'
Add-Check 'AccountPolicy' @('Local minimum password length','Local account lockout threshold') {
    $policyFile = Join-Path $runDirectory 'local-security-policy.inf'
    Invoke-NativeRead secedit.exe @('/export','/cfg',$policyFile,'/areas','SECURITYPOLICY','/quiet') | Out-Null
    $policyText = Get-Content -LiteralPath $policyFile -Raw
    foreach ($name in @('MinimumPasswordLength','PasswordComplexity','LockoutBadCount','ResetLockoutCount','LockoutDuration')) {
        $match = [regex]::Match($policyText, "(?m)^$name\s*=\s*(\d+)")
        [pscustomobject]@{ Setting=$name; Value=$(if ($match.Success) { [int]$match.Groups[1].Value } else { $null }) }
    }
} {
    param($data)
    $length = ($data | Where-Object Setting -eq 'MinimumPasswordLength').Value
    $threshold = ($data | Where-Object Setting -eq 'LockoutBadCount').Value
    if ($null -eq $length -or $null -eq $threshold) { 'Unknown' }
    elseif ($length -lt $MinimumPasswordLength -or $threshold -eq 0 -or $threshold -gt 10) { 'Vulnerable' }
    else { 'Pass' }
} 'Pass checks minimum length and threshold 1–10 only. Exported local policy does not establish domain policy, existing password strength, or effective protection for every account.'
Add-Check 'Services' @('Windows Update service configuration','RemoteRegistry','WinRM','Print Spooler service','Remote management service inventory','Sysmon service presence','Backup configuration indicators') {
    Get-CimInstance Win32_Service | Where-Object {
        $_.Name -match '^(wuauserv|WinRM|RemoteRegistry|Spooler|TermService|Sysmon.*|VSS|wbengine)$' -or $_.DisplayName -match 'remote|backup|AnyDesk|TeamViewer|VNC'
    } | Select-Object Name,DisplayName,State,StartMode
} { 'Unknown' } 'Name matches are incomplete; portable remote tools and other EDR products require separate review.'
Add-Check 'Hotfixes' @('Recorded hotfix recency','Missing CVEs and third-party patch compliance') {
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object HotFixID,Description,InstalledOn
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $false
        $search = $searcher.Search("IsInstalled=0 and Type='Software'")
        if ($search.ResultCode -ne 2) { throw "Offline update search was incomplete (result $($search.ResultCode))." }
        foreach ($update in $search.Updates) {
            if ($update.MsrcSeverity -in @('Critical','Important','Moderate','Low')) {
                [pscustomobject]@{ MissingSecurityUpdate=$update.Title; Severity=$update.MsrcSeverity; UpdateId=$update.Identity.UpdateID }
            }
        }
    } catch {
        [pscustomobject]@{ OfflineCatalogError=$_.Exception.Message }
    }
} {
    param($data)
    if (@($data | Where-Object { $_ -and $_.PSObject.Properties['MissingSecurityUpdate'] }).Count) { 'Vulnerable' }
    else { 'Unknown' }
} 'An applicable missing security update is listed by title and severity. If the local catalog is unavailable or has no matching updates, patch coverage is Unknown. See Hotfixes.txt for installed patches and any offline catalog error.'
Add-Check 'UpdateConfiguration' @('Patch source and pending reboot') {
    [pscustomobject]@{
        WUServer=(Read-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer')
        UseWUServer=(Read-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'UseWUServer')
        WindowsUpdateReboot=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        ServicingReboot=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    }
} { 'Unknown' } 'No online update search, installation, or reboot is initiated. Absent reboot indicators do not prove compliance.'
Add-Check 'ListeningPorts' @('SMB TCP/445','RDP TCP/3389','Local TCP listener inventory') {
    Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess,@{Name='Process';Expression={ (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }}
} { 'Unknown' } 'Listeners do not prove external reachability. No probing is performed.'
Add-Check 'NetworkInventory' @('Default routes / potential external path','Active wireless adapters','Established TCP connection inventory','Configured proxy settings') {
    [pscustomobject]@{
        Adapters=@(Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,PhysicalMediaType)
        Routes=@(Get-NetRoute | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric)
        Connections=@(Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess)
        WinHttpProxy=@(Invoke-NativeRead netsh.exe @('winhttp','show','proxy'))
    }
} { 'Unknown' } 'Does not establish an air gap. Browser/user proxy settings depend on the operator identity and require separate review.'
Add-Check 'InboundFirewallRules' @('Inbound remote-access firewall rule review') {
    foreach ($rule in Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow) {
        [pscustomobject]@{
            Name=$rule.Name; DisplayName=$rule.DisplayName; Profile=$rule.Profile; Source=$rule.PolicyStoreSource
            Ports=@($rule | Get-NetFirewallPortFilter | Select-Object Protocol,LocalPort,RemotePort)
            Addresses=@($rule | Get-NetFirewallAddressFilter | Select-Object LocalAddress,RemoteAddress)
            Application=@($rule | Get-NetFirewallApplicationFilter | Select-Object Program)
            Service=@($rule | Get-NetFirewallServiceFilter | Select-Object Service)
        }
    }
} { 'Unknown' } 'Collects all enabled inbound allows without relying on localized display names. Review effective scopes and network controls.'
Add-Check 'InstalledSoftware' @('Installed software versions for CVE review') {
    foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        Get-ItemProperty $path | Where-Object { $_.PSObject.Properties['DisplayName'] } | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate
    }
} { 'Unknown' } 'Registry inventory is incomplete and does not establish CVE exposure. Win32_Product is not queried.'
Add-Check 'AppLocker' @('AppLocker effective policy','Enforced application-control effectiveness') {
    Get-AppLockerPolicy -Effective -Xml
} { 'Unknown' } 'Review policy coverage, enforcement mode, exclusions and approved test evidence.'
Add-Check 'CodeIntegrity' @('WDAC / App Control policy evidence') {
    Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
        Select-Object CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus,SecurityServicesConfigured,SecurityServicesRunning
    foreach ($path in @("$env:windir\System32\CodeIntegrity\CiPolicies\Active","$env:windir\System32\CodeIntegrity\SiPolicy.p7b")) {
        if (Test-Path -LiteralPath $path) { Get-ChildItem -LiteralPath $path | Select-Object Name,Length,LastWriteTime }
    }
} {
    param($data)
    $state = @($data | Where-Object { $_ -and $_.PSObject.Properties['CodeIntegrityPolicyEnforcementStatus'] })
    if ($state.Count -eq 1 -and $state[0].CodeIntegrityPolicyEnforcementStatus -eq 2 -and $state[0].UsermodeCodeIntegrityPolicyEnforcementStatus -eq 2) { 'Pass' }
    else { 'Unknown' }
} 'Pass requires Windows to report kernel and user-mode code integrity enforcement. Other modes need the approved application-control policy to assess coverage.'
Add-Check 'EventLogs' @('Security event log capacity','Event channel: Microsoft-Windows-PowerShell/Operational','Event channel: Microsoft-Windows-CodeIntegrity/Operational','Event channel: Microsoft-Windows-AppLocker/EXE and DLL') {
    foreach ($channel in @('Security','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-CodeIntegrity/Operational','Microsoft-Windows-AppLocker/EXE and DLL')) {
        Get-WinEvent -ListLog $channel | Select-Object LogName,IsEnabled,MaximumSizeInBytes,LogMode,RecordCount
    }
} { param($data) if (@($data).Count -ne 4 -or @($data | Where-Object { $null -eq $_.IsEnabled -or ($_.LogName -eq 'Security' -and $null -eq $_.MaximumSizeInBytes) }).Count) { 'Unknown' } elseif (@($data | Where-Object { -not $_.IsEnabled -or ($_.LogName -eq 'Security' -and $_.MaximumSizeInBytes -lt 134217728) }).Count) { 'Vulnerable' } else { 'Pass' } } 'Does not collect event contents or prove off-host collection, retention, or alerting.'
Add-Check 'AuditPolicy' @('Advanced audit policy inventory') { Invoke-NativeRead auditpol.exe @('/get','/category:*','/r') } { 'Unknown' } 'Review localized subcategory output against the approved audit baseline.'
Add-Check 'ShadowCopies' @('Volume shadow copies (not backups)','Successful restore verification') {
    Get-CimInstance Win32_ShadowCopy | Select-Object ID,InstallDate,VolumeName
} { 'Unknown' } 'Snapshots are not independent backups or evidence of a successful restore.'
Add-Check 'ManufacturingACLs' @('Manufacturing folder NTFS access control','Job-file integrity and confidentiality') {
    foreach ($path in $ManufacturingPaths) {
        $item = Get-Item -LiteralPath $path
        if (-not $item.PSIsContainer -or $item.PSProvider.Name -ne 'FileSystem') { throw "Expected a filesystem directory: $path" }
        Get-Acl -LiteralPath $item.FullName | Select-Object Path,Owner,Sddl,AccessToString
    }
} { 'Unknown' } 'Only explicitly supplied directories are inspected, nonrecursively. Empty output means no paths supplied, not verified permissions.'
Add-Check 'UnifiedWriteFilter' @() {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName Client-UnifiedWriteFilter
    $feature | Select-Object FeatureName,State
    if ($feature.State -eq 'Enabled') { Get-CimInstance -Namespace root\standardcimv2\embedded -ClassName UWF_Filter | Select-Object CurrentEnabled,NextEnabled }
} { param($data) if (@($data | Where-Object { $_.PSObject.Properties['CurrentEnabled'] -and $_.CurrentEnabled -and $_.NextEnabled }).Count) { 'Pass' } else { 'Unknown' } } 'Check the device write-filter requirement and verify current and next-session filter state.'

$activeChecks = @('RegistryPolicies','DefenderProtection','DefenderSignatures','FirewallProfiles','SmbServer','SmbClient')
if ($ListChecks) { $checks | Select-Object Name,Findings,Limit,@{Name='Selected';Expression={ $Profile -eq 'Maintenance' -or $_.Name -in $activeChecks }}; return }
if (-not [Environment]::Is64BitProcess) { throw 'Run 64-bit Windows PowerShell 5.1.' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Profile -eq 'Maintenance' -and -not $elevated) { throw 'Maintenance collection requires elevated Windows PowerShell.' }
$outputFullPath = [IO.Path]::GetFullPath($OutputRoot)
if ($outputFullPath.StartsWith('\\')) { throw 'Use a local evidence directory, not a network share.' }
$existingPath = $outputFullPath
while (-not (Test-Path -LiteralPath $existingPath)) { $existingPath = Split-Path -Parent $existingPath }
for ($ancestor = Get-Item -LiteralPath $existingPath; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Evidence path must not contain directory links.' }
}
$drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($outputFullPath))
if ($drive.DriveType -ne 'Fixed' -or $drive.AvailableFreeSpace -lt ($MinimumFreeSpaceMB * 1MB)) { throw 'Evidence drive must be local/fixed with sufficient free space. Collection did not start.' }
$sourceFindings = if (Test-Path -LiteralPath $FindingsPath) { @(Import-Csv -LiteralPath $FindingsPath) } else { @() }
$runDirectory = Join-Path $OutputRoot ((Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$allowedSids = @('S-1-5-18','S-1-5-32-544')
if (-not $elevated) { $allowedSids += [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
foreach ($sid in $allowedSids) {
    $identity = New-Object Security.Principal.SecurityIdentifier($sid)
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $runDirectory -AclObject $acl
[pscustomobject]@{ Computer=$env:COMPUTERNAME; Started=(Get-Date); Profile=$Profile; Elevated=$elevated; CheckTimeoutSeconds=$CheckTimeoutSeconds; CollectionBudgetSeconds=$CollectionBudgetSeconds; PowerShell=$PSVersionTable.PSVersion.ToString(); FindingsPath=$FindingsPath; SignatureAgeLimit=$MaximumSignatureAgeDays; MinimumPasswordLength=$MinimumPasswordLength } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $runDirectory 'run.json') -Encoding UTF8

$collectionTimer = [Diagnostics.Stopwatch]::StartNew()
$workerDirectory = Join-Path $runDirectory 'Workers'
if ($Profile -eq 'ActiveOT') { New-Item -ItemType Directory -Path $workerDirectory | Out-Null }
foreach ($check in $checks) {
    if ($Profile -eq 'ActiveOT' -and $check.Name -notin $activeChecks) {
        $results.Add([pscustomobject]@{ Check=$check.Name; Status='Deferred'; Evidence=''; Error=''; Limitation='Not collected in ActiveOT. Run the Maintenance profile during approved downtime.'; DurationSeconds=0; CpuSeconds=0; PeakWorkingSetBytes=0 })
        continue
    }
    Write-Host "Collecting $($check.Name)..."
    $evidenceFile = "$($check.Name).txt"
    $evidencePath = Join-Path $runDirectory $evidenceFile
    @("Check: $($check.Name)","Time: $(Get-Date -Format o)",'Command:', $check.Command.ToString(), 'Output:') |
        Set-Content -LiteralPath $evidencePath -Encoding UTF8
    $status = 'Unknown'
    $errorMessage = ''
    $checkTimer = [Diagnostics.Stopwatch]::StartNew()
    $cpuSeconds = $null
    $peakWorkingSet = $null
    try {
        if ($Profile -eq 'ActiveOT') {
            $remaining = [int][Math]::Floor($CollectionBudgetSeconds - $collectionTimer.Elapsed.TotalSeconds)
            if ($remaining -lt 1) { throw 'Collection budget exhausted; this selected check was not run.' }
            $workerResult = & (Join-Path $PSScriptRoot 'Invoke-BoundedIoTCheck.ps1') -Command $check.Command -Directory $workerDirectory -TimeoutSeconds ([Math]::Min($CheckTimeoutSeconds,$remaining))
            $cpuSeconds = $workerResult.CpuSeconds
            $peakWorkingSet = $workerResult.PeakWorkingSetBytes
            if (-not $workerResult.Success) { throw $workerResult.Error }
            $data = $workerResult.Data
        } else { $data = & $check.Command }
        $data | Export-Clixml -LiteralPath (Join-Path $runDirectory "$($check.Name).xml") -Depth 8
        if ($null -eq $data) { '(No records returned.)' | Add-Content -LiteralPath $evidencePath }
        else { $data | Format-List * | Out-String -Width 300 | Add-Content -LiteralPath $evidencePath }
        $status = & $check.Evaluate $data
        if ($status -notin @('Pass','Vulnerable','Unknown')) { throw "Invalid evaluator status: $status" }
    } catch {
        if ($_.Exception.Message -like 'WorkerStopFailed:*') { throw }
        $status = 'Unknown'
        $errorMessage = $_.Exception.Message
        "Collection/evaluation error: $errorMessage" | Add-Content -LiteralPath $evidencePath
    }
    $results.Add([pscustomobject]@{ Check=$check.Name; Status=$status; Evidence=$evidenceFile; Error=$errorMessage; Limitation=$check.Limit; DurationSeconds=$checkTimer.Elapsed.TotalSeconds; CpuSeconds=$cpuSeconds; PeakWorkingSetBytes=$peakWorkingSet })
    $results | Export-Csv -LiteralPath (Join-Path $runDirectory 'Summary.csv') -NoTypeInformation -Encoding UTF8
    if ($Profile -eq 'ActiveOT' -and $collectionTimer.Elapsed.TotalSeconds -lt $CollectionBudgetSeconds) { Start-Sleep -Milliseconds $CheckDelayMilliseconds }
}
$results | Export-Csv -LiteralPath (Join-Path $runDirectory 'Summary.csv') -NoTypeInformation -Encoding UTF8

if ($sourceFindings.Count) {
    $coverage = foreach ($finding in $sourceFindings) {
        $matches = @($checks | Where-Object { $_.Findings -contains $finding.Check })
        [pscustomobject]@{
            Finding=$finding.Check; OriginalSeverity=$finding.Severity
            EvidenceChecks=(($matches | Select-Object -ExpandProperty Name) -join '; ')
            Verification=$(if ($matches.Count) { 'See Summary.csv and individual evidence; grouped checks may require review.' } else { 'Manual verification required; not established by local commands.' })
            Recommendation=$finding.Recommendation
        }
    }
    $coverage | Export-Csv -LiteralPath (Join-Path $runDirectory 'FindingCoverage.csv') -NoTypeInformation -Encoding UTF8
}
$results | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $runDirectory 'Summary.json') -Encoding UTF8
$evidenceFiles = @(Get-ChildItem -LiteralPath $runDirectory -File | Where-Object Name -ne 'SHA256.csv')
$evidenceFiles | Get-FileHash -Algorithm SHA256 | Select-Object Path,Hash |
    Export-Csv -LiteralPath (Join-Path $runDirectory 'SHA256.csv') -NoTypeInformation -Encoding UTF8
if (-not $PassThru) {
    $results | Format-Table Check,Status,Evidence -AutoSize
}
Write-Host "Evidence saved to: $runDirectory"
Write-Host 'Pass applies only to the stated local check. Vulnerable indicates an observed weakness in the stated local control. Unknown indicates insufficient evidence. See FindingCoverage.csv for manual follow-up.'
Write-Host "Profile: $Profile. Deferred checks were not verified. Collection elapsed: $([Math]::Round($collectionTimer.Elapsed.TotalSeconds,2)) seconds."
if ($PassThru) { $runDirectory }
