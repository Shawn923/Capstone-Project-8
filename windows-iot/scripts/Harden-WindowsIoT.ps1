#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [switch]$Apply,
    [switch]$MaintenanceWindow,
    [string[]]$ControlId=@(),
    [string[]]$ExcludeControlId=@(),
    [string]$DependencyProfile,
    [string]$ExportPlan,
    [string]$ApprovedPlan,
    [switch]$ListControls,
    [switch]$Preflight,
    [switch]$RequireSmbSigning,
    [switch]$SetAccountPolicy,
    [switch]$DisableRemoteAccess,
    [switch]$DisableAutoLogon,
    [switch]$DisableLlmnr,
    [switch]$DisablePrinting,
    [switch]$EnableScriptBlockLogging,
    [switch]$UpdateDefenderSignatures,
    [ValidateRange(8,14)][int]$MinimumPasswordLength=14,
    [ValidateRange(5,20)][int]$LockoutThreshold=10,
    [string]$OutputRoot="$env:ProgramData\WindowsIoT-Hardening"
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$modulePath=Join-Path $PSScriptRoot 'Hardening.Core.psm1'
if (-not (Test-Path -LiteralPath $modulePath)) { $modulePath=Join-Path (Split-Path -Parent $PSScriptRoot) 'modules/Hardening.Core.psm1' }
Import-Module $modulePath -Force -DisableNameChecking
$catalogHash=(Get-FileHash -LiteralPath $modulePath -Algorithm SHA256).Hash
$approved=$null
if ($Apply) {
    if ($Preflight) { throw 'Use -Preflight separately from -Apply.' }
    if (-not $MaintenanceWindow -or -not $ApprovedPlan) { throw 'Apply requires -MaintenanceWindow and -ApprovedPlan. Export and review a live plan first.' }
    foreach ($name in @('ControlId','ExcludeControlId','RequireSmbSigning','SetAccountPolicy','DisableRemoteAccess','DisableAutoLogon','DisableLlmnr','DisablePrinting','EnableScriptBlockLogging','UpdateDefenderSignatures','MinimumPasswordLength','LockoutThreshold','ExportPlan','ListControls')) {
        if ($PSBoundParameters.ContainsKey($name)) { throw "Apply uses the reviewed plan; do not also supply $name." }
    }
    $approved=Get-Content -LiteralPath $ApprovedPlan -Raw | ConvertFrom-Json
    if ($approved.SchemaVersion -ne 2 -or $approved.Computer -ne $env:COMPUTERNAME -or $approved.CatalogHash -ne $catalogHash) { throw 'Plan version, computer, or control implementation changed. Export a new plan.' }
    $MinimumPasswordLength=[int]$approved.MinimumPasswordLength
    $LockoutThreshold=[int]$approved.LockoutThreshold
    if ($MinimumPasswordLength -lt 8 -or $MinimumPasswordLength -gt 14 -or $LockoutThreshold -lt 5 -or $LockoutThreshold -gt 20) { throw 'Invalid planned password policy values.' }
    $ControlId=@($approved.ControlIds)
} elseif ($ApprovedPlan) { throw '-ApprovedPlan is only used with -Apply.' }
$catalog=@(Get-IoTHardeningControls $MinimumPasswordLength $LockoutThreshold)
if ($ListControls) { $catalog | Select-Object Id,Kind,Default,DependsOn,Rollback,Critical; return }
$selected=if ($ControlId.Count) { @($ControlId) } else { @($catalog | Where-Object Default | Select-Object -ExpandProperty Id) }
if ($RequireSmbSigning) { $selected+='SMB-Signing' }
if ($SetAccountPolicy) { $selected+='Account-Policy' }
if ($DisableRemoteAccess) { $selected+=@('RDP-Off','RA-Off','RA-Policy','RA-Unsolicited','Service-RemoteRegistry','Service-WinRM') }
if ($DisableAutoLogon) { $selected+='AutoLogon-Off' }
if ($DisableLlmnr) { $selected+='LLMNR-Off' }
if ($DisablePrinting) { $selected+='Service-Spooler' }
if ($EnableScriptBlockLogging) { $selected+='PS-Logging' }
if ($UpdateDefenderSignatures) { $selected+='Defender-Signatures' }
foreach ($id in @($selected)+@($ExcludeControlId)) { if ($id -notin $catalog.Id) { throw "Unknown control ID $id" } }
$selected=@($selected | Where-Object { $_ -notin $ExcludeControlId } | Select-Object -Unique)
if (-not $selected.Count) { throw 'Select at least one control.' }
if ($Preflight) {
    Get-IoTHardeningPreflight -Catalog $catalog -SelectedIds $selected -DependencyProfile $DependencyProfile
    return
}
$profile=if ($DependencyProfile) { Read-IoTDependencyProfile $DependencyProfile } else { $null }
$os=$null
if ($Apply) {
    $os=Assert-IoTMaintenanceHost -ForWrite
    if ('Account-Policy' -in $selected -and (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Use approved domain policy for joined devices.' }
}
$entries=@(Get-IoTHardeningPlan -Catalog $catalog -SelectedIds $selected -Profile $profile)
$plan=[pscustomobject]@{
    SchemaVersion=2;Computer=$env:COMPUTERNAME;Created=(Get-Date -Format o);CatalogHash=$catalogHash
    MinimumPasswordLength=$MinimumPasswordLength;LockoutThreshold=$LockoutThreshold
    ControlIds=@($entries.Id);Profile=$profile;Entries=$entries
}
if (-not $Apply) {
    if ($ExportPlan) { $plan | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $ExportPlan -Encoding UTF8 }
    $entries | Select-Object Id,Status,@{Name='Before';Expression={ConvertTo-Json -InputObject $_.Before -Depth 10 -Compress}},@{Name='Desired';Expression={ConvertTo-Json -InputObject $_.Desired -Depth 10 -Compress}},Issues,Rollback
    return
}
if (@($entries | Where-Object { $_.Status -in @('Blocked','Unknown') }).Count) { $entries | Format-List; throw 'Plan contains blocked or unreadable controls. No settings were changed.' }
if (-not (Test-IoTStateEqual $approved.Profile $profile) -or -not (Test-IoTStateEqual $approved.Entries $entries)) { throw 'Configuration, dependency profile or selection changed since review. Export a new plan.' }
if ($profile -and (-not $profile.ReviewedBy -or -not $profile.ChangeTicket -or -not $profile.Dependencies.RecoveryAccessTested)) { throw 'The supplied optional profile requires review and tested recovery access.' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME,'Apply only the changed controls in the reviewed plan during maintenance')) { return }
$mutex=New-Object Threading.Mutex($false,'Global\WindowsIoT-Hardening')
$held=$false
try {
    $held=$mutex.WaitOne(0)
    if (-not $held) { throw 'Another hardening, rollback or validation operation is running.' }
    $runId=[guid]::NewGuid().ToString('N')
    $runDirectory=New-IoTProtectedDirectory (Join-Path $OutputRoot ((Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $runId))
    $plan | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath (Join-Path $runDirectory 'approved-plan.json') -Encoding UTF8
    # Windows PowerShell emits no JSON for a null pipeline input. Persist the
    # absence explicitly so hashing and post-reboot validation use a real file.
    $profileJson=if ($null -eq $profile) { 'null' } else { ConvertTo-Json -InputObject $profile -Depth 30 }
    Set-Content -LiteralPath (Join-Path $runDirectory 'dependency-profile.json') -Value $profileJson -Encoding UTF8
    Copy-Item -LiteralPath $modulePath -Destination (Join-Path $runDirectory 'Hardening.Core.psm1')
    foreach ($script in @('Restore-IoTHardening.ps1','Test-IoTHardening.ps1')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $script) -Destination $runDirectory }
    $journal=[pscustomobject]@{
        SchemaVersion=2;RunId=$runId;Computer=$env:COMPUTERNAME;CatalogHash=$catalogHash
        Started=(Get-Date -Format o);BootTime=$os.LastBootUpTime.ToUniversalTime().ToString('o')
        MinimumPasswordLength=$MinimumPasswordLength;LockoutThreshold=$LockoutThreshold
        ProfileHash=(Get-FileHash -LiteralPath (Join-Path $runDirectory 'dependency-profile.json') -Algorithm SHA256).Hash
        Status='Prepared'
        Entries=@($entries | ForEach-Object {
            [pscustomobject]@{Id=$_.Id;Before=$_.Before;After=$null;Attempted=$false;Status=$(if ($_.Status -eq 'AlreadyCompliant') {'AlreadyCompliant'} else {'Pending'});Error='';RollbackStatus='NotRequested'}
        })
    }
    Save-IoTJournal $journal $runDirectory
    Write-Host "Recovery journal: $runDirectory"
    Invoke-IoTApplyEngine -Controls $catalog -Journal $journal -Directory $runDirectory
    $journal.Entries | Select-Object Id,Status,Attempted
    Write-Host 'No reboot was initiated. After an approved reboot, run Test-IoTHardening.ps1 and complete workflow validation before accepting the change.'
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
