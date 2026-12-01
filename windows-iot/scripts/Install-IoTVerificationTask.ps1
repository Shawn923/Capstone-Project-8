#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [ValidatePattern('^([01][0-9]|2[0-3]):[0-5][0-9]$')][string]$At = '02:00',
    [switch]$Hourly,
    [ValidatePattern('^([01][0-9]|2[0-3]):[0-5][0-9]$')][string]$CleanupAt,
    [ValidateRange(1,3650)][int]$RetentionDays = 30,
    [string[]]$ManufacturingPaths = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$taskName = 'WindowsIoT-Verification'
$installDirectory = Join-Path $env:ProgramData 'WindowsIoT-Verification'
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { throw "Task $taskName already exists. Review/remove it before reinstalling." }
if ($CleanupAt -and (Get-ScheduledTask -TaskName "$taskName-Cleanup" -ErrorAction SilentlyContinue)) { throw 'Cleanup task already exists.' }
if (Test-Path -LiteralPath $installDirectory) { throw "Install directory already exists: $installDirectory. Preserve evidence and choose a clean deployment before reinstalling." }
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
# A SYSTEM task starts a new PowerShell process and cannot inherit the installer's process policy.
$machinePolicy = Get-ExecutionPolicy -Scope MachinePolicy
$localPolicy = Get-ExecutionPolicy -Scope LocalMachine
if ($machinePolicy -eq 'Restricted' -or ($machinePolicy -eq 'Undefined' -and $localPolicy -eq 'Restricted')) {
    throw 'Scheduled PowerShell scripts are restricted by device policy. Resolve the device policy before installation.'
}
$taskPolicy = if ($machinePolicy -eq 'Undefined' -and $localPolicy -eq 'Undefined') { '-ExecutionPolicy RemoteSigned ' } else { '' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install $taskName as SYSTEM; daily at $At (Hourly=$Hourly)")) { return }
New-Item -ItemType Directory -Path $installDirectory | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $identity = New-Object Security.Principal.SecurityIdentifier($sid)
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $installDirectory -AclObject $acl
foreach ($name in @('Verify-WindowsIoT.ps1','Invoke-BoundedIoTCheck.ps1','Invoke-IoTCheckWorker.ps1','Compare-IoTEvidence.ps1','Watch-WindowsIoT.ps1','Remove-StaleIoTEvidence.ps1','Approve-IoTBaseline.ps1','Get-IoTApprovedBaseline.ps1','Get-IoTAlertPlan.ps1','Send-IoTAlert.ps1','Findings.csv')) {
    Copy-Item -LiteralPath $(if ($name -eq 'Findings.csv') { Join-Path (Split-Path -Parent $PSScriptRoot) 'templates/Findings.csv' } else { Join-Path $PSScriptRoot $name }) -Destination $installDirectory
}
$stateDirectory = Join-Path $installDirectory 'State'
New-Item -ItemType Directory -Path $stateDirectory | Out-Null
$configPath = Join-Path $installDirectory 'config.json'
if (-not [Diagnostics.EventLog]::SourceExists('WindowsIoT-Verification')) {
    New-EventLog -LogName Application -Source 'WindowsIoT-Verification'
} elseif ([Diagnostics.EventLog]::LogNameFromSourceName('WindowsIoT-Verification','.') -ne 'Application') {
    throw 'The WindowsIoT-Verification event source belongs to another log.'
}
@{ StateDirectory=$stateDirectory; ManufacturingPaths=@($ManufacturingPaths); RetentionDays=$RetentionDays; Profile='ActiveOT' } | ConvertTo-Json |
    Set-Content -LiteralPath $configPath -Encoding UTF8
$arguments = $taskPolicy + ('-NoProfile -NonInteractive -File "{0}" -ConfigPath "{1}"' -f (Join-Path $installDirectory 'Watch-WindowsIoT.ps1'),$configPath)
$action = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments -WorkingDirectory $installDirectory
$trigger = if ($Hourly) {
    New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(1) -RepetitionInterval (New-TimeSpan -Hours 1)
} else { New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.Add([timespan]::Parse($At))) }
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 3) -Priority 9
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Read-only Windows IoT verification and local change reports.' | Out-Null
if ($CleanupAt) {
    $cleanupAction = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ($arguments + ' -CleanupOnly') -WorkingDirectory $installDirectory
    $cleanupTrigger = New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.Add([timespan]::Parse($CleanupAt)))
    $cleanupSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -Priority 9
    Register-ScheduledTask -TaskName "$taskName-Cleanup" -Action $cleanupAction -Trigger $cleanupTrigger -Principal $principal -Settings $cleanupSettings -Description 'Evidence cleanup at the operator-selected maintenance time.' | Out-Null
} else { Write-Warning 'Cleanup is deferred. Configure -CleanupAt for an approved maintenance time or run Watch-WindowsIoT.ps1 -CleanupOnly during maintenance.' }
Write-Host "Installed $taskName. Reports: $stateDirectory\Latest.txt"
Write-Host 'First completed collection establishes a comparison reference, not a trusted security baseline. No run started by installer.'
