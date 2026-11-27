#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [ValidatePattern('^([01][0-9]|2[0-3]):[0-5][0-9]$')][string]$At = '02:00',
    [switch]$Hourly,
    [ValidateRange(1,3650)][int]$RetentionDays = 30,
    [string[]]$ManufacturingPaths = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$taskName = 'WindowsIoT-Verification'
$installDirectory = Join-Path $env:ProgramData 'WindowsIoT-Verification'
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { throw "Task $taskName already exists. Review/remove it before reinstalling." }
if (Test-Path -LiteralPath $installDirectory) { throw "Install directory already exists: $installDirectory. Preserve evidence and choose a clean deployment before reinstalling." }
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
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
foreach ($name in @('Verify-WindowsIoT.ps1','Compare-IoTEvidence.ps1','Watch-WindowsIoT.ps1','Remove-StaleIoTEvidence.ps1','Findings.csv')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $installDirectory
}
$stateDirectory = Join-Path $installDirectory 'State'
New-Item -ItemType Directory -Path $stateDirectory | Out-Null
$configPath = Join-Path $installDirectory 'config.json'
@{ StateDirectory=$stateDirectory; ManufacturingPaths=@($ManufacturingPaths); RetentionDays=$RetentionDays } | ConvertTo-Json |
    Set-Content -LiteralPath $configPath -Encoding UTF8
$arguments = '-NoProfile -NonInteractive -File "{0}" -ConfigPath "{1}"' -f (Join-Path $installDirectory 'Watch-WindowsIoT.ps1'),$configPath
$action = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments -WorkingDirectory $installDirectory
$trigger = if ($Hourly) {
    New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(1) -RepetitionInterval (New-TimeSpan -Hours 1)
} else { New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.Add([timespan]::Parse($At))) }
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Read-only Windows IoT verification and local change reports.' | Out-Null
Write-Host "Installed $taskName. Reports: $stateDirectory\Latest.txt"
Write-Host 'First completed collection establishes a comparison reference, not a trusted security baseline. No run started by installer.'
