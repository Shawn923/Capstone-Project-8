#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param([Parameter(Mandatory)][string]$RunDirectory,[string[]]$ControlId=@(),[switch]$Apply,[switch]$MaintenanceWindow)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$modulePath=Join-Path $PSScriptRoot 'Hardening.Core.psm1'
if (-not (Test-Path -LiteralPath $modulePath)) { $modulePath=Join-Path (Split-Path -Parent $PSScriptRoot) 'modules/Hardening.Core.psm1' }
Import-Module $modulePath -Force -DisableNameChecking
$journal=Read-IoTHardeningJournal $RunDirectory (Get-FileHash -LiteralPath $modulePath -Algorithm SHA256).Hash
foreach ($id in $ControlId) { if ($id -notin $journal.Entries.Id) { throw "Control $id is not part of this run." } }
$catalog=@(Get-IoTHardeningControls $journal.MinimumPasswordLength $journal.LockoutThreshold)
if ($Apply) {
    if (-not $MaintenanceWindow) { throw 'Rollback apply requires -MaintenanceWindow.' }
    $null=Assert-IoTMaintenanceHost -ForWrite
    if (-not $PSCmdlet.ShouldProcess($RunDirectory,'Restore only journaled changes whose current state still matches the recorded post-change state')) { return }
}
$mutex=New-Object Threading.Mutex($false,'Global\WindowsIoT-Hardening')
$held=$false
try {
    $held=$mutex.WaitOne(0)
    if (-not $held) { throw 'Another maintenance operation is running.' }
    $results=@(Invoke-IoTRollbackEngine -Controls $catalog -Journal $journal -Directory $RunDirectory -ControlId $ControlId -Execute:$Apply)
    if ($Apply) {
        $results | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath (Join-Path $RunDirectory ('rollback-' + (Get-Date -Format 'yyyyMMdd-HHmmss-ffff') + '.json')) -Encoding UTF8
        $journal.Status='RollbackPerformedRequiresValidation'
        Save-IoTJournal $journal $RunDirectory
    }
    $results
    if ($Apply -and @($results | Where-Object { $_.Status -notin @('Restored','AlreadyRestored') }).Count) { throw 'Rollback stopped or requires manual action. Review the result; no force-overwrite option is provided.' }
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
