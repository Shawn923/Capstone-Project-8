#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ConfigPath,[switch]$CleanupOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$stateDirectory = Join-Path (Split-Path -Parent ([IO.Path]::GetFullPath($ConfigPath))) 'State'
$retentionDays = 30
$run = $null
$previousRun = $null
$lock = $null
$failureAlertAttempted = $false
try {
    $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    $stateDirectory = [string]$config.StateDirectory
    if ($config.PSObject.Properties['RetentionDays']) { $retentionDays = [int]$config.RetentionDays }
    if ($retentionDays -lt 1 -or $retentionDays -gt 3650) { throw 'RetentionDays must be between 1 and 3650.' }
    $lock = [IO.File]::Open((Join-Path $stateDirectory 'monitor.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    if ($CleanupOnly) { return }
    $profile = 'ActiveOT'
    if ($config.PSObject.Properties['Profile']) { $profile = [string]$config.Profile }
    $previousRun = $null
    $pointer = Join-Path $stateDirectory 'previous-run.txt'
    if (Test-Path -LiteralPath $pointer) { $previousRun = (Get-Content -LiteralPath $pointer -Raw).Trim() }
    $run = & (Join-Path $PSScriptRoot 'Verify-WindowsIoT.ps1') -Profile $profile -OutputRoot (Join-Path $stateDirectory 'Runs') -ManufacturingPaths @($config.ManufacturingPaths) -PassThru
    if (@($run).Count -ne 1 -or -not (Test-Path -LiteralPath (Join-Path $run 'Summary.json'))) { throw 'Verification did not produce a completed run.' }
    $report = & (Join-Path $PSScriptRoot 'Compare-IoTEvidence.ps1') -CurrentRun $run -PreviousRun $previousRun
    $approvedBaseline = & (Join-Path $PSScriptRoot 'Get-IoTApprovedBaseline.ps1') -StateDirectory $stateDirectory -DeferredChecks $report.DeferredChecks
    $baselineReport = $null
    if ($null -ne $approvedBaseline) {
        $baselineReport = & (Join-Path $PSScriptRoot 'Compare-IoTEvidence.ps1') -CurrentRun $run -PreviousRun $approvedBaseline.Directory
        $baselineReport | Add-Member -NotePropertyName Approval -NotePropertyValue $approvedBaseline.Approval
        $baselineReport | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath (Join-Path $run 'BaselineChanges.json') -Encoding UTF8
    }
    $baselineSummary = [pscustomobject]@{
        Configured=($null -ne $approvedBaseline)
        Id=$(if ($null -ne $approvedBaseline) { $approvedBaseline.Approval.Id } else { $null })
        ChangeCount=$(if ($null -ne $baselineReport) { $baselineReport.ChangeCount } else { $null })
    }
    $report | Add-Member -NotePropertyName ApprovedBaseline -NotePropertyValue $baselineSummary
    $report | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath (Join-Path $run 'Changes.json') -Encoding UTF8
    $message = @(
        "Run: $run"
        "Previous-run reference initialized: $($report.BaselineCreated)"
        "Changed checks: $($report.ChangeCount)"
        "Unknown checks: $($report.UnknownChecks -join ', ')"
        "Deferred checks (not verified): $($report.DeferredChecks -join ', ')"
        "Approved baseline configured: $($baselineSummary.Configured)"
        "Approved baseline drift count: $($baselineSummary.ChangeCount)"
        ($report.Changes | Select-Object Check,Change | Format-Table -AutoSize | Out-String)
    )
    $message | Set-Content -LiteralPath (Join-Path $run 'Changes.txt') -Encoding UTF8
    $report | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath (Join-Path $stateDirectory 'Latest.json') -Encoding UTF8
    $message | Set-Content -LiteralPath (Join-Path $stateDirectory 'Latest.txt') -Encoding UTF8
    $temporaryPointer = Join-Path $stateDirectory 'previous-run.tmp'
    $run | Set-Content -LiteralPath $temporaryPointer -Encoding UTF8
    Move-Item -LiteralPath $temporaryPointer -Destination $pointer -Force
    $alerts = @(& (Join-Path $PSScriptRoot 'Get-IoTAlertPlan.ps1') -PreviousReport $report -BaselineReport $baselineReport)
    $deliveryFailed = $false
    foreach ($alert in $alerts) {
        try {
            & (Join-Path $PSScriptRoot 'Send-IoTAlert.ps1') -StateDirectory $stateDirectory -EventId $alert.EventId -Message $alert.Message -Checks $alert.Checks
        } catch { $deliveryFailed = $true }
    }
    if ($report.UnknownChecks.Count) {
        $failureAlertAttempted = $true
        & (Join-Path $PSScriptRoot 'Send-IoTAlert.ps1') -StateDirectory $stateDirectory -EventId 4103 -Message 'Verification completed with inconclusive checks. Inspect Summary.csv for evidence limits and collection errors.' -Checks $report.UnknownChecks
        $collectionErrors = @(Import-Csv -LiteralPath (Join-Path $run 'Summary.csv') | Where-Object { $_.Error })
        if ($collectionErrors.Count) { throw "Collection or evaluation failed for: $($collectionErrors.Check -join ', '). Evidence and changes saved." }
    }
    if ($deliveryFailed) { throw 'One or more event log alerts could not be delivered. See Failures.log and Alerts.log.' }
} catch {
    "$(Get-Date -Format o) $($_.Exception.Message)" | Add-Content -LiteralPath (Join-Path $stateDirectory 'Failures.log') -Encoding UTF8
    if (-not $failureAlertAttempted) {
        try {
            & (Join-Path $PSScriptRoot 'Send-IoTAlert.ps1') -StateDirectory $stateDirectory -EventId 4103 -Message 'Monitoring failed. See the local Failures.log for details.'
        } catch { Write-Warning 'Failure notification could not be delivered; inspect local logs.' }
    }
    throw
} finally {
    if ($null -ne $lock) {
        try {
            if ($CleanupOnly) {
                & (Join-Path $PSScriptRoot 'Remove-StaleIoTEvidence.ps1') -StateDirectory $stateDirectory -RetentionDays $retentionDays -PreserveRuns @($run,$previousRun)
            }
        } catch {
            "$(Get-Date -Format o) Cleanup failed: $($_.Exception.Message)" | Add-Content -LiteralPath (Join-Path $stateDirectory 'Failures.log') -Encoding UTF8
            try {
                & (Join-Path $PSScriptRoot 'Send-IoTAlert.ps1') -StateDirectory $stateDirectory -EventId 4103 -Message 'Evidence retention cleanup failed. See the local Failures.log for details.'
            } catch { Write-Warning 'Cleanup failure notification could not be delivered.' }
            throw
        } finally { $lock.Dispose() }
    }
}
