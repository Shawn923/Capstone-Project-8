#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ConfigPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
$stateDirectory = [string]$config.StateDirectory
$retentionDays = 30
if ($config.PSObject.Properties['RetentionDays']) {
    $retentionDays = [int]$config.RetentionDays
}
if ($retentionDays -lt 1 -or $retentionDays -gt 3650) { throw 'RetentionDays must be between 1 and 3650.' }
$run = $null
$previousRun = $null
$lock = $null
try {
    $lock = [IO.File]::Open((Join-Path $stateDirectory 'monitor.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $previousRun = $null
    $pointer = Join-Path $stateDirectory 'previous-run.txt'
    if (Test-Path -LiteralPath $pointer) { $previousRun = (Get-Content -LiteralPath $pointer -Raw).Trim() }
    $run = & (Join-Path $PSScriptRoot 'Verify-WindowsIoT.ps1') -OutputRoot (Join-Path $stateDirectory 'Runs') -ManufacturingPaths @($config.ManufacturingPaths) -PassThru
    if (@($run).Count -ne 1 -or -not (Test-Path -LiteralPath (Join-Path $run 'Summary.json'))) { throw 'Verification did not produce a completed run.' }
    $report = & (Join-Path $PSScriptRoot 'Compare-IoTEvidence.ps1') -CurrentRun $run -PreviousRun $previousRun
    $report | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath (Join-Path $run 'Changes.json') -Encoding UTF8
    $message = @(
        "Run: $run"
        "Baseline created: $($report.BaselineCreated)"
        "Changed checks: $($report.ChangeCount)"
        "Unknown checks: $($report.UnknownChecks -join ', ')"
        ($report.Changes | Select-Object Check,Change | Format-Table -AutoSize | Out-String)
    )
    $message | Set-Content -LiteralPath (Join-Path $run 'Changes.txt') -Encoding UTF8
    $report | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath (Join-Path $stateDirectory 'Latest.json') -Encoding UTF8
    $message | Set-Content -LiteralPath (Join-Path $stateDirectory 'Latest.txt') -Encoding UTF8
    $temporaryPointer = Join-Path $stateDirectory 'previous-run.tmp'
    $run | Set-Content -LiteralPath $temporaryPointer -Encoding UTF8
    Move-Item -LiteralPath $temporaryPointer -Destination $pointer -Force
    if ($report.UnknownChecks.Count) { throw 'Some checks are Unknown. Evidence and changes saved; these checks could not verify configuration.' }
} catch {
    "$(Get-Date -Format o) $($_.Exception.Message)" | Add-Content -LiteralPath (Join-Path $stateDirectory 'Failures.log') -Encoding UTF8
    throw
} finally {
    if ($null -ne $lock) {
        try {
            & (Join-Path $PSScriptRoot 'Remove-StaleIoTEvidence.ps1') -StateDirectory $stateDirectory -RetentionDays $retentionDays -PreserveRuns @($run,$previousRun)
        } catch {
            "$(Get-Date -Format o) Cleanup failed: $($_.Exception.Message)" | Add-Content -LiteralPath (Join-Path $stateDirectory 'Failures.log') -Encoding UTF8
            throw
        } finally { $lock.Dispose() }
    }
}
