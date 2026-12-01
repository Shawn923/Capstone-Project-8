#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RunDirectory,
    [switch]$MaintenanceWindow,
    [switch]$RunWorkflowChecks,
    [string]$WorkflowEvidencePath
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (-not $MaintenanceWindow) { throw 'Post-reboot validation requires -MaintenanceWindow; it is not the ActiveOT collector.' }
$modulePath=Join-Path $PSScriptRoot 'Hardening.Core.psm1'
if (-not (Test-Path -LiteralPath $modulePath)) { $modulePath=Join-Path (Split-Path -Parent $PSScriptRoot) 'modules/Hardening.Core.psm1' }
Import-Module $modulePath -Force -DisableNameChecking
$os=Assert-IoTMaintenanceHost
$journal=Read-IoTHardeningJournal $RunDirectory (Get-FileHash -LiteralPath $modulePath -Algorithm SHA256).Hash
$profilePath=Join-Path $RunDirectory 'dependency-profile.json'
if ((Get-FileHash -LiteralPath $profilePath -Algorithm SHA256).Hash -ne $journal.ProfileHash) { throw 'Saved dependency profile changed; validation cannot use an altered acceptance plan.' }
$savedProfile=Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
$profile=if ($null -ne $savedProfile) { Read-IoTDependencyProfile $profilePath } else {
    [pscustomobject]@{WorkflowChecks=@(
        foreach ($id in @('effective-policy','application-startup','file-transfer')) {
            [pscustomobject]@{Id=$id;Kind='Manual';Description='Post-reboot operator review required.'}
        }
    )}
}
$catalog=@(Get-IoTHardeningControls $journal.MinimumPasswordLength $journal.LockoutThreshold)
$mutex=New-Object Threading.Mutex($false,'Global\WindowsIoT-Hardening')
$held=$false
try {
    $held=$mutex.WaitOne(0)
    if (-not $held) { throw 'Another maintenance operation is running.' }
    $directory=New-IoTProtectedDirectory (Join-Path $RunDirectory ('validation-' + (Get-Date -Format 'yyyyMMdd-HHmmss-ffff')))
    $rebooted=$os.LastBootUpTime.ToUniversalTime() -gt ([datetime]$journal.BootTime).ToUniversalTime()
    $policyEvidence='Collected'
    try { Invoke-IoTNative gpresult.exe @('/scope','computer','/z') | Set-Content -LiteralPath (Join-Path $directory 'effective-policy.txt') -Encoding UTF8 }
    catch { $policyEvidence='Unavailable: ' + $_.Exception.Message; $policyEvidence | Set-Content -LiteralPath (Join-Path $directory 'effective-policy.txt') -Encoding UTF8 }
    $checks=@(foreach ($entry in $journal.Entries) {
        $state=$null;$status='Failed';$effective='Unknown';$detail=''
        try {
            $control=@($catalog | Where-Object Id -eq $entry.Id)[0]
            $state=Read-IoTControl $control
            $matches=Test-IoTControlState $control $state
            $runtime=Test-IoTEffectiveControl $control
            $effective=$runtime.Status
            $detail=$runtime.Detail
            if ($entry.Status -in @('Applied','AlreadyCompliant') -and $matches -and $runtime.Status -ne 'Failed') { $status=if ($runtime.Status -eq 'Review') {'Review'} else {'Verified'} }
        } catch { $detail=$_.Exception.Message }
        [pscustomobject]@{Id=$entry.Id;Status=$status;EffectiveStatus=$effective;Detail=$detail;Current=$state}
    })
    $evidence=@()
    if ($WorkflowEvidencePath) {
        $document=Get-Content -LiteralPath $WorkflowEvidencePath -Raw | ConvertFrom-Json
        if ($document.RunId -ne $journal.RunId -or $document.Computer -ne $env:COMPUTERNAME) { throw 'Workflow evidence must identify this run and computer.' }
        $evidence=@($document.Checks)
        Copy-Item -LiteralPath $WorkflowEvidencePath -Destination (Join-Path $directory 'workflow-attestations.json')
    }
    $workflow=@(Test-IoTWorkflow -Profile $profile -Evidence $evidence -BootTime $os.LastBootUpTime -ExecuteReadChecks:$RunWorkflowChecks)
    $accepted=Test-IoTValidationAcceptance -Rebooted $rebooted -RunStatus $journal.Status -Controls $checks -Workflow $workflow
    $report=[pscustomobject]@{RunId=$journal.RunId;Time=(Get-Date -Format o);RebootObserved=$rebooted;PolicyEvidence=$policyEvidence;Accepted=$accepted;Controls=$checks;Workflow=$workflow;AcceptanceBasis='Live setting/runtime checks plus explicitly attributed operator workflow and effective-policy review.'}
    $report | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath (Join-Path $directory 'validation.json') -Encoding UTF8
    $checks | Select-Object Id,Status,EffectiveStatus,Detail | Format-Table -Wrap
    $workflow | Format-Table -Wrap
    Write-Host "Validation report: $directory\validation.json"
    if (-not $accepted) { throw 'Validation is incomplete or failed. Review reboot state, control results and post-boot workflow evidence; the change is not accepted.' }
} finally {
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
