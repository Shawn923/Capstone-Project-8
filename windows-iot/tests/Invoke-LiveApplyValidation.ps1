#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ResultPath,
    [Parameter(Mandatory)][switch]$TestMachineMaintenance
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (-not $TestMachineMaintenance) { throw 'Live apply requires explicit test-machine maintenance authorization.' }
$root=Split-Path -Parent $PSScriptRoot
$result=[ordered]@{Status='Running';Computer=$env:COMPUTERNAME;Started=(Get-Date -Format o);EvidenceDirectory=$null;RunDirectory=$null;Controls=@();Error=$null}
function Save-Result { $result | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $ResultPath -Encoding UTF8 }
Save-Result
try {
    Import-Module (Join-Path $root 'modules/Hardening.Core.psm1') -Force -DisableNameChecking
    $null=Assert-IoTMaintenanceHost -ForWrite
    $catalog=@(Get-IoTHardeningControls)
    $audit=New-IoTProtectedDirectory (Join-Path $env:ProgramData ('WindowsIoT-LiveTests\'+[guid]::NewGuid().ToString('N')))
    $result.EvidenceDirectory=$audit
    Save-Result
    # Save entire registry keys, including unrelated values, before live setters.
    $backups=@();$index=0
    foreach ($path in @($catalog | Where-Object Kind -eq 'Registry' | ForEach-Object {$_.Target.Path} | Select-Object -Unique)) {
        $present=Test-Path -LiteralPath $path
        $backup=Join-Path $audit ("registry-$index.reg")
        if ($present) {
            $native=$path.Replace('HKLM:\','HKLM\')
            & reg.exe export $native $backup /y | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Registry backup failed for $path" }
        }
        $backups += [pscustomobject]@{Path=$path;Present=$present;Backup=$(if ($present) {$backup} else {$null})}
        $index++
    }
    $backups | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $audit 'registry-backups.json')
    Read-IoTNativeAccountPolicy | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $audit 'account-policy-before.json')
    $planPath=Join-Path $audit 'reviewed-plan.json'
    & (Join-Path $root 'scripts/Harden-WindowsIoT.ps1') -ControlId $catalog.Id -ExportPlan $planPath | Out-Null
    $plan=Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
    $result.Controls=@($plan.Entries | Select-Object Id,Status,Issues)
    Save-Result
    if (@($plan.Entries | Where-Object Status -in @('Blocked','Unknown')).Count) { throw 'Live plan has blocked or unreadable controls. Inspect result before applying.' }
    $runRoot=Join-Path $audit 'Runs'
    try {
        & (Join-Path $root 'scripts/Harden-WindowsIoT.ps1') -Apply -MaintenanceWindow -ApprovedPlan $planPath -OutputRoot $runRoot | Out-Null
    } finally {
        if (Test-Path -LiteralPath $runRoot) {
            $runs=@(Get-ChildItem -LiteralPath $runRoot -Directory -Force)
            if ($runs.Count -eq 1) {
                $result.RunDirectory=$runs[0].FullName
                $journalPath=Join-Path $runs[0].FullName 'journal.xml'
                if (Test-Path -LiteralPath $journalPath) {
                    $journal=Import-Clixml -LiteralPath $journalPath
                    $result.Controls=@($journal.Entries | Select-Object Id,Status,Attempted,Error)
                }
            }
        }
        Save-Result
    }
    $checks=@(foreach ($control in $catalog) {
        $state=Read-IoTControl $control
        $runtime=Test-IoTEffectiveControl $control
        [pscustomobject]@{Id=$control.Id;MatchesTarget=(Test-IoTControlState $control $state);Runtime=$runtime.Status;Detail=$runtime.Detail}
    })
    $result['LiveChecks']=$checks
    if (@($checks | Where-Object { -not $_.MatchesTarget -or $_.Runtime -eq 'Failed' }).Count) { throw 'One or more post-apply live checks failed.' }
    $result.Status='AppliedPendingRebootAndWorkflowValidation'
} catch {
    $result.Status='Failed'
    $result.Error=$_.Exception.Message
    $result['ErrorLocation']=$_.ScriptStackTrace
} finally {
    $result['Finished']=Get-Date -Format o
    Save-Result
}
if ($result.Status -eq 'Failed') { exit 1 }
