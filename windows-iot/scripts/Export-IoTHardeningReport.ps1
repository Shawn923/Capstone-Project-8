#requires -Version 5.1
[CmdletBinding(DefaultParameterSetName='Plan')]
param(
    [Parameter(Mandatory,ParameterSetName='Plan')][string]$PlanPath,
    [Parameter(Mandatory,ParameterSetName='Run')][string]$RunDirectory,
    [Parameter(Mandatory)][string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'modules/Hardening.Core.psm1') -Force -DisableNameChecking
if ($PSCmdlet.ParameterSetName -eq 'Plan') {
    $plan = Get-Content -LiteralPath $PlanPath -Raw | ConvertFrom-Json
    Export-IoTHardeningHtml -Plan $plan -OutputPath $OutputPath
} else {
    $plan = Get-Content -LiteralPath (Join-Path $RunDirectory 'approved-plan.json') -Raw | ConvertFrom-Json
    $journal = Import-Clixml -LiteralPath (Join-Path $RunDirectory 'journal.xml')
    Export-IoTHardeningHtml -Plan $plan -Journal $journal -OutputPath $OutputPath
}
Write-Host "Report: $OutputPath"
