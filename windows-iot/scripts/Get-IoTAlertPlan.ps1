[CmdletBinding()]
param(
    [Parameter(Mandatory)]$PreviousReport,
    $BaselineReport
)
Set-StrictMode -Version Latest
$importantChecks = @('DefenderProtection','FirewallProfiles','BitLocker','TPM','SecureBoot','RegistryPolicies','SmbServer','SmbClient','Shares','GuestAccount','LocalGroups','AccountPolicy','Services','ListeningPorts','InboundFirewallRules','AppLocker','CodeIntegrity','EventLogs','AuditPolicy','ManufacturingACLs','UnifiedWriteFilter')
$important = @($PreviousReport.Changes | Where-Object {
    ($_.Change -ne 'Baseline' -and $_.Check -in $importantChecks) -or
    ($null -ne $_.After -and $_.After.Status -in @('Finding','Vulnerable') -and ($null -eq $_.Before -or $_.Before.Status -notin @('Finding','Vulnerable')))
} | Select-Object -ExpandProperty Check)
if ($important.Count) {
    [pscustomobject]@{ EventId=4101; Message='Security-relevant configuration changed or a new finding was detected. Review local evidence; changes can be authorized.'; Checks=$important }
}
if ($null -eq $BaselineReport) {
    [pscustomobject]@{ EventId=4104; Message='No approved baseline is configured. Previous-run comparison alone does not establish an approved configuration.'; Checks=@() }
} elseif ($BaselineReport.ChangeCount -gt 0) {
    [pscustomobject]@{ EventId=4102; Message='Configuration differs from the approved baseline. Review BaselineChanges.json; this drift remains reportable until resolved or explicitly approved.'; Checks=@($BaselineReport.Changes | Select-Object -ExpandProperty Check) }
}
