#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$StateDirectory,
    [Parameter(Mandatory)][ValidateSet(4101,4102,4103,4104)][int]$EventId,
    [Parameter(Mandatory)][string]$Message,
    [string[]]$Checks = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$payload = [pscustomobject]@{
    Time=(Get-Date -Format o); Computer=$env:COMPUTERNAME; EventId=$EventId
    Message=$Message; Checks=@($Checks | Sort-Object -Unique)
}
$json = $payload | ConvertTo-Json -Depth 5 -Compress
"$($payload.Time) $json" | Add-Content -LiteralPath (Join-Path $StateDirectory 'Alerts.log') -Encoding UTF8
$failures = New-Object 'System.Collections.Generic.List[string]'
try {
    $entryType = if ($EventId -eq 4103) { 'Error' } else { 'Warning' }
    Write-EventLog -LogName Application -Source 'WindowsIoT-Verification' -EventId $EventId -EntryType $entryType -Message $json
} catch { $failures.Add('Windows Application event log delivery failed.') }
if ($failures.Count) {
    $failure = $failures -join ' '
    "$(Get-Date -Format o) $failure" | Add-Content -LiteralPath (Join-Path $StateDirectory 'Failures.log') -Encoding UTF8
    throw $failure
}
