#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ResultPath,[string[]]$ManufacturingPaths=@())
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$result=[ordered]@{Status='Running';RunDirectory=$null;Checks=@();Error=$null}
$result | ConvertTo-Json | Set-Content -LiteralPath $ResultPath -Encoding UTF8
try {
    $run=& (Join-Path $root 'scripts/Verify-WindowsIoT.ps1') -Profile Maintenance -ManufacturingPaths $ManufacturingPaths -PassThru
    $result.RunDirectory=$run
    $result.Checks=@(Import-Csv -LiteralPath (Join-Path $run 'Summary.csv'))
    $result.Status='Completed'
} catch { $result.Status='Failed';$result.Error=$_.Exception.Message }
finally { $result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ResultPath -Encoding UTF8 }
if ($result.Status -eq 'Failed') { exit 1 }
