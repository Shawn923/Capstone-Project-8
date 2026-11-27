#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RequestPath,[Parameter(Mandatory)][string]$ResultPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$process = [Diagnostics.Process]::GetCurrentProcess()
$process.PriorityClass = [Diagnostics.ProcessPriorityClass]::Idle
function Read-RegistryValue {
    param([string]$Path,[string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    (Get-Item -LiteralPath $Path).GetValue($Name,$null)
}
$result = [ordered]@{ Success=$false; Data=$null; Error=''; CpuSeconds=0; PeakWorkingSetBytes=0; Priority='Idle' }
try {
    $request = Import-Clixml -LiteralPath $RequestPath
    $result.Data = & ([scriptblock]::Create($request.Command))
    $result.Success = $true
} catch { $result.Error = $_.Exception.Message }
$process.Refresh()
$result.CpuSeconds = $process.TotalProcessorTime.TotalSeconds
$result.PeakWorkingSetBytes = $process.PeakWorkingSet64
[pscustomobject]$result | Export-Clixml -LiteralPath $ResultPath -Depth 12
