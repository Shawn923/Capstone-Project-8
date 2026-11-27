[CmdletBinding()]
param(
    [Parameter(Mandatory)][scriptblock]$Command,
    [Parameter(Mandatory)][string]$Directory,
    [ValidateRange(1,30)][int]$TimeoutSeconds = 8
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$id = [guid]::NewGuid().ToString('N')
$requestPath = Join-Path $Directory ($id + '-request.xml')
$resultPath = Join-Path $Directory ($id + '-result.xml')
@{ Command=$Command.ToString() } | Export-Clixml -LiteralPath $requestPath
$workerPath = Join-Path $PSScriptRoot 'Invoke-IoTCheckWorker.ps1'
$arguments = '-NoProfile -NonInteractive -File "{0}" -RequestPath "{1}" -ResultPath "{2}"' -f $workerPath,$requestPath,$resultPath
$worker = $null
$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    $worker = Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $arguments -WindowStyle Hidden -PassThru
    if (-not $worker.HasExited) { $worker.PriorityClass = [Diagnostics.ProcessPriorityClass]::Idle }
    if (-not $worker.WaitForExit($TimeoutSeconds * 1000)) { throw "Check exceeded its $TimeoutSeconds second worker deadline." }
    if ($worker.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $resultPath)) { throw 'Worker did not complete; inspect execution policy and available resources.' }
    $result = Import-Clixml -LiteralPath $resultPath
    $result | Add-Member -NotePropertyName ElapsedSeconds -NotePropertyValue $timer.Elapsed.TotalSeconds
    $result
} finally {
    if ($null -ne $worker) {
        if (-not $worker.HasExited) {
            try {
                $worker.Kill()
                if (-not $worker.WaitForExit(2000)) { throw 'Worker is still running.' }
            } catch { throw 'WorkerStopFailed: refusing to start additional checks because worker termination failed.' }
        }
        $worker.Dispose()
    }
}
