[CmdletBinding()]
param([Parameter(Mandatory)][string]$StateDirectory,[string[]]$DeferredChecks = @())
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$pointer = Join-Path $StateDirectory 'approved-baseline.json'
if (-not (Test-Path -LiteralPath $pointer)) { return }
$approval = Get-Content -LiteralPath $pointer -Raw | ConvertFrom-Json
if ($approval.Id -notmatch '^[a-f0-9]{32}$' -or $approval.Computer -ne $env:COMPUTERNAME) { throw 'Invalid baseline identity or computer.' }
$directory = Join-Path (Join-Path $StateDirectory 'Baselines') $approval.Id
$item = Get-Item -LiteralPath $directory
for ($ancestor = $item; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Baseline directory must not use links.' }
}
$seen = @{}
foreach ($entry in $approval.Files) {
    if ($entry.Name -notmatch '^(Summary\.csv|run\.json|[A-Za-z0-9-]+\.xml)$' -or $seen.ContainsKey($entry.Name)) { throw 'Invalid baseline file manifest.' }
    $seen[$entry.Name] = $true
    if ($entry.Name -like '*.xml' -and [IO.Path]::GetFileNameWithoutExtension($entry.Name) -in $DeferredChecks) { continue }
    $file = Get-Item -LiteralPath (Join-Path $directory $entry.Name)
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint -or $file.PSIsContainer) { throw 'Invalid baseline file.' }
    if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $entry.Hash) { throw "Approved baseline integrity check failed: $($entry.Name)" }
}
if (-not $seen.ContainsKey('Summary.csv') -or -not $seen.ContainsKey('run.json')) { throw 'Incomplete baseline manifest.' }
foreach ($row in Import-Csv -LiteralPath (Join-Path $directory 'Summary.csv')) {
    if ($row.Status -eq 'Unknown' -or ($row.Status -ne 'Deferred' -and -not $seen.ContainsKey($row.Check + '.xml'))) { throw 'Baseline contains unknown or unhashed evidence.' }
}
[pscustomobject]@{ Directory=$directory; Approval=$approval }
