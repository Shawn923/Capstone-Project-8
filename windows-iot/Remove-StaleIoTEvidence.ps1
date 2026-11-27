#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory)][string]$StateDirectory,
    [ValidateRange(1,3650)][int]$RetentionDays = 30,
    [string[]]$PreserveRuns = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$state = Get-Item -LiteralPath $StateDirectory
if (-not $state.PSIsContainer -or $state.PSProvider.Name -ne 'FileSystem') { throw 'Expected a filesystem state directory.' }
for ($ancestor = $state; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Cleanup refuses state paths containing reparse points.' }
}
$cutoff = (Get-Date).AddDays(-$RetentionDays)
$protected = @($PreserveRuns)
$pointer = Join-Path $state.FullName 'previous-run.txt'
if (Test-Path -LiteralPath $pointer) { $protected += (Get-Content -LiteralPath $pointer -Raw).Trim() }
$latest = Join-Path $state.FullName 'Latest.json'
if (Test-Path -LiteralPath $latest) {
    $report = Get-Content -LiteralPath $latest -Raw | ConvertFrom-Json
    $protected += $report.CurrentRun
    $protected += $report.PreviousRun
}
$protected = @($protected | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') })
$runsPath = Join-Path $state.FullName 'Runs'
if (Test-Path -LiteralPath $runsPath) {
    $runs = Get-Item -LiteralPath $runsPath
    if (-not $runs.PSIsContainer -or ($runs.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Runs must be a real directory, not a link.' }
    foreach ($directory in Get-ChildItem -LiteralPath $runs.FullName -Directory -Force) {
        if ($directory.Name -notmatch '^\d{8}-\d{6}-[a-f0-9]{8}$') { continue }
        if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        $created = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($directory.Name.Substring(0,15),'yyyyMMdd-HHmmss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$created)) { continue }
        if ($created -ge $cutoff -or $directory.FullName -in $protected) { continue }
        $resolved = (Resolve-Path -LiteralPath $directory.FullName).ProviderPath
        if (-not $resolved.StartsWith($runs.FullName.TrimEnd('\') + '\',[StringComparison]::OrdinalIgnoreCase) -or
            [IO.Path]::GetDirectoryName($resolved) -ne $runs.FullName) { throw "Cleanup path escaped Runs: $resolved" }
        $pending = New-Object 'System.Collections.Generic.Stack[string]'
        $pending.Push($resolved)
        $hasLink = $false
        while ($pending.Count -gt 0) {
            foreach ($child in Get-ChildItem -LiteralPath $pending.Pop() -Force) {
                if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { $hasLink = $true; break }
                if ($child.PSIsContainer) { $pending.Push($child.FullName) }
            }
            if ($hasLink) { break }
        }
        if ($hasLink) { Write-Warning "Skipping evidence containing a link: $resolved"; continue }
        if ($PSCmdlet.ShouldProcess($resolved, 'Delete expired evidence run')) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
foreach ($logName in @('Failures.log','Alerts.log')) {
    $logPath = Join-Path $state.FullName $logName
    if (Test-Path -LiteralPath $logPath) {
        if ((Get-Item -LiteralPath $logPath).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Log must not be a link.' }
        $retained = New-Object 'System.Collections.Generic.List[string]'
        $keepEntry = $true
        $removed = $false
        foreach ($line in Get-Content -LiteralPath $logPath -Encoding UTF8) {
            if ($line -match '^(\d{4}-\d{2}-\d{2}T\S+)\s') {
                $timestamp = [datetimeoffset]::MinValue
                $keepEntry = -not [datetimeoffset]::TryParse($Matches[1],[ref]$timestamp) -or $timestamp -ge $cutoff
            }
            if ($keepEntry) { $retained.Add($line) } else { $removed = $true }
        }
        if ($removed -and $PSCmdlet.ShouldProcess($logPath,'Remove expired timestamped log entries')) {
            $temporary = Join-Path $state.FullName ('retention-' + [guid]::NewGuid().ToString('N') + '.tmp')
            [IO.File]::WriteAllLines($temporary,$retained.ToArray(),(New-Object Text.UTF8Encoding($true)))
            Move-Item -LiteralPath $temporary -Destination $logPath -Force
        }
    }
}
