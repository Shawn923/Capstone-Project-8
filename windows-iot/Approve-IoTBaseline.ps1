#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory)][string]$RunPath,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Reason,
    [string]$StateDirectory = "$env:ProgramData\WindowsIoT-Verification\State"
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$state = Get-Item -LiteralPath $StateDirectory
$source = Get-Item -LiteralPath $RunPath
foreach ($directory in @($state,$source)) {
    for ($ancestor = $directory; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Approval refuses paths containing links.' }
    }
}
$lock = [IO.File]::Open((Join-Path $state.FullName 'monitor.lock'),'OpenOrCreate','ReadWrite','None')
try {
    $metadata = Get-Content -LiteralPath (Join-Path $source.FullName 'run.json') -Raw | ConvertFrom-Json
    if ($metadata.Computer -ne $env:COMPUTERNAME) { throw 'Approve a collection from this computer only.' }
    if (-not (Test-Path -LiteralPath (Join-Path $source.FullName 'Summary.json'))) { throw 'Select a completed verification run.' }
    $validation = & (Join-Path $PSScriptRoot 'Compare-IoTEvidence.ps1') -CurrentRun $source.FullName
    if ($validation.UnknownChecks.Count) { throw 'Cannot approve a baseline with Unknown checks. Resolve collection errors and collect again.' }
    if (-not $PSCmdlet.ShouldProcess($source.FullName,'Approve this reviewed configuration as the persistent baseline')) { return }
    $id = [guid]::NewGuid().ToString('N')
    $destination = Join-Path (Join-Path $state.FullName 'Baselines') $id
    if (Test-Path -LiteralPath (Join-Path $state.FullName 'Baselines')) {
        if ((Get-Item -LiteralPath (Join-Path $state.FullName 'Baselines')).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Baselines must not be a link.' }
    }
    New-Item -ItemType Directory -Path $destination | Out-Null
    $names = @('Summary.csv','run.json') + @((Import-Csv -LiteralPath (Join-Path $source.FullName 'Summary.csv')) | Where-Object Status -ne 'Deferred' | ForEach-Object { $_.Check + '.xml' })
    $manifest = @(foreach ($name in $names) {
        $file = Get-Item -LiteralPath (Join-Path $source.FullName $name)
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Evidence files must not be links.' }
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $destination $name)
        [pscustomobject]@{ Name=$name; Hash=(Get-FileHash -LiteralPath (Join-Path $destination $name) -Algorithm SHA256).Hash }
    })
    $approval = [pscustomobject]@{
        Id=$id; Computer=$env:COMPUTERNAME; ApprovedAt=(Get-Date -Format o)
        ApprovedBy=[Security.Principal.WindowsIdentity]::GetCurrent().Name
        Reason=$Reason; SourceRun=$source.FullName; Files=$manifest; DeferredChecks=@($validation.DeferredChecks)
    }
    $approval | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $destination 'approval.json') -Encoding UTF8
    $temporary = Join-Path $state.FullName ('approval-' + $id + '.tmp')
    $approval | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $temporary -Encoding UTF8
    Move-Item -LiteralPath $temporary -Destination (Join-Path $state.FullName 'approved-baseline.json') -Force
    Write-Host "Approved baseline $id. It will not advance automatically."
} finally { $lock.Dispose() }
