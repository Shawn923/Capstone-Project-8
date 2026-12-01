[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CurrentRun,
    [string]$PreviousRun
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-StableValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('o') }
    if ($Value -is [string] -or $Value -is [ValueType]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [System.Collections.IDictionary]) {
        $items = @($Value | ForEach-Object { ConvertTo-StableValue $_ } | Sort-Object { ConvertTo-Json -InputObject $_ -Depth 30 -Compress })
        return ,$items
    }
    $stable = [ordered]@{}
    foreach ($property in ($Value.PSObject.Properties | Sort-Object Name)) {
        if ($property.Name -in @('PSComputerName','RunspaceId','PSShowComputerName','CimClass','CimInstanceProperties','CimSystemProperties','RecordCount','LastBootUpTime','OwningProcess')) { continue }
        $stable[$property.Name] = ConvertTo-StableValue $property.Value
    }
    return $stable
}

function Read-Snapshot {
    param([string]$Directory,[string[]]$SkipEvidence = @())
    $summary = @(Import-Csv -LiteralPath (Join-Path $Directory 'Summary.csv'))
    if (-not $summary.Count) { throw "Empty summary: $Directory" }
    $snapshot = @{}
    foreach ($row in $summary) {
        if ($row.Check -notmatch '^[A-Za-z0-9-]+$' -or $snapshot.ContainsKey($row.Check)) { throw 'Invalid or duplicate check name.' }
        $file = Join-Path $Directory ($row.Check + '.xml')
        $evidence = $null
        if ($row.Status -notin @('Unknown','Deferred') -and $row.Check -notin $SkipEvidence) {
            if (-not (Test-Path -LiteralPath $file)) { throw "Missing evidence: $file" }
            $evidence = Import-Clixml -LiteralPath $file
            if ($row.Check -eq 'NetworkInventory') {
                $evidence = $evidence | Select-Object Adapters,Routes,WinHttpProxy
            }
        }
        $snapshot[$row.Check] = [pscustomobject]@{
            Status=$row.Status; Error=$row.Error
            Evidence=(ConvertTo-Json -InputObject (ConvertTo-StableValue $evidence) -Depth 40 -Compress)
        }
    }
    return $snapshot
}

$current = Read-Snapshot $CurrentRun
$deferredChecks = @($current.Keys | Where-Object { $current[$_].Status -eq 'Deferred' })
$previous = if ($PreviousRun) { Read-Snapshot $PreviousRun -SkipEvidence $deferredChecks } else { @{} }
$changes = @(foreach ($name in (@(@($current.Keys) + @($previous.Keys)) | Sort-Object -Unique)) {
    $before = $previous[$name]
    $after = $current[$name]
    if ($null -ne $after -and $after.Status -eq 'Deferred') { continue }
    $kind = if (-not $PreviousRun) { 'Baseline' } elseif (-not $before) { 'Added' } elseif (-not $after) { 'Removed' }
        elseif ($before.Status -ne $after.Status -or $before.Error -ne $after.Error -or $before.Evidence -cne $after.Evidence) { 'Changed' } else { 'Unchanged' }
    if ($kind -ne 'Unchanged') {
        [pscustomobject]@{ Check=$name; Change=$kind; Before=$before; After=$after }
    }
})
[pscustomobject]@{
    Time=(Get-Date -Format o); CurrentRun=$CurrentRun; PreviousRun=$PreviousRun
    BaselineCreated=(-not $PreviousRun)
    ChangeCount=$(if ($PreviousRun) { $changes.Count } else { 0 })
    UnknownChecks=@($current.Keys | Where-Object { $current[$_].Status -eq 'Unknown' } | Sort-Object)
    DeferredChecks=@($current.Keys | Where-Object { $current[$_].Status -eq 'Deferred' } | Sort-Object)
    Changes=$changes
}
