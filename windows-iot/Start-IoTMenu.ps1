#requires -Version 5.1
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-MenuPath {
    param([string]$Prompt, [switch]$Optional, [switch]$Directory, [switch]$NewFile, [string]$DefaultPath, [switch]$AllowMissing)
    if ($DefaultPath) { $Prompt += " (Enter uses $DefaultPath)" }
    $value = (Read-Host $Prompt).Trim().Trim('"')
    if (-not $value -and $DefaultPath) { $value = $DefaultPath }
    if (-not $value) {
        if ($Optional) { return $null }
        throw 'A path is required.'
    }
    if ($NewFile -or ($AllowMissing -and -not (Test-Path -LiteralPath $value))) {
        $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($value)
        if (Test-Path -LiteralPath $resolved) { throw 'Export destination already exists. Choose a new filename.' }
        if (-not (Test-Path -LiteralPath (Split-Path -Parent $resolved) -PathType Container)) { throw 'Export parent directory does not exist.' }
        return $resolved
    }
    $kind = if ($Directory) { 'Container' } else { 'Leaf' }
    if (-not (Test-Path -LiteralPath $value -PathType $kind)) { throw "Missing or incorrect path: $value" }
    return (Resolve-Path -LiteralPath $value).ProviderPath
}

function Confirm-MenuMaintenance {
    Write-Host 'This action requires an approved maintenance window.'
    return ((Read-Host 'Type MAINTENANCE to confirm the window is active; anything else cancels') -ceq 'MAINTENANCE')
}

function Read-MenuControls {
    $value = Read-Host 'Comma-separated control IDs (Enter for defaults/all eligible rollback controls)'
    if ($value.Trim()) { $value.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } }
}

function Read-HardeningSelection {
    Import-Module (Join-Path $PSScriptRoot 'modules/Hardening.Core.psm1') -Force -DisableNameChecking
    $controls = @(Get-IoTHardeningControls)
    $labels = @{
        'SMB-Guest'='Disable insecure file-sharing guest access'; 'SMB1-Server'='Disable legacy SMBv1 server'
        Firewall='Enable firewall and block inbound traffic by default'; Defender='Enable Defender real-time protection'
        UAC='Enable User Account Control'; 'UAC-Prompt'='Require administrator consent prompts'
        WDigest='Disable WDigest credential caching'; 'RDP-NLA'='Require authentication before Remote Desktop connections'
        AutoRun='Disable AutoRun'; 'Guest-Account'='Disable the built-in Guest account'; 'Security-Log'='Increase Security log capacity'
        'SMB-Signing'='Require SMB signing'; 'Account-Policy'='Set password and account lockout policy'
        'RDP-Off'='Disable Remote Desktop'; 'RA-Off'='Disable Remote Assistance'; 'RA-Policy'='Disable Remote Assistance by policy'
        'RA-Unsolicited'='Disable unsolicited Remote Assistance'; 'AutoLogon-Off'='Disable automatic sign-in'
        'LLMNR-Off'='Disable LLMNR name resolution'; 'PS-Logging'='Enable PowerShell script-block logging'
        'Defender-Signatures'='Update Defender signatures'; 'Service-Spooler'='Disable printing service'
        'Service-RemoteRegistry'='Disable Remote Registry service'; 'Service-WinRM'='Disable WinRM remote management'
    }
    $selected = @{}
    foreach ($control in $controls) { $selected[$control.Id] = [bool]$control.Default }
    $selectionPath=Join-Path $PSScriptRoot 'config/selected-controls.json'
    if (Test-Path -LiteralPath $selectionPath) {
        $saved=Get-Content -LiteralPath $selectionPath -Raw | ConvertFrom-Json
        if ($saved.SchemaVersion -ne 1 -or $saved.ControlIds -isnot [array]) { throw 'Invalid saved control selection.' }
        foreach ($id in $saved.ControlIds) { if ($id -notin $controls.Id) { throw "Unknown saved control: $id" } }
        foreach ($control in $controls) { $selected[$control.Id]=$control.Id -in $saved.ControlIds }
    }
    while ($true) {
        Write-Host "`nSelect controls to check or plan. [x] included, [ ] skipped. Nothing is applied here."
        for ($i=0; $i -lt $controls.Count; $i++) {
            $control=$controls[$i]
            $mark=if ($selected[$control.Id]) { 'x' } else { ' ' }
            $label=if ($labels.ContainsKey($control.Id)) { $labels[$control.Id] } else { $control.Id }
            Write-Host ('{0,2}. [{1}] {2}' -f ($i+1),$mark,$label)
        }
        $answer=(Read-Host 'Numbers toggle choices (e.g. 1,3); N clears all; R continues; 0 cancels').Trim()
        if ($answer -eq '0') { return }
        if ($answer -ieq 'N') { foreach ($control in $controls) { $selected[$control.Id]=$false }; continue }
        if ($answer -ieq 'R') {
            $ids=@($controls | Where-Object { $selected[$_.Id] } | Select-Object -ExpandProperty Id)
            if (-not $ids.Count) { Write-Host 'Select at least one control, or 0 to cancel.'; continue }
            [pscustomobject]@{SchemaVersion=1;ControlIds=@($ids)} | ConvertTo-Json | Set-Content -LiteralPath $selectionPath -Encoding UTF8
            Write-Host "Selection saved to $selectionPath"
            return $ids
        }
        $numbers=@($answer.Split(',') | ForEach-Object { $_.Trim() })
        $valid=$true
        foreach ($number in $numbers) {
            $index=0
            if (-not [int]::TryParse($number,[ref]$index) -or $index -lt 1 -or $index -gt $controls.Count) { $valid=$false; break }
        }
        if (-not $valid) { Write-Host 'Enter listed numbers, N, R, or 0.'; continue }
        foreach ($number in ($numbers | ForEach-Object { [int]$_ } | Select-Object -Unique)) {
            $id=$controls[$number-1].Id
            $selected[$id]=-not $selected[$id]
        }
    }
}


function Invoke-MenuScript {
    param([string]$Path, [hashtable]$Arguments)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Required script is missing: $Path" }
    # Bind arguments directly; never evaluate prompt input as code.
    $display = if ($Arguments.ContainsKey('Preflight')) {
        { $input | Format-Table -Property @{Label='Check';Expression={$_.Check};Width=28},@{Label='Status';Expression={$_.Status};Width=18},Detail -Wrap }
    } else {
        { process { $_ } }
    }
    & $Path @Arguments | & $display | Out-Host
}

function Read-MenuAction {
    while ($true) {
        Write-Host @'

Windows IoT Security Toolkit
1. Check security
2. Maintenance
3. Reports and help
4. Schedule security checks
0. Exit
'@
        switch (Read-Host 'Choose an option') {
            '0' { return '0' }
            '1' { return '1' }
            '2' {
                Write-Host @'

Maintenance - use during approved downtime or testing
1. Check readiness
2. Preview changes / save a plan
3. Apply a reviewed plan
4. Check after reboot
5. Undo changes (preview first)
0. Back
'@
                switch (Read-Host 'Choose an option (Enter goes back)') {
                    '1' { return '7' }
                    '2' { return '2' }
                    '3' { return '3' }
                    '4' { return '5' }
                    '5' { return '4' }
                    { $_ -in @('0','') } { }
                    default { Write-Host 'Choose a listed option.' }
                }
            }
            '3' {
                Write-Host "`n1. Open reports or documentation`n2. Save an HTML report`n0. Back"
                switch (Read-Host 'Choose an option (Enter goes back)') {
                    '1' { return '6' }
                    '2' { return '8' }
                    { $_ -in @('0','') } { }
                    default { Write-Host 'Choose a listed option.' }
                }
            }
            '4' { return '9' }
            default { Write-Host 'Choose an option from 0 through 4.' }
        }
    }
}

while ($true) {
    $choice = Read-MenuAction
    if ($choice -eq '0') { break }
    try {
        switch ($choice) {
            '1' {
                Write-Host "1. Quick check (6 checks; others deferred)`n2. Full check (all 28 checks; test machine or maintenance)`n0. Back"
                $scan = (Read-Host 'Choose scan (Enter = quick)').Trim()
                if ($scan -eq '2') {
                    Write-Host 'Running full maintenance verification. This collects evidence; it does not apply hardening.'
                    Invoke-MenuScript (Join-Path $PSScriptRoot 'scripts/Verify-WindowsIoT.ps1') @{ Profile = 'Maintenance' }
                } elseif ($scan -in @('','1')) {
                    Write-Host 'Running reduced ActiveOT checks. Deferred checks are available through Full check.'
                    Invoke-MenuScript (Join-Path $PSScriptRoot 'scripts/Verify-WindowsIoT.ps1') @{ Profile = 'ActiveOT' }
                } elseif ($scan -ne '0') { Write-Host 'Choose 1, 2, or 0.' }
            }
            '2' {
                $script = Join-Path $PSScriptRoot 'scripts/Harden-WindowsIoT.ps1'
                $arguments = @{}
                $ids = @(Read-HardeningSelection)
                if (-not $ids.Count) { break }
                $arguments.ControlId = $ids
                $export = Read-MenuPath 'Save plan JSON path' -NewFile -DefaultPath (Join-Path $PSScriptRoot 'config/reviewed-plan.json')
                if ($export) { $arguments.ExportPlan = $export }
                Invoke-MenuScript $script $arguments
                if ($export) { Write-Host "Plan exported to $export. Review it before applying." }
            }
            '3' {
                $plan = Read-MenuPath 'Reviewed plan JSON path' -DefaultPath (Join-Path $PSScriptRoot 'config/reviewed-plan.json') -AllowMissing
                if (-not (Test-Path -LiteralPath $plan -PathType Leaf)) {
                    Write-Host 'No plan exists yet. Confirm your controls to create a plan for review.'
                    $ids = @(Read-HardeningSelection)
                    if (-not $ids.Count) { break }
                    Invoke-MenuScript (Join-Path $PSScriptRoot 'scripts/Harden-WindowsIoT.ps1') @{ ControlId=$ids; ExportPlan=$plan }
                    Write-Host "Plan created: $plan"
                    Write-Host 'No settings were changed. Review the plan, then choose Apply a reviewed plan again.'
                    break
                }
                Write-Host "Plan: $plan"
                if ((Read-Host 'Apply this reviewed plan during the approved maintenance window? (y/N)').Trim() -in @('y','yes')) {
                    Invoke-MenuScript (Join-Path $PSScriptRoot 'scripts/Harden-WindowsIoT.ps1') @{
                        Apply = $true; MaintenanceWindow = $true; ApprovedPlan = $plan
                    }
                }
            }
            '4' {
                $run = Read-MenuPath 'Trusted hardening run directory' -Directory
                $arguments = @{ RunDirectory = $run }
                $ids = @(Read-MenuControls)
                if ($ids.Count) { $arguments.ControlId = $ids }
                # Use the recovery implementation archived with this run.
                $script = Join-Path $run 'Restore-IoTHardening.ps1'
                Invoke-MenuScript $script $arguments
                if ((Read-Host 'Preview complete. Type RESTORE to proceed; Enter returns to menu') -ceq 'RESTORE') {
                    if (Confirm-MenuMaintenance) {
                        $arguments.Apply = $true
                        $arguments.MaintenanceWindow = $true
                        Invoke-MenuScript $script $arguments
                    }
                }
            }
            '5' {
                $run = Read-MenuPath 'Trusted hardening run directory' -Directory
                $arguments = @{ RunDirectory = $run; MaintenanceWindow = $true }
                $evidence = Read-MenuPath 'Workflow evidence JSON (Enter to report pending evidence)' -Optional
                if ($evidence) { $arguments.WorkflowEvidencePath = $evidence }
                if (Confirm-MenuMaintenance) {
                    Invoke-MenuScript (Join-Path $run 'Test-IoTHardening.ps1') $arguments
                }
            }
            '6' {
                Write-Host '1. Documentation folder  2. Verification reports  3. Hardening runs'
                $destination = switch (Read-Host 'Select a folder (Enter cancels)') {
                    '1' { Join-Path $PSScriptRoot 'docs' }
                    '2' { Join-Path $PSScriptRoot 'Verification' }
                    '3' { Join-Path $env:ProgramData 'WindowsIoT-Hardening' }
                }
                if ($destination) {
                    if (-not (Test-Path -LiteralPath $destination -PathType Container)) { throw "Folder does not exist yet: $destination" }
                    Invoke-Item -LiteralPath $destination
                }
            }
            '7' {
                $ids = @(Read-HardeningSelection)
                if (-not $ids.Count) { break }
                $arguments = @{ Preflight = $true; ControlId = $ids }
                Invoke-MenuScript (Join-Path $PSScriptRoot 'scripts/Harden-WindowsIoT.ps1') $arguments
            }
            '9' {
                Write-Host 'Schedule the six Quick checks. Setup requires 64-bit Windows PowerShell running as Administrator.'
                Write-Host "1. Install daily schedule`n2. Install hourly schedule`n0. Back"
                $frequency = (Read-Host 'Choose a schedule (Enter goes back)').Trim()
                if ($frequency -in @('0','')) { break }
                $arguments = @{}
                if ($frequency -eq '1') {
                    $time = (Read-Host 'Daily local time in HH:mm (Enter for 02:00, 0 to cancel)').Trim()
                    if ($time -eq '0') { break }
                    if ($time) { $arguments.At = $time }
                } elseif ($frequency -eq '2') { $arguments.Hourly = $true }
                else { Write-Host 'Choose daily, hourly, or back.'; break }
                Invoke-MenuScript (Join-Path $PSScriptRoot 'scripts/Install-IoTVerificationTask.ps1') $arguments
                Get-ScheduledTaskInfo -TaskName 'WindowsIoT-Verification' | Select-Object NextRunTime | Format-List | Out-Host
            }
            '8' {
                $kind = Read-Host 'Report source: 1. Exported plan  2. Hardening run (Enter cancels)'
                $arguments = @{}
                if ($kind -eq '1') { $arguments.PlanPath = Read-MenuPath 'Plan JSON path' }
                elseif ($kind -eq '2') { $arguments.RunDirectory = Read-MenuPath 'Hardening run directory' -Directory }
                else { break }
                $arguments.OutputPath = Read-MenuPath 'New HTML report path' -NewFile
                Invoke-MenuScript (Join-Path $PSScriptRoot 'scripts/Export-IoTHardeningReport.ps1') $arguments
            }
        }
    } catch {
        Write-Host "Action stopped: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host 'Review the output and any run journal before retrying; completed changes are not automatically undone.'
    }
}
