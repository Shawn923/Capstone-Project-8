# Approved baselines and local alerts

The previous-run reference advances after each completed scan. An approved baseline stays fixed until an administrator approves another collection.

## Approve a reviewed collection

Review the run's summary and evidence against manufacturing requirements. Resolve Unknown checks and document accepted weaknesses. From elevated Windows PowerShell on the target device, substitute the reviewed run folder and actual reason:

```powershell
$installation = "$env:ProgramData\WindowsIoT-Verification"
& "$installation\Approve-IoTBaseline.ps1" -RunPath "$installation\State\Runs\<reviewed-run-folder>" -Reason 'Reviewed against approved manufacturing configuration, change ticket CHG-1234'
```

Approval requires a complete collection from this computer and an available monitor lock. It records the reviewer, reason, timestamp, and evidence hashes under `State\Baselines`. ActiveOT baselines cover only collected checks. Protect baseline files and manifests together.

Each run's `BaselineChanges.json` shows persistent drift. Investigate changes before approving a replacement. Prior approvals survive scheduled cleanup.

## Event alerts

In **Event Viewer ? Windows Logs ? Application**, filter by source **WindowsIoT-Verification**.

| ID | Meaning |
| --- | --- |
| 4101 | A security-relevant setting changed or a new weakness appeared. |
| 4102 | Drift from the approved baseline persists. |
| 4103 | A check is Unknown, or collection, comparison, integrity validation, or cleanup failed. |
| 4104 | The device has no approved baseline. |

```powershell
Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='WindowsIoT-Verification'; StartTime=(Get-Date).AddDays(-7) } |
    Select-Object TimeCreated,Id,LevelDisplayName,Message
```

Alerts are also written to `State\Alerts.log`. Delivery failures appear in `Failures.log`. Detect missed runs separately; a task that never starts cannot send an alert.

## Update an existing installation

From `windows-iot` in elevated PowerShell, disable monitoring and any scheduled cleanup. Wait for active runs to finish before replacing files. Preserve `State` and `config.json`.

```powershell
Disable-ScheduledTask -TaskName 'WindowsIoT-Verification'
Get-ScheduledTask -TaskName 'WindowsIoT-Verification' | Select-Object TaskName,State
```

Check script signing requirements and confirm the installed profile is ActiveOT before resuming monitoring. Copy the matching helpers and register the Application event source:

```powershell
$installation = "$env:ProgramData\WindowsIoT-Verification"
$files = @('Verify-WindowsIoT.ps1','Invoke-BoundedIoTCheck.ps1','Invoke-IoTCheckWorker.ps1','Compare-IoTEvidence.ps1','Watch-WindowsIoT.ps1','Remove-StaleIoTEvidence.ps1','Approve-IoTBaseline.ps1','Get-IoTApprovedBaseline.ps1','Get-IoTAlertPlan.ps1','Send-IoTAlert.ps1')
foreach ($file in $files) { Copy-Item -LiteralPath (Join-Path .\scripts $file) -Destination $installation -Force }
if (-not [Diagnostics.EventLog]::SourceExists('WindowsIoT-Verification')) {
    New-EventLog -LogName Application -Source 'WindowsIoT-Verification'
}
if ([Diagnostics.EventLog]::LogNameFromSourceName('WindowsIoT-Verification','.') -ne 'Application') {
    throw 'Event source is registered to a different log.'
}
Enable-ScheduledTask -TaskName 'WindowsIoT-Verification'
```

Re-enable any previously enabled cleanup task. For older installations, verify the [ActiveOT task limits](ACTIVE-OT.md) and [cleanup schedule](SCHEDULE.md).
