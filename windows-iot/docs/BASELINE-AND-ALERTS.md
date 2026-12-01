# Approved baselines and local alerts

The monitor now compares each collection against both the previous completed run and a separately approved configuration. The previous-run reference advances automatically; the approved baseline never does. Event alerts stay on the PC, with no outbound connections.

## Approve a reviewed collection

Install using `Install-IoTVerificationTask.ps1`, allow a collection to finish, then review its `Summary.csv`, individual evidence, and manufacturing requirements. Approval records acceptance of that specific configuration, not proof of security or compliance. Findings and Review results may be accepted by the reviewer with a documented reason; Unknown checks must be resolved before approval.

From elevated Windows PowerShell on the target PC, select the actual reviewed run folder:

```powershell
$installation = "$env:ProgramData\WindowsIoT-Verification"
& "$installation\Approve-IoTBaseline.ps1" -RunPath "$installation\State\Runs\<reviewed-run-folder>" -Reason 'Reviewed against approved manufacturing configuration, change ticket CHG-1234'
```

The command shares the monitor lock and refuses concurrent collection. Retry when an active collection finishes. It records reviewer identity, timestamp, reason, source run, computer name, and SHA-256 hashes. It copies the required evidence into `State\Baselines\<approval-ID>` and updates `State\approved-baseline.json`. Evidence from another computer and incomplete collections are rejected. No baseline is automatically approved, including the first run.

The monitor validates hashes for the selected baseline evidence, summary and metadata before comparing. Missing or altered selected evidence produces a failure alert instead of silently accepting a new baseline. ActiveOT intentionally skips Deferred checks and their baseline files; these are not verified for drift or integrity. An ActiveOT approval records a partial baseline with its deferred checks listed. The installed directory ACL protects baseline files from ordinary users; hashes are not signatures and do not defend against an administrator modifying both evidence and its manifest.

`BaselineChanges.json` in each completed run shows before/after evidence relative to the approved configuration. `Latest.txt` and `Latest.json` show its drift count. A change remains visible against this baseline even when the previous-run change count returns to zero. After investigating and accepting an authorized change, run the same approval command against a newly reviewed collection. Prior approval snapshots remain available for audit and are outside automatic log cleanup.

## Event alerts

Open **Event Viewer > Windows Logs > Application**, filtering by source **WindowsIoT-Verification**:

| Event ID | Level | Meaning |
| --- | --- | --- |
| 4101 | Warning | A security-relevant check changed, or a check newly reported Finding. Initial findings also alert on the first collection. |
| 4102 | Warning | Evidence differs from the approved baseline. Repeats every completed run while drift persists. |
| 4103 | Error | A check is Unknown, collection/comparison failed, baseline integrity failed, or cleanup failed. |
| 4104 | Warning | No approved baseline exists. Repeats until one is explicitly approved. |

Security-relevant changes include Defender protection, firewall profiles/rules, SMB, registry security policies, accounts and groups, services/listeners, encryption/boot protection, application control, auditing/log settings, directory ACLs, and UWF. For grouped Review checks, any evidence change triggers review rather than trying to infer whether it is harmful. Expected signature version changes alone do not trigger 4101, but a newly stale signature does. Approved-baseline drift includes all compared evidence, so authorized updates can trigger 4102. This is configuration monitoring, not malware detection.

Alerts include the computer, timestamp, event ID, a brief explanation, and affected check names, rather than raw configuration or passwords. They are also appended to `State\Alerts.log`, subject to the configured retention period. Event log delivery failure is recorded in `Failures.log` and makes the task fail. The local copy remains available; there is no durable delivery retry queue. Event log policy controls Application log retention independently of evidence cleanup.

View recent alerts:

```powershell
Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='WindowsIoT-Verification'; StartTime=(Get-Date).AddDays(-7) } |
    Select-Object TimeCreated,Id,LevelDisplayName,Message
```

There are no desktop popups, email, or webhooks. Use the event source with an already approved Windows Event Forwarding/monitoring configuration if centralized notification is needed. The monitor does not install forwarding or modify network rules. A script that never starts, a powered-off PC, or a missing/unwritable State directory cannot reliably generate its own local alert; external missed-run monitoring remains separate work.

## Update an existing installation

Run from the repository's `windows-iot` directory in elevated Windows PowerShell. Disable the task and wait for any running instance to finish:

```powershell
Disable-ScheduledTask -TaskName 'WindowsIoT-Verification'
Get-ScheduledTask -TaskName 'WindowsIoT-Verification' | Select-Object TaskName,State
```

Once its state is no longer Running, copy the updated helpers and register the event source. Keep the installed State directory and config.json intact:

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

Configs without Profile default to ActiveOT. Change an explicit Maintenance profile to ActiveOT before active use. While the task is disabled, update its settings to match the new defaults using `Set-ScheduledTask -TaskName 'WindowsIoT-Verification' -Settings (New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -Priority 9 -ExecutionTimeLimit (New-TimeSpan -Minutes 3))`. Regular monitoring no longer performs cleanup: schedule the installed monitor with `-CleanupOnly` at an approved maintenance time or run it manually then. On a fresh deployment the installer handles the worker files, priority and optional `-CleanupAt` task. Script signing requirements still apply to updated files.

Validation used synthetic evidence and a mocked event-log writer: approval, persistent drift, unchanged configuration, unknown checks, aborted collection, delivery failure, integrity mismatch, explicit reapproval, and retention were exercised. No real event source, event entries, baseline approval, or scheduled task was installed during development.

Microsoft references: [Write-EventLog](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/write-eventlog?view=powershell-5.1) and [New-EventLog](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/new-eventlog?view=powershell-5.1).
