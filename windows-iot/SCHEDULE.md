# Scheduled verification and change reports

On the target Windows IoT PC, open elevated 64-bit Windows PowerShell and run from this directory:

```powershell
.\Install-IoTVerificationTask.ps1 -At '02:00'
```

This installs a daily task at 2:00 AM local time. Choose an approved idle period with `-At '23:30'`, or use `-Hourly` for an hourly schedule starting one hour after installation. Include `-ManufacturingPaths 'C:\Production\Jobs'` to inspect specific directory ACLs. `-WhatIf` previews installation. The installer does not start collection immediately.

The task runs as SYSTEM even when nobody is logged in. The installer copies only the verifier, comparison/monitor scripts, and findings into `%ProgramData%\WindowsIoT-Verification`, protected so only Administrators and SYSTEM can modify them. No hardening script is scheduled. Execution policy is not bypassed; apply your organization's script signing policy if required. SYSTEM may have different access to network directories than the logged-in operator; prefer local manufacturing paths.

The first completed collection establishes a comparison reference, not an approved secure baseline. Later completed collections compare against the preceding completed collection. Changes to status, collection errors, and normalized evidence are reported, including added/removed checks. Unknown checks remain clearly identified and cause the task to return a failure; completed reports still become the next comparison reference. If collection or comparison aborts before a report is saved, the reference remains unchanged.

Read `%ProgramData%\WindowsIoT-Verification\State\Latest.txt` for the latest result and `Latest.json` for details. Each evidence run also includes `Changes.txt` and `Changes.json`, with before/after values for changed checks. `Failures.log` records monitor errors. A detected change is a reportable result, not a task execution failure; inspect `ChangeCount` separately from Task Scheduler status. Existing findings remain listed in Summary.csv even when nothing changed. There are no email or network notifications.

Comparison ignores record order, process IDs, event log record counts, last boot time, and established TCP connections. Listener addresses/ports/process names, firewall scope, registry settings, services, software, signatures, routes, and other collected configuration remain compared. Normal activity such as signature updates, service state transitions, and ephemeral listening ports can therefore produce changes; changes do not necessarily mean a new vulnerability. Raw evidence retains the ignored fields. Only collected state is checked: this does not monitor file contents or detect every change on the PC. Evidence hashes are produced by the verifier before the monitor adds its change reports.

Task overlap is prevented, and collection has a 30-minute execution limit. The task does not wake the PC or catch up missed runs outside its schedule; default Windows power conditions can also defer execution. Check LastRunTime/LastTaskResult after installation. UWF can discard scripts, task registration, or reports after reboot; arrange persistence through approved device servicing before installation.

## Automatic retention

Scheduled monitoring removes evidence run folders older than **30 days** by default, using the collection timestamp in each folder name. Choose another period at installation, for example `-RetentionDays 90` (1–3650 days). It also removes timestamped entries older than the same cutoff from `Failures.log`, including their continuation lines. Unrecognized log entries and unrelated files are retained.

Cleanup runs at the end of each monitor invocation while its exclusive lock is held, including handled collection failures. A powered-off PC or a forcibly terminated task cannot perform cleanup; the next invocation retries. It preserves the current run, the previous comparison run, and the runs referenced by `previous-run.txt` and `Latest.json`, even when older than the cutoff. Latest reports and configuration are retained. Paths containing directory links are refused or skipped. Cleanup does not affect standalone verification output outside the scheduled State directory. Archive evidence before its retention period expires if longer-term storage is required.

For an already installed deployment, disable the task and wait for any active run to finish. Copy the updated `Watch-WindowsIoT.ps1` and new `Remove-StaleIoTEvidence.ps1` into `%ProgramData%\WindowsIoT-Verification`, then re-enable the task. Existing config files default to 30 days; optionally add a numeric `RetentionDays` property to `config.json`. Updating repository files alone does not update installed copies. The installer still refuses to overwrite an existing deployment.

Preview eligible removals without deleting anything (from this script directory):

```powershell
.\Remove-StaleIoTEvidence.ps1 -StateDirectory "$env:ProgramData\WindowsIoT-Verification\State" -RetentionDays 30 -WhatIf
```

The monitor invokes cleanup automatically under its lock. Do not manually run deleting cleanup concurrently with an active collection.

Inspect, run once during an approved idle period, or remove the schedule:

```powershell
Get-ScheduledTaskInfo -TaskName 'WindowsIoT-Verification'
Start-ScheduledTask -TaskName 'WindowsIoT-Verification'
Unregister-ScheduledTask -TaskName 'WindowsIoT-Verification'
```

Removing the task retains scripts and evidence. Installation refuses to overwrite an existing task or deployment directory. Review and preserve an existing deployment before replacing it.

Microsoft references: [scheduled task triggers](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasktrigger?view=win10-ps) and [task settings](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasksettingsset).
