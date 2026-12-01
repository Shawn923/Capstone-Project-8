# Scheduled verification and change reports

On the target Windows IoT PC, open 64-bit Windows PowerShell as Administrator. From the `windows-iot` directory, run `.\Start-IoTMenu.ps1`, choose **4. Schedule security checks**, then choose daily or hourly. For a daily schedule, enter a local time or press Enter for 02:00. The menu displays the next scheduled run after installation.

To install directly from PowerShell:

```powershell
.\scripts\Install-IoTVerificationTask.ps1 -At '02:00'
```

This installs a daily ActiveOT task at 2:00 AM local time. Choose another time with `-At '23:30'`, or use `-Hourly` for an hourly schedule starting one hour after installation. ActiveOT collects six focused checks and marks 22 broader checks Deferred; see [scope and performance limits](ACTIVE-OT.md). Manufacturing paths are used only in Maintenance mode. `-WhatIf` previews installation. The installer does not start collection immediately. To retain automatic log deletion, also supply `-CleanupAt '03:00'` using a time approved for maintenance on your machine; otherwise cleanup is deferred.

The task runs as SYSTEM even when nobody is logged in. The installer copies the verifier, monitoring/baseline/alert helpers, and findings into `%ProgramData%\WindowsIoT-Verification`, protected so only Administrators and SYSTEM can modify them. It registers the `WindowsIoT-Verification` source in the Windows Application event log. No hardening script is scheduled. On devices without a configured machine execution policy, the installed task uses RemoteSigned for its own process. An explicitly restricted device policy blocks installation. AllSigned deployments require signed scripts. Device-wide policy is unchanged. SYSTEM may have different access to network directories than the logged-in operator; prefer local manufacturing paths.

The first completed collection establishes a comparison reference, not an approved secure baseline. Later completed collections compare against the preceding completed collection. Changes to status, collection errors, and normalized evidence are reported, including added/removed checks. Unknown checks appear in the report and generate a local alert. A completed scan with successful reporting returns zero even when some checks are inconclusive. Execution and reporting failures return a nonzero result. If collection or comparison aborts before a report is saved, the reference remains unchanged.

Read `%ProgramData%\WindowsIoT-Verification\State\Latest.txt` for the latest result and `Latest.json` for details. Each evidence run also includes `Changes.txt` and `Changes.json`, with before/after values for changed checks. `Failures.log` records monitor errors. When an approved baseline exists, `BaselineChanges.json` records persistent drift and the approval metadata; Latest reports show both comparison counts. A detected change is a reportable result, not a task execution failure; inspect `ChangeCount` separately from Task Scheduler status. Existing findings remain listed in Summary.csv even when nothing changed. Alerts are written locally to the Windows Application event log and `Alerts.log`; there are no email or network notifications. See [baseline approval and alerts](BASELINE-AND-ALERTS.md).

Comparison ignores record order, process IDs, event log record counts, last boot time, and established TCP connections. Listener addresses/ports/process names, firewall scope, registry settings, services, software, signatures, routes, and other collected configuration remain compared. Normal activity such as signature updates, service state transitions, and ephemeral listening ports can therefore produce changes; changes do not necessarily mean a new vulnerability. Raw evidence retains the ignored fields. Only collected state is checked: this does not monitor file contents or detect every change on the PC. Evidence hashes are produced by the verifier before the monitor adds its change reports.

Task overlap is prevented, and new monitoring tasks have a three-minute scheduler execution limit and priority 9. ActiveOT uses sequential Idle-priority workers with eight-second check deadlines and a 60-second collection budget. The task does not wake the PC or catch up missed runs outside its schedule; default Windows power conditions can also defer execution. Check LastRunTime/LastTaskResult after installation. UWF can discard scripts, task registration, or reports after reboot; arrange persistence through approved device servicing before installation.

## Automatic retention

Scheduled monitoring removes evidence run folders older than **30 days** by default, using the collection timestamp in each folder name. Choose another period at installation, for example `-RetentionDays 90` (1–3650 days). It also removes timestamped entries older than the same cutoff from `Failures.log` and `Alerts.log`, including their continuation lines. Unrecognized log entries and unrelated files are retained. Approved baseline snapshots and approval records live separately in `State\Baselines` and are retained until explicitly archived/removed by an administrator. Windows event log retention follows the existing Application log policy; the script does not clear that log.

Cleanup runs only through a separate `-CleanupOnly` monitor invocation under the exclusive lock, either manually during maintenance or via the optional daily cleanup task created with `-CleanupAt`. Regular monitoring never deletes evidence. A powered-off PC or forcibly terminated task cannot complete cleanup; a later cleanup invocation retries. It preserves the runs referenced by `previous-run.txt` and `Latest.json`, even when older than the cutoff. Latest reports and configuration are retained. Paths containing directory links are refused or skipped. Cleanup does not affect standalone output outside State. Archive evidence before expiration if longer-term storage is required.

For an already installed deployment, follow the [update instructions](BASELINE-AND-ALERTS.md#update-an-existing-installation), which include every required helper and event source registration. Existing config files default to 30 days; optionally add a numeric `RetentionDays` property to `config.json`. Updating repository files alone does not update installed copies. The installer still refuses to overwrite an existing deployment.

Preview eligible removals without deleting anything (from the `windows-iot` directory):

```powershell
.\scripts\Remove-StaleIoTEvidence.ps1 -StateDirectory "$env:ProgramData\WindowsIoT-Verification\State" -RetentionDays 30 -WhatIf
```

Prefer the monitor's `-CleanupOnly` entry point, which acquires the lock. Do not invoke the deleting cleanup helper directly while collection is active.

Inspect, run once during an approved idle period, or remove the schedule:

```powershell
Get-ScheduledTaskInfo -TaskName 'WindowsIoT-Verification'
Start-ScheduledTask -TaskName 'WindowsIoT-Verification'
Unregister-ScheduledTask -TaskName 'WindowsIoT-Verification'
```

Removing the task retains scripts and evidence. If installed, remove `WindowsIoT-Verification-Cleanup` separately when decommissioning. Installation refuses to overwrite an existing task or deployment directory. Review and preserve an existing deployment before replacing it.

Microsoft references: [scheduled task triggers](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasktrigger?view=win10-ps) and [task settings](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasksettingsset).
