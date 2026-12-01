# Schedule security checks

On the target PC, open **64-bit Windows PowerShell 5.1 as Administrator** in `windows-iot`. Run `.\Start-IoTMenu.ps1`, choose **4. Schedule security checks**, then choose daily or hourly. Daily defaults to 02:00 local time. The installer displays the next run time; the first collection starts on schedule.

To install from PowerShell:

```powershell
.\scripts\Install-IoTVerificationTask.ps1 -At '02:00'
```

Use `-Hourly` for hourly checks starting one hour after installation, or `-WhatIf` to preview. The task runs the six [ActiveOT checks](ACTIVE-OT.md) as SYSTEM from an administrator-protected copy under `%ProgramData%\WindowsIoT-Verification`. It does not wake the device or catch up missed runs. If machine execution policy is unconfigured, the task uses RemoteSigned for its process. Explicit device restrictions and signing requirements apply.

## Check a run

```powershell
Get-ScheduledTaskInfo -TaskName 'WindowsIoT-Verification'
Get-Content "$env:ProgramData\WindowsIoT-Verification\State\Latest.txt"
```

To run once during an approved idle period, use `Start-ScheduledTask -TaskName 'WindowsIoT-Verification'`. In `State`, `Latest.json` identifies the completed report. Each run includes `Summary.csv` and `Changes.json`. The first run creates a comparison reference; later runs compare with the previous completed run. [Approved baselines](BASELINE-AND-ALERTS.md) track drift separately.

A completed run can return zero with Vulnerable or inconclusive results. Read the summary for verdicts. Execution, collection, or reporting errors can return a nonzero result. Inspect `Failures.log`, `Alerts.log`, and the Windows Application log.

## Automatic retention

For daily cleanup during an approved maintenance period, add `-CleanupAt '03:00'` at installation. Retention defaults to 30 days; set `-RetentionDays` to 1?3650. Without a cleanup schedule, invoke the installed monitor with its config and `-CleanupOnly` during maintenance. Cleanup preserves referenced runs and approved baselines. Preview eligible removals:

```powershell
.\scripts\Remove-StaleIoTEvidence.ps1 -StateDirectory "$env:ProgramData\WindowsIoT-Verification\State" -RetentionDays 30 -WhatIf
```

An existing install needs the [update procedure](BASELINE-AND-ALERTS.md#update-an-existing-installation). To decommission, use `Unregister-ScheduledTask -TaskName 'WindowsIoT-Verification'` and remove the separate cleanup task if installed. Scripts and evidence remain on disk. On write-filtered devices, arrange persistence before installation.
