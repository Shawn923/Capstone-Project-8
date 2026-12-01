# Lower-impact monitoring during active operation

Verification now defaults to `ActiveOT`. This is a reduced collection profile designed to limit interference, not a certification that it is safe for every controller or real-time workload. The hardening script still changes security configuration and belongs in an approved maintenance window.

```powershell
.\scripts\Verify-WindowsIoT.ps1
```

ActiveOT collects six checks: Defender protection, Defender signature age, firewall profile defaults, selected registry security policies, SMB server configuration, and SMB client configuration. It performs no network probing, file-content scanning, policy export, firmware access, optional-feature servicing queries, or manufacturing-folder traversal. Firewall exceptions, groups, application control, software inventory, routes/listeners, event log inventory, account policy, boot/encryption, and other broader checks are marked **Deferred**, not Pass. Registry policy evidence remains a Review requiring interpretation.

Controls on collection:

- One hidden PowerShell worker at a time, with Idle CPU priority. The caller's interactive process priority is unchanged.
- An eight-second deadline per worker, including startup; a timed-out worker is terminated. No automatic retries. Killing a client does not guarantee a Windows service/provider has cancelled all work on its behalf.
- A 60-second budget for starting/waiting on ActiveOT checks and a 500 ms pause between checks. Final report writing, OS delays and worker shutdown can extend total elapsed time; this is not a hard real-time bound.
- A local fixed evidence drive, no network/linked output paths, and at least 2 GiB free space before collection. A low-space failure stops collection instead of deleting files during operation.
- No evidence deletion during monitoring. Cleanup is a separate maintenance action or task.
- Task Scheduler runs new monitoring tasks at priority 9, prevents overlapping task instances, and imposes a three-minute task execution limit. The monitor also holds an exclusive lock shared with baseline approval and cleanup.

Idle priority lowers CPU scheduling preference; it does not cap CPU, memory or disk usage. PowerShell startup and Windows providers consume resources, and provider services do not inherit the worker's priority. No machine process priorities, services, firewall rules or hardware settings are modified. Reports contain per-check wall time, worker CPU time and peak worker working set; timed-out workers may lack CPU/memory metrics.

Standalone ActiveOT collection can run without elevation. Its evidence directory grants the current user access in addition to SYSTEM and Administrators. Checks that require unavailable privileges become Unknown. Scheduled monitoring continues to run as SYSTEM from the protected installation. Non-elevated collection cannot certify the privileged scheduled path.

Optional standalone limits:

```powershell
.\scripts\Verify-WindowsIoT.ps1 -Profile ActiveOT -CheckTimeoutSeconds 5 -CollectionBudgetSeconds 45 -CheckDelayMilliseconds 1000
```

Use the full inventory only during approved downtime, from elevated Windows PowerShell:

```powershell
.\scripts\Verify-WindowsIoT.ps1 -Profile Maintenance -ManufacturingPaths 'C:\Production\Jobs'
```

Maintenance retains the full collection logic; ActiveOT worker deadlines and pacing do not apply to it. `-ListChecks` displays which checks are selected for the chosen profile. Comparisons report DeferredChecks and skip their evidence, including old full-baseline XML imports. Approved baseline hashes are checked only for selected evidence plus the summary and metadata on an ActiveOT run. Deferred checks are not assessed for drift or integrity. An approved ActiveOT baseline is therefore a partial baseline; it does not replace periodic full maintenance assessments.

## Schedule and retention

For daily monitoring plus automatic 30-day retention cleanup, specify a cleanup time within a real maintenance window:

```powershell
.\scripts\Install-IoTVerificationTask.ps1 -At '02:00' -CleanupAt '03:00' -RetentionDays 30
```

The times are examples, not a claim the machine is idle overnight. `-CleanupAt` creates a separate `WindowsIoT-Verification-Cleanup` task with a five-minute scheduler limit. It performs cleanup only, without collection, and uses the same exclusive lock. It does not detect whether equipment is idle. If no cleanup time is supplied, automatic deletion is deferred and the installer warns you. Run cleanup manually during maintenance if needed:

```powershell
& "$env:ProgramData\WindowsIoT-Verification\Watch-WindowsIoT.ps1" -ConfigPath "$env:ProgramData\WindowsIoT-Verification\config.json" -CleanupOnly
```

Cleanup may be partially completed if Windows stops it at its time limit; it retries remaining expired runs next time. Current comparison references and approved baselines remain protected. A skipped/failed cleanup can cause disk growth, and collection stops at its free-space threshold. Existing installations require updated files; follow BASELINE-AND-ALERTS.md. Configurations without a Profile property now use ActiveOT. If an existing config explicitly says Maintenance, change it to ActiveOT before scheduling active use.

## Local validation

On November 26, 2026, two actual non-elevated collections were run on the development PC using Windows PowerShell 5.1. The second completed in **12.4 seconds**, collected all six selected checks without Unknown results, and reported **22 Deferred** checks. It detected no changes against the first run. Workers used about **9.7 CPU seconds in total**, with **136.7 MiB maximum peak worker working set**; evidence occupied about **99 KB**. These measurements exclude Windows provider-service resource usage and are not resource guarantees.

The first run exposed a hash-manifest enumeration bug, fixed and verified on the second run. Synthetic tests verified worker timeout/termination, no lingering worker, Idle priority, network-output rejection, persistent baseline drift, approval, integrity validation, failure alerts and retention. No hardening changes, scheduled tasks, event source registration or hardware operations were performed. Event delivery was mocked because this session is not elevated. The repository's ignored Verification directory contains local evidence; it is not committed.

Validate one collection on the intended equipment with the operator watching application responsiveness and control timing, then select an appropriate cadence. The tests here did not measure production interlocks, cycle jitter or machine-control latency.

Microsoft explains CPU priority limits for background I/O in [SetPriorityClass](https://learn.microsoft.com/en-us/windows/desktop/api/processthreadsapi/nf-processthreadsapi-setpriorityclass); task settings are documented in [New-ScheduledTaskSettingsSet](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasksettingsset).
