# Monitoring during active operation

**Quick check (ActiveOT)** reads Defender protection and signature age, firewall profiles, registry policies, and SMB server and client settings. It defers 22 checks. Collection stays local and avoids network probes and manufacturing-folder traversal.

## Operating limits

| Resource | Default behavior |
| --- | --- |
| CPU and time | One idle-priority worker at a time, eight seconds per check, a 500 ms pause between checks, and a 60-second collection budget. |
| Storage | Local fixed drive with at least 2 GiB free before starting. Regular monitoring retains evidence. |
| Scheduler | SYSTEM account, priority 9, overlapping runs ignored, three-minute execution limit. A lock coordinates collection, cleanup, and baseline approval. |

Worker timeouts can leave Windows providers finishing work. Idle priority does not cap memory or disk use. Report writing can extend the elapsed time beyond the collection budget. A standalone run can use an ordinary account, but inaccessible checks return Unknown.

For a shorter standalone collection budget:

```powershell
.\scripts\Verify-WindowsIoT.ps1 -Profile ActiveOT -CheckTimeoutSeconds 5 -CollectionBudgetSeconds 45 -CheckDelayMilliseconds 1000
```

## Local validation

On the development PC, one six-check run took 12.4 seconds, used about 9.7 worker CPU seconds, peaked at 136.7 MiB for one worker, and wrote about 99 KB. These historical measurements exclude provider-service usage. A separate clock-triggered test verified the SYSTEM scheduling path.

Before enabling recurring checks on equipment, run one representative collection with the operator watching cycle timing, HMI response, alarms, and communications. Choose a cadence within site limits. Reserve full scans and hardening for approved maintenance windows.

See [verification](VERIFY.md) for scan commands and [scheduling](SCHEDULE.md) for installation and cleanup.
