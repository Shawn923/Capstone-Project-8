# Offline verification

Copy the complete `windows-iot` folder to a local fixed drive. From that directory in 64-bit Windows PowerShell 5.1, choose **Check security** in the menu or run:

```powershell
.\scripts\Verify-WindowsIoT.ps1
```

The default Quick check uses the [ActiveOT profile](ACTIVE-OT.md). List checks without collecting evidence:

```powershell
.\scripts\Verify-WindowsIoT.ps1 -ListChecks
```

For all 28 checks, use an administrator session during approved downtime. Replace the example paths with approved manufacturing folders and a local evidence destination:

```powershell
.\scripts\Verify-WindowsIoT.ps1 -Profile Maintenance -ManufacturingPaths 'C:\Production\Jobs','D:\CAD' -OutputRoot 'D:\AuditEvidence'
```

## Read the results

Start with `Summary.csv` or `Summary.json` in the run directory (default parent: `Verification`). Each row lists the status, evidence file, error, and scope of the check.

| Status | Meaning |
| --- | --- |
| Pass | The observed setting meets the stated check. |
| Vulnerable | Evidence shows a weakness in the checked control. |
| Unknown | Evidence is inconclusive, or collection failed. Inspect the error and limitation. |
| Deferred | Quick check skipped this control. |

Registry policies are graded individually in `RegistryPolicies.txt`. USB storage is informational because acceptable use depends on site policy. Full scans query the local Windows Update cache. An unavailable or empty cache leaves patch coverage Unknown. Default checks allow two days for signature age and require a minimum password length of 14 with a lockout threshold of 1?10.

Per-check text files contain readable evidence. XML preserves nested data for `Import-Clixml`. `FindingCoverage.csv` maps source findings to checks when the findings file is available. `run.json` records collection settings and `SHA256.csv` covers top-level evidence files. Protect the manifest and reports, which contain sensitive device and network metadata.

For before/after comparisons and change alerts, see [scheduled verification](SCHEDULE.md).
