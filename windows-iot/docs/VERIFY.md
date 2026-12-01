# Verify the Windows IoT findings

For recurring collection and comparison reports, see [Scheduled verification](SCHEDULE.md).

Run `Verify-WindowsIoT.ps1` from 64-bit Windows PowerShell 5.1 on the target device. The default is now the reduced **ActiveOT** profile; see [limits and local test results](ACTIVE-OT.md). Full collection requires `-Profile Maintenance` and elevation during approved downtime:

```powershell
.\scripts\Verify-WindowsIoT.ps1
```

To include the actual authorized manufacturing directories and choose an evidence destination:

```powershell
.\scripts\Verify-WindowsIoT.ps1 -Profile Maintenance -ManufacturingPaths 'C:\Production\Jobs','D:\CAD' -OutputRoot 'D:\AuditEvidence'
```

Replace the example directories with real paths. Preview the inventory of checks without elevation or collection:

```powershell
.\scripts\Verify-WindowsIoT.ps1 -ListChecks
```

Copy the complete `windows-iot` folder to a local fixed drive before running the menu on a disconnected device. Both profiles work without internet access. The full scan uses the local Windows Update cache. If the cache is missing or unavailable, Hotfixes reports Unknown and retains the installed patch inventory.

ActiveOT reads Defender, firewall profile, SMB, and registry configuration. The Maintenance profile additionally uses commands such as `Get-BitLockerVolume`, `Confirm-SecureBootUEFI`, `secedit /export`, `auditpol /get`, `Get-NetTCPConnection`, and `Get-AppLockerPolicy`. Neither profile changes security configuration, scans remote hosts, queries online update services, installs software, or reboots. Evidence access is limited to Administrators/SYSTEM and, for a non-elevated ActiveOT run, the collecting user. Windows utilities may also write normal diagnostic logs.

Each timestamped run contains:

- `Summary.csv` and `Summary.json`: check status, evidence filename, errors, and limitations.
- Per-check `.txt` files: the command/script block run and readable output, or an error, for selected checks only.
- Per-check `.xml` files: structured PowerShell output; use `Import-Clixml` to inspect nested data such as firewall filters and share permissions.
- `local-security-policy.inf`: exported local security policy in Maintenance mode only, without account passwords.
- `FindingCoverage.csv`: every row of the supplied `Findings.csv`, linked to evidence checks or marked for manual verification. Override the source with `-FindingsPath`; this report is omitted if that file is absent.
- `run.json` and `SHA256.csv`: collection metadata and file hashes. Hashes detect later changes only when the manifest itself is protected; they are not a digital signature.

`Pass` means only the specified local predicate passed. `Vulnerable` indicates an observed weakness in the stated local control. `Unknown` means the evidence is inconclusive or collection failed. Inventory-only checks require additional evidence to determine exposure. `Deferred` means intentionally not collected in ActiveOT, never a pass. Individual registry policy statuses are in `RegistryPolicies.txt`; the group passes when every assessed policy passes. USB storage is informational because its allowed state depends on site policy. An interrupted or failed grouped check can have incomplete evidence. ActiveOT also saves worker request/result XML in a Workers subdirectory, which is not included in the top-level hash manifest.

The default signature freshness limit is two days (`-MaximumSignatureAgeDays`). Password checks require at least 14 characters (`-MinimumPasswordLength`) and a lockout threshold from 1 through 10. These are verification criteria, not proof of effective domain policy or existing password strength. Optional hardening policies may still appear as findings if they have intentionally not been applied.

Run before and after hardening, and again after the approved reboot. This collector does not automatically compare runs or declare overall compliance. Review `Summary.csv` plus the per-setting evidence. Missing patches/CVEs, physical isolation, actual external reachability, successful restores, approved access, central monitoring, and equipment safety need independent verification. No passwords, BitLocker recovery keys, process command lines, or event message contents are collected; the report still contains sensitive host, network, account, and filesystem metadata.

Validation includes actual non-elevated ActiveOT collections on the development PC, syntax checks, bounded worker tests and synthetic baseline/alert tests. See ACTIVE-OT.md for measurements and limits. Production equipment has not been tested.
