# Verify the Windows IoT findings

For recurring collection and comparison reports, see [Scheduled verification](SCHEDULE.md).

Run `Verify-WindowsIoT.ps1` from elevated, 64-bit Windows PowerShell 5.1 on the target device:

```powershell
.\Verify-WindowsIoT.ps1
```

To include the actual authorized manufacturing directories and choose an evidence destination:

```powershell
.\Verify-WindowsIoT.ps1 -ManufacturingPaths 'C:\Production\Jobs','D:\CAD' -OutputRoot 'D:\AuditEvidence'
```

Replace the example directories with real paths. Preview the inventory of checks without elevation or collection:

```powershell
.\Verify-WindowsIoT.ps1 -ListChecks
```

The script reads configuration and runs local commands including `Get-MpComputerStatus`, `Get-NetFirewallProfile`, `Get-BitLockerVolume`, `Confirm-SecureBootUEFI`, SMB configuration cmdlets, `secedit /export`, `auditpol /get`, `Get-NetTCPConnection`, and `Get-AppLockerPolicy`. It does not change security configuration, scan remote hosts, query online update services, install software, or reboot. It creates evidence files and restricts their directory to Administrators and SYSTEM. Windows utilities may also write their normal diagnostic logs.

Each timestamped run contains:

- `Summary.csv` and `Summary.json`: check status, evidence filename, errors, and limitations.
- Per-check `.txt` files: the command/script block run and readable output, or an error.
- Per-check `.xml` files: structured PowerShell output; use `Import-Clixml` to inspect nested data such as firewall filters and share permissions.
- `local-security-policy.inf`: exported local security policy, without account passwords.
- `FindingCoverage.csv`: every row of the supplied `Findings.csv`, linked to evidence checks or marked for manual verification. Override the source with `-FindingsPath`; this report is omitted if that file is absent.
- `run.json` and `SHA256.csv`: collection metadata and file hashes. Hashes detect later changes only when the manifest itself is protected; they are not a digital signature.

`Pass` means only the specified local predicate passed. `Finding` means a checked setting differs from the script's baseline. `Review` requires interpretation or external evidence. `Unknown` means collection or evaluation failed, including unsupported commands and missing components. Individual registry policy statuses are in `RegistryPolicies.txt`; the group remains `Review` to avoid treating one setting as proof for all findings. An interrupted or failed grouped check can have incomplete evidence.

The default signature freshness limit is two days (`-MaximumSignatureAgeDays`). Password checks require at least 14 characters (`-MinimumPasswordLength`) and a lockout threshold from 1 through 10. These are verification criteria, not proof of effective domain policy or existing password strength. Optional hardening policies may still appear as findings if they have intentionally not been applied.

Run before and after hardening, and again after the approved reboot. This collector does not automatically compare runs or declare overall compliance. Review `Summary.csv` plus the per-setting evidence. Missing patches/CVEs, physical isolation, actual external reachability, successful restores, approved access, central monitoring, and equipment safety need independent verification. No passwords, BitLocker recovery keys, process command lines, or event message contents are collected; the report still contains sensitive host, network, account, and filesystem metadata.

Validation performed during development: PowerShell syntax parsing and check registration/coverage checks. Collection has not been executed against the production IoT device.
