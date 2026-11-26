# Windows IoT hardening from Findings.csv

`Harden-WindowsIoT.ps1` targets the standalone Windows 10 IoT Enterprise LTSC build 19044 device in `Findings.csv`. Apply requires elevated, 64-bit Windows PowerShell 5.1 and an IoT Enterprise edition (build 19044 or newer). It does not support IoT Core. The script has not been applied to this workstation.

## Run

Preview the baseline without elevation or system changes:

```powershell
.\Harden-WindowsIoT.ps1
```

Apply during a maintenance window after testing manufacturing share access on a representative device:

```powershell
.\Harden-WindowsIoT.ps1 -Apply
```

Preview additional controls, then use the same selected options with `-Apply`. `-Apply -WhatIf` runs read-only platform checks without creating backups or applying changes.

```powershell
.\Harden-WindowsIoT.ps1 -RequireSmbSigning -SetAccountPolicy -DisableLlmnr
.\Harden-WindowsIoT.ps1 -Apply -RequireSmbSigning -SetAccountPolicy -DisableLlmnr -WhatIf
```

Baseline: disables insecure SMB client guest logons; keeps SMBv1 server disabled; enables firewall profiles with inbound default block; enables Defender real-time monitoring; preserves UAC, NLA, Guest-account disablement and AutoRun restrictions; explicitly disables WDigest plaintext caching; increases the Security log to at least 128 MiB without shrinking larger logs. Existing allowed firewall exceptions remain allowed. SMBv1 client feature removal is a separate dependency review.

Disabling guest SMB can break unauthenticated NAS or manufacturing shares. Confirm authenticated access to `CBAM25Deploy` and other required peers. Enabling Defender can affect third-party antivirus coexistence; this baseline assumes the active Defender installation reported in the findings. Tamper protection and managed policy can prevent changes; the script reports verification failures rather than overriding those protections.

## Optional controls

| Option | Finding addressed / operational impact |
| --- | --- |
| `-RequireSmbSigning` | Requires client and server signing; test every legacy SMB peer first. |
| `-SetAccountPolicy` | Sets local minimum password length 14, lockout threshold 10, lockout duration/reset 15 minutes. Override length (8–14) and threshold (5–20) with parameters. Does not enforce complexity, rotate existing passwords, or establish domain policy. Test unattended/service-account workflows and recovery access. |
| `-DisableRemoteAccess` | Disables RDP acceptance and solicited/unsolicited Remote Assistance; stops/disables WinRM and RemoteRegistry. Use a local console: management sessions can be lost. Does not remove third-party agents, firewall exceptions, or all remote-access paths. |
| `-DisableAutoLogon` | Turns off automatic logon; can stop the kiosk/operator workflow after reboot. Does not export or remove registry passwords or LSA secrets; clean stored credentials using the approved provisioning procedure. |
| `-DisableLlmnr` | Disables LLMNR policy; verify DNS and peer discovery dependencies. |
| `-DisablePrinting` | Stops/disables Spooler; verify manufacturing software does not depend on printing. |
| `-EnableScriptBlockLogging` | Enables script block logging; logs may include secrets or production data. Secure access and configure approved retention/collection. Does not enable transcription/module logging. |
| `-UpdateDefenderSignatures` | Calls Update-MpSignature using configured update sources; may initiate network access. On isolated devices, use approved offline security intelligence packages. Verification requires signature age no more than two days. |

UWF must be disabled in both the current and next session. Unknown or pending states stop apply. Arrange persistence through the device's approved UWF maintenance procedure; the script does not commit overlays, change UWF state, or reboot.

## Evidence and recovery

Apply writes an Administrators/SYSTEM-only run directory under `%ProgramData%\WindowsIoT-Hardening` (override with `-OutputRoot`). It saves a firewall export, security policy export, run metadata, per-control pre-change CLIXML, and `results.csv`. Backup failure prevents that control from changing. Verification failure can leave a partial change; other controls continue and the script ends with a terminating error if any failed. `Verified` means the immediate check passed, not that the original finding or runtime effectiveness is fully resolved.

Have a tested device image and recovery access before rollout. These snapshots support manual recovery; they are not a full backup or automatic rollback. To recover, review the affected control's `*-before.xml` with `Import-Clixml`, restore its saved setting using the corresponding Set cmdlet, and reassess. For registry controls restore the recorded value/type, or remove only the named value if `Present` was false. AutoAdminLogon uses REG_SZ. Restore service startup type and running state from its snapshot. Restore log capacity only after evaluating retained-event loss. Signature updates have no rollback here.

For account policy use the saved security-policy INF to identify original values and restore the changed password/lockout fields with `net accounts`. A full `secedit /configure` import can overwrite unrelated policies and should not be used casually. Full firewall recovery is `netsh advfirewall import <path-to-firewall-before.wfw>`; this also replaces changes made since the snapshot. Prefer restoring only the three saved profile settings when possible. Protect and retain these artifacts outside the device through the approved backup process.

After an approved reboot, rerun the original assessment and validate manufacturing application startup, authenticated file transfers, operator access, and monitoring. No system restart, patch installation, account deletion, share ACL edits, USB driver changes, firmware changes, or application-control enforcement is performed.

## Findings requiring separate work

| Findings | Required follow-up |
| --- | --- |
| OS servicing / old hotfix inventory / third-party CVEs | Verify exact licensed release and cumulative/application updates through the approved managed or offline process. Get-HotFix is incomplete. IoT Enterprise LTSC 2021 build 19044 has support through January 13, 2032; standard Windows 10 end-of-support does not apply to it. |
| BitLocker off / Secure Boot off | Plan encryption with recovery-key escrow and tested recovery; validate boot chain and firmware compatibility before enabling Secure Boot. TPM readiness alone is insufficient. |
| Administrators membership / manufacturing NTFS and SMB permissions | Review Administrator and io against approved roles; inventory authorized manufacturing directories and CBAM25Deploy permissions before ACL changes. |
| Listeners / inbound exceptions / wireless / routes / proxies / air-gap / remote tools | Review effective rules, addresses, network ACLs, physical links and approved management agents. ListeningPorts.csv referenced by the findings was not supplied. Host settings cannot prove isolation or external reachability. |
| AppLocker / WDAC effectiveness | Capture vendor dependencies, design and audit a policy, review events, then stage enforcement with recovery. No generic allowlist is installed. |
| Advanced audit policy / module logging / transcription / Sysmon / central monitoring | Approve audit subcategories, collection, access, retention and alert tests; local log capacity and script logging alone do not provide monitoring. |
| USB media / job integrity and confidentiality | Define authorized media, file verification and transfer workflows before device-control restrictions. |
| Backups / VSS / restore verification | Confirm independent protected backups and a documented successful restore. |
| Safety-system independence | Validate with qualified engineering review and approved equipment documentation. |

## Microsoft references

- [IoT Enterprise release history and lifecycle](https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/whats-new/release-history)
- [SMB insecure guest logons and signing compatibility](https://learn.microsoft.com/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3)
- [Unified Write Filter](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/uwf-turnonuwf)
- [UWF servicing mode](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/uwf-servicingenable)
