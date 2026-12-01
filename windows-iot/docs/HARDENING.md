# Windows IoT hardening from Findings.csv

## Interactive menu

**Check security** offers **Quick check** (the six ActiveOT checks; other checks are Deferred) and **Full check** (all 28 checks, using the Maintenance profile). Full check requires elevated Windows PowerShell and should run on a test machine or during maintenance. It collects evidence without applying hardening. Results can be Pass, Finding, Review, or Unknown; running more checks does not guarantee they pass. For manufacturing-folder permissions, use `Verify-WindowsIoT.ps1 -Profile Maintenance -ManufacturingPaths 'C:\YourApprovedFolder'`; the menu does not guess manufacturing paths.

Preview/save and Apply both default to `reviewed-plan.json` in `config/`. Press Enter at either plan-path prompt to use it, or enter another path. Preview/save creates the plan but refuses to overwrite an existing file; choose a new name or archive the existing plan first. If the Apply path is missing, the menu asks you to confirm the selected controls, creates the plan at that path, and returns to the menu without applying changes. Review the new JSON, then choose Apply again. Existing plans are still validated before use. Saving a plan does not apply settings or approve it. For preview without saving, use the direct hardening command without `-ExportPlan`.

Readiness and preview show a numbered checklist with plain-language control descriptions. The original eleven controls start selected on first use. Pressing R saves the exact selection to `config/selected-controls.json`; future visits and menu restarts reload it. Cancelling does not overwrite the saved choices. Enter numbers separated by commas to toggle controls, `N` to clear the selection, `R` to continue, or `0` to cancel. An empty selection never falls back to defaults. Only selected controls are checked/planned; missing prerequisites are reported rather than silently added.

The menu does not use dependency profiles. Selections are preferences, not applied settings or a reviewed plan. Apply requires a reviewed exported plan and maintenance confirmation; the plan determines which controls are applied. Compatibility and recovery readiness are not automatically established. Direct script commands still accept an optional dependency profile for additional compatibility checks.

Run `.\Start-IoTMenu.ps1` from the `windows-iot` directory in Windows PowerShell 5.1 or later. The main menu has three choices: **Check security** (reduced ActiveOT verification), **Maintenance** (readiness, preview/plan export, apply, post-reboot checks, and recovery), and **Reports and help** (folders and HTML export). Choose **0** to exit, or **0/Enter** in a submenu to return. Actions return to the main menu when finished. Enter paths relative to your current PowerShell directory or use absolute paths; double quotes around paths are optional.

Apply uses one confirmation: `Apply this reviewed plan during the approved maintenance window? (y/N)`. Enter `y` or `yes` to proceed; Enter, `n`, or any other response cancels. Rollback previews before requesting `RESTORE` and `MAINTENANCE`. Validation also requires maintenance confirmation. Existing script checks remain authoritative; the menu does not elevate automatically. Apply/restore require elevated 64-bit Windows PowerShell. Recovery and validation use the scripts archived in the selected trusted run directory.

Plan exports require a new filename. Review the exported JSON separately before applying. Direct commands below remain available for automation and advanced parameters, including optional workflow checks and custom output directories. Report shortcuts use the default output directories.

Hardening is **maintenance-only**. ActiveOT is the monitoring profile, not permission to change a running controller. The scripts do not detect whether equipment is safe to stop or reboot. Apply/restore require elevated 64-bit Windows PowerShell, IoT Enterprise desktop build 19044 or later, and UWF disabled for the current/next boot. No automatic reboot or machinery operation is performed.

## Select controls and inspect actual state

Account-policy reads first use the Windows security-policy export. If it fails or omits a value, the reader queries the local SAM through NetUserModalsGet (levels 0 and 3). The fallback reads actual values, preserves indefinite lockout, and rejects times that cannot be restored exactly by the current whole-minute setter. If both readers fail, the control remains Unknown. No policy values are invented or written during this read.

### Consolidated preflight

Choose **Maintenance > Check readiness** to run preflight for the default controls. For an explicit selection:

```powershell
.\scripts\Harden-WindowsIoT.ps1 -Preflight -ControlId UAC,WDigest -DependencyProfile .\config\machine-profile.json | Format-Table -Wrap
```

Preflight collects PowerShell/architecture, elevation, OS, UWF, dependency/recovery declarations, and individual control results without applying settings. Account-policy selection also checks domain membership. A failed probe does not hide the remaining checks. Unreadable configuration remains a blocker. Omitting the optional profile produces a Review notice rather than blocking selected controls. As with ordinary preview, reads can create temporary diagnostic files or Windows logs. Preflight does not test recovery access or authorize maintenance; apply still performs its own authoritative checks. Use `-Preflight` separately from `-Apply`.

### HTML reports

Choose **Reports and help > Save an HTML report** to export an offline report from a plan or a hardening run. Direct examples:

```powershell
.\scripts\Export-IoTHardeningReport.ps1 -PlanPath .\config\reviewed-plan.json -OutputPath .\hardening-report-plan.html
.\scripts\Export-IoTHardeningReport.ps1 -RunDirectory $runDirectory -OutputPath .\hardening-report-run.html
```

Reports show before/desired values, recorded after values for runs, statuses, errors, dependency issues, and recovery limits. Run reports also cover partial failures using the saved journal. HTML encodes evidence text and loads no external assets. Choose a new output filename; existing files are never overwritten. Reports summarize saved evidence, not live state, authenticated approval, or post-reboot acceptance. Review the separate validation JSON for acceptance. Reports contain machine details: keep them in approved storage. The example `hardening-report*.html` filenames in this directory are excluded from Git.

Changing the control module invalidates previously exported plans. Export and review a fresh plan after updating; keep using archived recovery scripts for existing runs.

### Repeatable regression tests

```powershell
.\tests\Run-Tests.ps1
```

The dependency-free suite runs in Windows PowerShell 5.1 and exits with an error on a failed assertion. Its 39 test cases cover source parsing, apply guards, partial-write handling, compliant-setting skips, plan serialization/comparison, stale-state rejection, rollback conflicts/order and prerequisite protection, journal failures/persistence, dependency checks, stronger-setting preservation, scoped setters, preflight aggregation, HTML escaping/overwrite protection, workflow attestations, validation acceptance, menu routing/cancellation, evidence comparison, and alert planning. Configuration calls are mocked. Temporary report, journal, and evidence files are created and removed. A real worker process executes harmless synthetic success/failure commands and a sleep to test timeout termination.

The apply integration test exports a real plan for all 24 controls, checks WhatIf performs no setters, applies through the actual setter functions with mocked Windows commands, verifies every control reaches Applied, checks archived recovery files and journal hashes, and rejects reuse of the now-stale plan. Host prerequisites, ACL application, state reads, and runtime verification are simulated in this integration test; it does not establish vendor compatibility or successful real Windows writes.

This is software regression coverage, not an OT acceptance test or exhaustive execution of every branch. Actual setters, full live collection, scheduled-task installation, event-log delivery, baseline approval, production evidence cleanup, reboots, UWF transitions, vendor applications, and recovery on representative hardware are not exercised by this suite. Preflight still has no aggregate execution deadline and is intended for maintenance/test use, not validated production polling. Run the suite on a development/test workstation; live equipment validation requires its own approved procedure.

```powershell
.\scripts\Harden-WindowsIoT.ps1 -ListControls
.\scripts\Harden-WindowsIoT.ps1 -ControlId UAC,WDigest
```

The default selection retains the original eleven controls. Use `-ControlId` for an exact selection, or `-ExcludeControlId` to omit controls. Unknown IDs are rejected. Optional switches remain available during planning: RequireSmbSigning, SetAccountPolicy, DisableRemoteAccess, DisableAutoLogon, DisableLlmnr, DisablePrinting, EnableScriptBlockLogging, and UpdateDefenderSignatures.

Preview now reads current settings and displays Before, Desired, Status, dependency issues and rollback support. It does not change configuration. Some reads require elevation; account-policy preview uses a temporary secedit export and Windows may write its normal diagnostic logs. Statuses are AlreadyCompliant, WouldChange, Blocked, or Unknown. Compliant settings are not rewritten. Larger Security logs, stronger supported UAC prompt settings, and stronger existing password/lockout settings are preserved.

## Optional OT dependency checks

Copy `templates/OT-DependencyProfile.example.json` to a machine-specific file and complete it with the operator/vendor if using the optional dependency checks. The template deliberately has no reviewer approval and blocks unreviewed changes.

Record:
- Reviewer, review timestamp, change ticket and tested recovery access.
- Complete required SMB peer inventory, including guest/SMBv1 requirements and signing support.
- Required remote access, automatic logon, printing, name resolution, and services.
- Service accounts and account-policy compatibility testing.
- Defender/application compatibility, required firewall flows, and logging/data-handling review.
- Required post-reboot workflow checks.

Example peer entry:

```json
{"Name":"approved-file-server","RequiresGuest":false,"RequiresSmb1":false,"SupportsSigning":true}
```

Do not mark requirements false merely to bypass a conflict. The profile must describe actual dependencies. For example, required RDP blocks RDP-Off, required printing blocks Service-Spooler, and an incompatible peer blocks SMB signing. If a profile is supplied, missing review information blocks changed controls. Omitting the profile skips these declared compatibility checks; control prerequisites still apply. These declarations do not actively probe or establish compatibility.

## Export, review, then apply a plan

For the menu workflow, select controls and save a plan without a dependency profile, then use Apply a reviewed plan. Direct equivalent: `.\scripts\Harden-WindowsIoT.ps1 -ControlId UAC,WDigest -ExportPlan .\config\reviewed-plan.json`, followed during maintenance by `.\scripts\Harden-WindowsIoT.ps1 -Apply -MaintenanceWindow -ApprovedPlan .\config\reviewed-plan.json`. The examples below demonstrate optional profile checks; if used at export, supply the same profile at apply.

```powershell
.\scripts\Harden-WindowsIoT.ps1 -ControlId UAC,WDigest,SMB-Guest,SMB-Signing -DependencyProfile .\config\machine-profile.json -ExportPlan .\config\reviewed-plan.json
```

Review the JSON's actual Before/Desired values and dependency decisions. Then, during approved maintenance:

```powershell
.\scripts\Harden-WindowsIoT.ps1 -Apply -MaintenanceWindow -ApprovedPlan .\config\reviewed-plan.json -DependencyProfile .\config\machine-profile.json
```

Apply takes selection and password-policy parameters from the saved plan. Do not repeat control switches with Apply. Add `-WhatIf` to preview apply without changing settings; platform and read-only state checks still run. Plan, computer, control implementation, profile and current state must match review. A stale or blocked plan is rejected before writes. Guarding the plan files is important: they are not cryptographically signed approvals.

All controls are treated as critical: the first write, dependency or verification failure stops subsequent changes. No automatic rollback is initiated. Completed changes remain journaled for deliberate recovery. The engine checks dependencies again immediately before each change. Managed-policy conflicts or Defender tamper protection are reported, not bypassed. Account policy changes are limited to standalone devices.

Each run creates a protected directory under `%ProgramData%WindowsIoT-Hardening` with the reviewed plan, dependency profile, version-matched recovery/validation scripts, and `journal.xml`. The journal records before/after snapshots, attempts, results and errors. Journal writes precede modifications. If execution is interrupted before a reliable post-change snapshot exists, automatic recovery refuses to guess.

## Preview and perform rollback

Use the recovery scripts archived in the affected run directory to retain the matching control implementation:

```powershell
& "$runDirectory\Restore-IoTHardening.ps1" -RunDirectory $runDirectory
& "$runDirectory\Restore-IoTHardening.ps1" -RunDirectory $runDirectory -Apply -MaintenanceWindow
```

Set `$runDirectory` to the actual path printed by Apply. Preview performs no setting writes. Optional `-ControlId` limits recovery to named controls from that run. Rollback:
- Considers only controls for which a write was attempted, in reverse order.
- Restores only owned fields that changed, preserving registry value types and original value absence.
- Restores saved service startup/running state and delayed-start configuration.
- Refuses to overwrite intervening changes or restore a prerequisite while an unselected changed dependent remains applied.
- Stops on the first conflict, unsupported action or restoration failure. There is no force-overwrite switch.

Signature updates are not reversible here. Security-log shrinking is manual because it can discard events. Use selective rollback to recover other controls after separately reviewing these cases. Password policy restoration does not reverse password changes or authentication events; service restart and settings restoration do not establish workflow health. An interrupted or partially failed rollback can require manual recovery. These are configuration snapshots, not full system backups.

Old v1 backups from the previous script are not accepted by the v2 rollback command; use their original manual recovery procedure. Keep a tested device image and recovery access.

## Validate after reboot

After the operator's approved reboot, run the archived validator:

```powershell
& "$runDirectory\Test-IoTHardening.ps1" -RunDirectory $runDirectory -MaintenanceWindow
```

The first report will normally be incomplete until workflow evidence is supplied. Validation checks boot time, persisted settings, live firewall ActiveStore/Defender state, services and applicable configuration APIs. It captures gpresult computer-policy evidence. Registry/account-policy controls remain Review pending an explicit effective-policy attestation; a matching registry value is not claimed to prove all runtime behavior. Unavailable gpresult output is recorded and must be addressed in that review.

Complete `templates/WorkflowEvidence.example.json` using the journal RunId, computer name, reviewer, post-boot observation times, pass/fail results and evidence references. Default required checks are effective-policy, application-startup and file-transfer. Then:

```powershell
& "$runDirectory\Test-IoTHardening.ps1" -RunDirectory $runDirectory -MaintenanceWindow -WorkflowEvidencePath .\config\workflow-evidence.json
```

The report accepts a change only after a new boot, successful apply, valid live checks and every required workflow check passing. Pending/missing/future/pre-boot attestations fail acceptance. Acceptance explicitly combines machine observations and attributed human review; it does not certify machine safety. Rollback and failed apply runs cannot be accepted as successful hardening.

Profiles may also define read-only Process, Service or FileTransfer checks. Add `-RunWorkflowChecks` to execute them during maintenance. Process checks require Name and executable Path; Service checks require Name and ExpectedState. FileTransfer checks require SourcePath, DestinationPath and ExpectedSha256 for two distinct approved test files no larger than 16 MiB. They compare existing files to the approved hash: they never initiate transfers, start applications, or actuate equipment. Accessing an explicitly supplied network path can generate authenticated SMB traffic and wait on the server. Effective-policy remains a required manual review.

Validation writes a separate timestamped report and does not automatically approve a monitoring baseline. Review and approve that baseline separately after acceptance.

## Validation performed

Synthetic tests exercise plan serialization, compliant-setting skips, critical failure/partial-write handling, reverse rollback, scoped field restoration, stale-state conflicts, prerequisite protection, unsupported recovery, profile conflicts, preservation of stronger settings, and post-boot evidence/acceptance rules. Setter tests intercept Windows commands so real configuration is untouched. UAC-only live previews were also checked on the development PC. No hardening or rollback has been applied to this PC or production IoT equipment.

## Explicit live test on a disconnected test PC

`tests\Invoke-LiveApplyValidation.ps1` is separate from the regression suite and changes real settings. Run only in elevated 64-bit Windows PowerShell on an authorized test machine with local console access: `.\tests\Invoke-LiveApplyValidation.ps1 -ResultPath .\config\live-test-result.json -TestMachineMaintenance`. It backs up current registry keys in an administrator-protected directory under ProgramData, exports a fresh all-control plan, applies it, and records current-state checks. Remote Desktop, WinRM, and printing can be disabled. It does not reboot or certify post-boot workflows. A failed run leaves completed changes in place with its journal; inspect the result before proceeding. Backups capture the state at test start, not a state from before previous runs.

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
