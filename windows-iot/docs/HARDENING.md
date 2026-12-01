# Windows IoT hardening and recovery

From `windows-iot`, open `.\Start-IoTMenu.ps1` and choose **Maintenance**. Use **Check readiness** to select controls, then **Preview changes / save a plan**. Keep a tested device image and console recovery access. Apply and rollback require administrator access and an approved maintenance window.

## Select controls and inspect actual state

```powershell
.\scripts\Harden-WindowsIoT.ps1 -ListControls
.\scripts\Harden-WindowsIoT.ps1 -ControlId UAC,WDigest
```

Preview shows current and desired values, prerequisites, and rollback support. Investigate Blocked or Unknown controls. The menu saves selections in `config/selected-controls.json` and defaults to `config/reviewed-plan.json`. Use a new filename for each exported plan.

## Optional OT dependency checks

The menu omits dependency profiles. For site-specific preflight, copy [the example profile](../templates/OT-DependencyProfile.example.json) into `config` and review it with the operator. Record SMB peers, remote access, printing, services, account policies, firewall flows, Defender compatibility, recovery access, and required workflows. Incomplete review or conflicting requirements can block changes.

```powershell
.\scripts\Harden-WindowsIoT.ps1 -Preflight -ControlId UAC,WDigest -DependencyProfile .\config\machine-profile.json | Format-Table -Wrap
```

## Export, review, then apply a plan

Export a plan for the intended controls:

```powershell
.\scripts\Harden-WindowsIoT.ps1 -ControlId UAC,WDigest,SMB-Guest,SMB-Signing -DependencyProfile .\config\machine-profile.json -ExportPlan .\config\reviewed-plan.json
```

Review the device, expected changes, dependencies, and recovery limits. Secure the plan file and use the same dependency profile at apply time. Add `-WhatIf` for a read-only apply preview.

```powershell
.\scripts\Harden-WindowsIoT.ps1 -Apply -MaintenanceWindow -ApprovedPlan .\config\reviewed-plan.json -DependencyProfile .\config\machine-profile.json
```

Apply rejects stale plans and stops at the first failure. Earlier changes remain in effect. Save the run path printed by Apply. Its protected directory under `%ProgramData%\WindowsIoT-Hardening` contains the plan, `journal.xml`, and matching recovery and validation scripts.

## Preview and perform rollback

Set `$runDirectory` to the affected run. Run the first command to preview; run the second only after reviewing the preview.

```powershell
& "$runDirectory\Restore-IoTHardening.ps1" -RunDirectory $runDirectory
& "$runDirectory\Restore-IoTHardening.ps1" -RunDirectory $runDirectory -Apply -MaintenanceWindow
```

Rollback processes attempted changes in reverse order and stops on conflicts. Use `-ControlId` for selective recovery. Signature updates cannot be reversed here, and shrinking security logs requires manual handling. Interrupted writes or conflicting state may require manual recovery. Legacy v1 backups require their original recovery procedure.

## Validate after reboot

After the approved reboot, run the archived validator:

```powershell
& "$runDirectory\Test-IoTHardening.ps1" -RunDirectory $runDirectory -MaintenanceWindow
```

Complete [the workflow evidence template](../templates/WorkflowEvidence.example.json) with the run ID, device, reviewer, post-boot timestamps, results, and evidence references. Default workflows cover effective policy, application startup, and file transfer. Submit it with:

```powershell
& "$runDirectory\Test-IoTHardening.ps1" -RunDirectory $runDirectory -MaintenanceWindow -WorkflowEvidencePath .\config\workflow-evidence.json
```

Acceptance requires a new boot, successful apply, valid live checks, and passing workflow evidence. Optional `-RunWorkflowChecks` reads declared process, service, or test-file evidence. Network paths may generate authenticated SMB traffic. Approve the [monitoring baseline](BASELINE-AND-ALERTS.md) separately.

## Reports and tests

```powershell
.\scripts\Export-IoTHardeningReport.ps1 -PlanPath .\config\reviewed-plan.json -OutputPath .\hardening-report-plan.html
.\scripts\Export-IoTHardeningReport.ps1 -RunDirectory $runDirectory -OutputPath .\hardening-report-run.html
```

```powershell
.\tests\Run-Tests.ps1
```

The separate `tests\Invoke-LiveApplyValidation.ps1` **changes real settings** and can disable remote access or printing. Use it only on an authorized test device with local console recovery. Production timing, backup recovery, patch coverage, and vendor compatibility require site validation.
