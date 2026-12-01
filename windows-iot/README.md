# Windows IoT Security Toolkit

From this directory, launch the menu in Windows PowerShell 5.1:

```powershell
.\Start-IoTMenu.ps1
```

The menu offers security checks, maintenance, reports/help, and scheduled Quick checks. Quick checks collect six focused checks; full checks collect all 28 during maintenance. Hardening applies only a reviewed plan during an approved maintenance window.

## Project layout

| Location | Purpose |
| --- | --- |
| `Start-IoTMenu.ps1` | Interactive entry point |
| `scripts/` | Hardening, verification, scheduling, reporting, and recovery commands |
| `modules/` | Shared hardening logic |
| `templates/` | Example JSON inputs and source findings |
| `config/` | Saved control selection and machine-specific plans/settings |
| `docs/` | Detailed operating instructions |
| `tests/` | Regression suite and explicitly invoked live-test helpers |
| `Verification/` | Generated scan evidence, retained in its existing location |

The checklist remembers choices in `config/selected-controls.json`. Preview/save and Apply default to `config/reviewed-plan.json`. Existing selections and plans were moved into `config/`; they were not regenerated or approved by this reorganization. Live-test result files are grouped under `config/live-results/`.

Run the regression suite:

```powershell
.\tests\Run-Tests.ps1
```

Direct commands now live in `scripts/`, for example:

```powershell
.\scripts\Harden-WindowsIoT.ps1 -ListControls
.\scripts\Verify-WindowsIoT.ps1 -ListChecks
```

## Instructions

- [Hardening, plans, recovery, and validation](docs/HARDENING.md)
- [Verification and evidence](docs/VERIFY.md)
- [Scheduled verification](docs/SCHEDULE.md)
- [Baselines and alerts](docs/BASELINE-AND-ALERTS.md)
- [ActiveOT scope and limits](docs/ACTIVE-OT.md)

Run examples in these documents from the `windows-iot` directory. Existing recovery archives and installed scheduled-task copies under ProgramData are unchanged. Recovery scripts archived with a run continue to load their adjacent version-matched module. Updating this checkout does not automatically update a scheduled installation.
