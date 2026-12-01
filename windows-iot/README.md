# Using the Windows IoT toolkit

Run these commands from `windows-iot` in 64-bit Windows PowerShell 5.1.

| Task | Command |
| --- | --- |
| Open the menu | `.\Start-IoTMenu.ps1` |
| List security checks | `.\scripts\Verify-WindowsIoT.ps1 -ListChecks` |
| List hardening controls | `.\scripts\Harden-WindowsIoT.ps1 -ListControls` |
| Run regression tests | `.\tests\Run-Tests.ps1` |

## Operating guides

- [Quick and full scans](docs/VERIFY.md) covers evidence and status meanings. Standalone scans save reports in `Verification/`.
- [ActiveOT monitoring](docs/ACTIVE-OT.md) covers the six scheduled checks, resource limits, and device validation.
- [Scheduling](docs/SCHEDULE.md) covers daily or hourly setup and updating an installed task after changing this checkout.
- [Baselines and alerts](docs/BASELINE-AND-ALERTS.md) covers change detection and local event logs.
- [Hardening and recovery](docs/HARDENING.md) covers previewing changes, applying a reviewed plan during maintenance, and restoring settings. See [local configuration](config/README.md) for saved plans.
