# Capstone-Project-8

## Windows IoT security

From the repository root in 64-bit Windows PowerShell 5.1, launch the offline menu:

```powershell
.\windows-iot\Start-IoTMenu.ps1
```

Run PowerShell as Administrator for full scans and schedule setup. If local scripts are disabled by the Windows default, start a session with `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned` under your organization's script policy.

The [windows-iot](windows-iot/) directory contains the source findings, a hardening script, and a read-only verification script.

- [Hardening instructions](windows-iot/README.md)
- [Verification and evidence collection](windows-iot/docs/VERIFY.md)
- [Scheduled verification and change detection](windows-iot/docs/SCHEDULE.md)
- [Approved baselines and Windows event alerts](windows-iot/docs/BASELINE-AND-ALERTS.md)
- [ActiveOT monitoring limits and local validation](windows-iot/docs/ACTIVE-OT.md)

Hardening previews changes by default; applying changes requires `-Apply`. Run verification on the target device from elevated Windows PowerShell. Generated verification reports are excluded from Git because they contain device and network information.
