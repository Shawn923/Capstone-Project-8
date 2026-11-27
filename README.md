# Capstone-Project-8

## Windows IoT security

The [windows-iot](windows-iot/) directory contains the source findings, a hardening script, and a read-only verification script.

- [Hardening instructions](windows-iot/README.md)
- [Verification and evidence collection](windows-iot/VERIFY.md)
- [Scheduled verification and change detection](windows-iot/SCHEDULE.md)
- [Approved baselines and Windows event alerts](windows-iot/BASELINE-AND-ALERTS.md)
- [ActiveOT monitoring limits and local validation](windows-iot/ACTIVE-OT.md)

Hardening previews changes by default; applying changes requires `-Apply`. Run verification on the target device from elevated Windows PowerShell. Generated verification reports are excluded from Git because they contain device and network information.
