# Changelog

## 1.0.0 - 2026-12-21
- First release: crash history from the System event log (bug check 1001, Kernel-Power 41, event 6008) with duplicates merged.
- Summary of crashes in the last 30 and 90 days, most frequent stop code and a hint about common causes.
- Lists dump files and reads the stop code and parameters from the header (needs administrator; offers Restart as administrator).
- About 50 common stop codes with meaning and next steps; unknown codes point to Microsoft's reference.
- Export report (text or HTML), Copy summary, Open Reliability Monitor.
- Loads on a background thread. Read-only: never deletes dumps or changes settings.
- Follows the Windows light or dark mode setting.
