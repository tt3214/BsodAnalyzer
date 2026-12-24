# BSOD Analyzer

See why this PC crashed: blue screen history from the event log, the stop code in crash dump files, and plain-English next steps.
Part of Windows Utility Hub. One small `.exe`, no installer. Administrator rights are optional (only to read dump files).

## Features
| Action | Notes |
|---|---|
| Crash history | System log: bug check events (WER-SystemErrorReporting / BugCheck, event 1001), Kernel-Power 41 (with its BugcheckCode when non-zero) and EventLog 6008. Entries for the same crash within 30 minutes are merged. Last 12 months. |
| Summary | Crashes in the last 30 and 90 days, most frequent stop code, and a hint phrased as "common causes". |
| Dump files | Lists `C:\Windows\Minidump\*.dmp` and `C:\Windows\MEMORY.DMP` with date and size and reads the stop code and 4 parameters from the header. Needs administrator; otherwise shows "Needs administrator to read" and offers Restart as administrator. |
| Stop codes | About 50 common codes from Microsoft's Bug Check Code Reference with meaning and 2-3 next steps. Others show "Unknown stop code" and a pointer to Microsoft's list. |
| Export report | Text or HTML file, written only when you pick a file. |
| Copy summary | Copies the summary text to the clipboard. |
| Open Reliability Monitor | Starts `perfmon /rel`. |

**Read-only.** It never deletes dumps or changes settings.

## How it works
- Event log: `System.Diagnostics.Eventing.Reader` with an XPath query, on a background thread.
- Dump header: only the first 0x60 bytes are read. Kernel dumps start with `PAGE`, then `DU64` (64-bit) or `DUMP` (32-bit).
  64-bit: BugCheckCode (32-bit) at 0x38, four 64-bit parameters from 0x40. 32-bit: BugCheckCode at 0x28, four 32-bit parameters from 0x2C.
  The 32-bit offsets were checked against the Volatility "Crash Address Space" documentation and the WinDbg `_DUMP_HEADER` layout. Nothing from the dump is loaded or run.
- The hints are common causes, not a diagnosis. Finding the faulty driver needs a debugger such as WinDbg.

## Security
- Read-only local reads. No network requests, no telemetry, nothing stored.

## Build and test
```powershell
cd source; dotnet build -c Release            # bin\Release\net48\BsodAnalyzer.exe
cd ..\tests; dotnet run -c Release            # unit tests on synthetic data
dotnet run -c Release -- --live               # also reads the real System log; prints counts only
```

## Screenshots
`WUH_SAMPLE=1` shows made-up crashes and `WUH_SAMPLE=none` shows none, so screenshots never reveal a real PC's history.

## Download and verify
- Download `BsodAnalyzer.exe` and `SHA256.txt` from the [latest release](https://github.com/tt3214/BsodAnalyzer/releases/latest).
- Check the file before running it: `(Get-FileHash .\BsodAnalyzer.exe -Algorithm SHA256).Hash` must equal the value in `SHA256.txt`.
- Or build it yourself from this source with the .NET SDK: `dotnet build source -c Release`, and run the tests with `dotnet run -c Release --project tests`.
- The exe is not code-signed yet, so Windows SmartScreen may warn on first run.

## Repository layout
- `source/`: the app. `tests/`: dependency-free test runner. `docs/`: testing notes. `assets/`: icon and screenshots.
- `shared/`: the window, theme and button code that every NeatExe tool compiles into its exe (an identical copy is in each tool's repository).

## More free Windows tools
Part of **[NeatExe](https://neatexe.com)**, a collection of free, portable Windows tools. See the [full list of tools](https://github.com/tt3214/windows-utility-hub), each open source with checksummed releases.

Tool page with download and checksum: https://neatexe.com/tools/bsod-analyzer

## Licence
[MIT](LICENSE).
