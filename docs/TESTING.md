# BSOD Analyzer: testing record

Only results that were actually observed are recorded here.

## Environment
| | |
|---|---|
| OS | Windows 11 Home 26H2 (build 26300) |
| Date | 2026-12-21 |
| Rights | Standard (not elevated) process |

## Automated tests
`cd tests; dotnet run -c Release -- --live`: 27 passed, 0 failed (25 unit, 2 live).
- Unit tests: dump header parsing on synthetic byte arrays (64-bit and 32-bit, exact-size header, too short, empty, null, wrong signature, user-mode dump, unknown type), stop-code lookup (known, unknown, table completeness),
  event XML parsing on sample strings (1001 text, old BugCheck provider, other provider ignored, unreadable code, Kernel-Power 41 with and without a code, 6008, broken XML, bad time), XPath balance, summary statistics
  (merging, 30/90 day windows, most frequent code, hints, power-loss shutdowns, empty/null/unsorted input), text and HTML reports (HTML escaping), explanations, sample data, dump scanner on temp files (files unchanged afterwards), size text.
- Live tests, read-only, printing counts only: the real System log is read and every event parses; the real dump folder scan runs.

## Manual checks
- [x] The release exe was started in normal (real) mode and polled for 6 seconds: never "not responding", and CPU time was 0 ms over the following 2 seconds (no resize loop).
- [x] Sample data renders in light and dark mode, and the no-crash sample renders. The first capture clipped the Details column and was fixed.
- [x] Release exe: 114176 bytes, Microsoft Defender found no threats. Real crash data and dump names were not captured or stored.
- [x] Dump header offsets: 64-bit (0x38 / 0x40) as specified; 32-bit corrected to 0x28 / 0x2C after checking the Volatility documentation (the original brief said 0x20 / 0x24).

## Not tested
- [ ] A real dump file: this PC had no dump files, so reading a header from a real MEMORY.DMP or minidump, a real access-denied result and the "Needs administrator" row were only tested on synthetic files and sample data.
- [ ] The offsets were not verified against a real 32-bit dump (none available), only against third-party documentation.
- [ ] A PC with real blue screen events: this PC's log had none, so parsing of real 1001 events was tested on sample XML written from the documented format only.
- [ ] Restart as administrator (not clicked; no mouse or keyboard automation was used), Export report dialog, Copy summary, Open Reliability Monitor and Refresh buttons.
- [ ] Selecting rows to show the explanation text in the real window (the text is unit tested).
- [ ] Opening the exported HTML in a browser.
- [ ] 32-bit Windows, Windows 10, high DPI (150 % and above), screen readers, very large event logs.
