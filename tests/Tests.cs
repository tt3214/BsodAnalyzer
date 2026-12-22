using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using BsodAnalyzer.Core;
using BsodAnalyzer.Sys;

namespace BsodAnalyzer.Tests
{
    internal static class Program
    {
        private static int _passed;
        private static readonly List<string> Failures = new List<string>();
        private const string Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

        private static string Xml(string provider, int id, string time, string eventData) =>
            "<Event xmlns='" + Ns + "'><System><Provider Name='" + provider + "'/><EventID Qualifiers='16384'>" + id + "</EventID>" +
            "<TimeCreated SystemTime='" + time + "'/><Channel>System</Channel></System><EventData>" + eventData + "</EventData></Event>";

        private static byte[] Dump64(uint code, ulong p1, ulong p2, ulong p3, ulong p4, int length = 0x2000)
        {
            var b = new byte[length];
            Put(b, 0, "PAGE"); Put(b, 4, "DU64");
            BitConverter.GetBytes(code).CopyTo(b, 0x38);
            BitConverter.GetBytes(p1).CopyTo(b, 0x40); BitConverter.GetBytes(p2).CopyTo(b, 0x48);
            BitConverter.GetBytes(p3).CopyTo(b, 0x50); BitConverter.GetBytes(p4).CopyTo(b, 0x58);
            return b;
        }

        private static byte[] Dump32(uint code, uint p1, uint p2, uint p3, uint p4, int length = 0x1000)
        {
            var b = new byte[length];
            Put(b, 0, "PAGE"); Put(b, 4, "DUMP");
            BitConverter.GetBytes(code).CopyTo(b, 0x28);
            BitConverter.GetBytes(p1).CopyTo(b, 0x2C); BitConverter.GetBytes(p2).CopyTo(b, 0x30);
            BitConverter.GetBytes(p3).CopyTo(b, 0x34); BitConverter.GetBytes(p4).CopyTo(b, 0x38);
            return b;
        }

        private static void Put(byte[] b, int at, string s) { for (var i = 0; i < s.Length; i++) b[at + i] = (byte)s[i]; }

        private static CrashEvent Ev(DateTime t, CrashKind k, uint? code = null) => new CrashEvent { Time = t, Kind = k, StopCode = code };

        private static int Main(string[] args)
        {
            Run("64-bit dump header: stop code and four parameters", () =>
            {
                var r = DumpHeader.Parse(Dump64(0x124, 0, 0xFFFFA8000A1B2028, 0xBE200000, 0x800403), 0x2000);
                Assert(r.Ok && r.Is64Bit && r.StopCode == 0x124);
                Assert(r.Parameters[1] == 0xFFFFA8000A1B2028 && r.Parameters[2] == 0xBE200000 && r.Parameters[3] == 0x800403 && r.Parameters[0] == 0);
            });
            Run("32-bit dump header: stop code and four parameters", () =>
            {
                var r = DumpHeader.Parse(Dump32(0xD1, 0x20, 2, 0, 0x82001234), 0x1000);
                Assert(r.Ok && !r.Is64Bit && r.StopCode == 0xD1);
                Assert(r.Parameters[0] == 0x20 && r.Parameters[1] == 2 && r.Parameters[2] == 0 && r.Parameters[3] == 0x82001234);
            });
            Run("Only the header is needed: exactly BytesNeeded bytes are enough", () =>
            {
                var b = Dump64(0x9F, 3, 4, 5, 6, DumpHeader.BytesNeeded);
                Assert(DumpHeader.Parse(b, b.Length).Ok);
            });
            Run("Too-short, empty and null input are rejected without exceptions", () =>
            {
                Assert(!DumpHeader.Parse(new byte[0], 0).Ok);
                Assert(!DumpHeader.Parse(null, 0).Ok);
                Assert(!DumpHeader.Parse(new byte[5], 5).Ok);
                var half = Dump64(0x124, 1, 2, 3, 4);
                Assert(!DumpHeader.Parse(half, 0x50).Ok && DumpHeader.Parse(half, 0x50).Reason.Contains("incomplete"));
                Assert(!DumpHeader.Parse(Dump32(1, 1, 2, 3, 4), 0x30).Ok);
                Assert(DumpHeader.Parse(half, 100000).Ok); // length larger than the buffer is clamped
            });
            Run("Wrong signature, user-mode dump and unknown type", () =>
            {
                var b = Dump64(0x124, 0, 0, 0, 0); b[0] = (byte)'X';
                Assert(!DumpHeader.Parse(b, b.Length).Ok);
                var m = new byte[0x100]; Put(m, 0, "MDMP");
                var rm = DumpHeader.Parse(m, m.Length);
                Assert(!rm.Ok && rm.Reason.Contains("user-mode"));
                var u = Dump64(0x124, 0, 0, 0, 0); Put(u, 4, "ABCD");
                Assert(!DumpHeader.Parse(u, u.Length).Ok);
            });
            Run("Stop code lookup: known codes", () =>
            {
                Assert(StopCodes.Lookup(0x0A).Name == "IRQL_NOT_LESS_OR_EQUAL");
                Assert(StopCodes.Lookup(0x124).Name == "WHEA_UNCORRECTABLE_ERROR");
                Assert(StopCodes.Lookup(0x9F).Name == "DRIVER_POWER_STATE_FAILURE");
                Assert(StopCodes.Lookup(0x133).Name == "DPC_WATCHDOG_VIOLATION");
                Assert(StopCodes.Hex(0x0A) == "0x0000000A" && StopCodes.Describe(0x0A) == "0x0000000A IRQL_NOT_LESS_OR_EQUAL");
            });
            Run("Stop code lookup: unknown code gives the search hint", () =>
            {
                Assert(StopCodes.Lookup(0x12345678) == null);
                var d = StopCodes.Describe(0x12345678);
                Assert(d.StartsWith("0x12345678") && d.Contains("Unknown stop code") && d.Contains("Bug Check Code Reference"));
            });
            Run("Stop code table is complete: names, meanings and 2-3 steps for every entry", () =>
            {
                Assert(StopCodes.Count >= 30);
                foreach (var c in StopCodes.All)
                {
                    Assert(c.Name.Length > 3 && c.Name == c.Name.ToUpperInvariant() && !c.Name.Contains(" "), c.Name);
                    Assert(c.Meaning.Length > 10 && c.Cause.Length > 3, c.Name);
                    Assert(c.Steps.Length >= 1 && c.Steps.Length <= 3 && c.Steps.All(s => s.Length > 10), c.Name);
                }
            });
            Run("Event XML: bug check 1001 text with stop code and parameters", () =>
            {
                var e = EventParser.Parse(Xml("Microsoft-Windows-WER-SystemErrorReporting", 1001, "2026-03-05T10:20:30.123456700Z",
                    "<Data Name='param1'>0x00000124 (0x0000000000000000, 0xffffa8000a1b2028, 0x00000000be200000, 0x0000000000800403). A dump was saved in: C:\\Windows\\MEMORY.DMP. Report Id: 1.</Data>"));
                Assert(e != null && e.Kind == CrashKind.BugCheck && e.StopCode == 0x124 && e.IsCrash);
                Assert(e.Parameters.Length == 4 && e.Parameters[1] == 0xFFFFA8000A1B2028 && e.Parameters[3] == 0x800403);
                Assert(e.Time.ToUniversalTime() == new DateTime(2026, 3, 5, 10, 20, 30, DateTimeKind.Utc).AddTicks(1234567));
            });
            Run("Event XML: old BugCheck provider and a 1001 from another provider", () =>
            {
                var old = EventParser.Parse(Xml("BugCheck", 1001, "2026-03-05T10:20:30Z", "<Data>The computer has rebooted from a bugcheck.  The bugcheck was: 0x0000000a (0x1, 0x2, 0x0, 0x4).</Data>"));
                Assert(old != null && old.StopCode == 0x0A && old.Parameters.Length == 4);
                Assert(EventParser.Parse(Xml("Windows Error Reporting", 1001, "2026-03-05T10:20:30Z", "<Data>Fault bucket 123</Data>")) == null);
            });
            Run("Event XML: bug check without readable code is still a crash", () =>
            {
                var e = EventParser.Parse(Xml("Microsoft-Windows-WER-SystemErrorReporting", 1001, "2026-03-05T10:20:30Z", "<Data>garbled</Data>"));
                Assert(e != null && e.IsCrash && !e.StopCode.HasValue);
            });
            Run("Event XML: Kernel-Power 41 with and without a bug check code", () =>
            {
                var withCode = EventParser.Parse(Xml("Microsoft-Windows-Kernel-Power", 41, "2026-03-05T10:20:30Z",
                    "<Data Name='BugcheckCode'>159</Data><Data Name='BugcheckParameter1'>0x3</Data><Data Name='BugcheckParameter2'>0xffff8e0012345678</Data><Data Name='BugcheckParameter3'>0x0</Data><Data Name='BugcheckParameter4'>0x1</Data>"));
                Assert(withCode.Kind == CrashKind.KernelPower && withCode.StopCode == 159 && withCode.IsCrash && withCode.Parameters[1] == 0xFFFF8E0012345678);
                Assert(withCode.KindText.Contains("Blue screen"));
                var zero = EventParser.Parse(Xml("Microsoft-Windows-Kernel-Power", 41, "2026-03-05T10:20:30Z", "<Data Name='BugcheckCode'>0</Data><Data Name='BugcheckParameter1'>0x0</Data>"));
                Assert(!zero.IsCrash && zero.Parameters == null && zero.KindText == "Unexpected restart");
                var none = EventParser.Parse(Xml("Microsoft-Windows-Kernel-Power", 41, "2026-03-05T10:20:30Z", ""));
                Assert(none != null && !none.IsCrash);
            });
            Run("Event XML: 6008 and unrelated or broken XML", () =>
            {
                var e = EventParser.Parse(Xml("EventLog", 6008, "2026-03-05T10:20:30Z", "<Data>10:00:00</Data><Data>3/5/2026</Data>"));
                Assert(e.Kind == CrashKind.UnexpectedShutdown && !e.IsCrash);
                Assert(EventParser.Parse(Xml("EventLog", 6005, "2026-03-05T10:20:30Z", "")) == null);
                Assert(EventParser.Parse("not xml") == null && EventParser.Parse("") == null);
                Assert(EventParser.Parse("<Event><System/></Event>") == null);
                Assert(EventParser.Parse(Xml("EventLog", 6008, "yesterday", "")) == null);
            });
            Run("XPath query is well formed", () =>
            {
                var q = EventParser.BuildXPath(90);
                Assert(q.Contains("1001") && q.Contains("41") && q.Contains("6008") && q.Contains("7776000000"));
                Assert(q.Count(c => c == '(') == q.Count(c => c == ')') && q.Count(c => c == '[') == q.Count(c => c == ']'));
            });
            var now = new DateTime(2026, 6, 1, 12, 0, 0);
            Run("Summary: one crash leaves three log entries but counts once", () =>
            {
                var t = now.AddDays(-2);
                var s = CrashSummary.Build(new[] { Ev(t, CrashKind.BugCheck, 0x124), Ev(t.AddMinutes(-1), CrashKind.KernelPower, 0x124), Ev(t.AddMinutes(2), CrashKind.UnexpectedShutdown) }, now);
                Assert(s.Crashes.Count == 1 && s.Shutdowns.Count == 0 && s.Crashes30 == 1 && s.Crashes90 == 1);
            });
            Run("Summary: 30 and 90 day windows and most frequent code", () =>
            {
                var list = new List<CrashEvent>
                {
                    Ev(now.AddDays(-1), CrashKind.BugCheck, 0x9F), Ev(now.AddDays(-10), CrashKind.BugCheck, 0x124), Ev(now.AddDays(-40), CrashKind.BugCheck, 0x124),
                    Ev(now.AddDays(-80), CrashKind.BugCheck, 0x124), Ev(now.AddDays(-200), CrashKind.BugCheck, 0x9F),
                };
                var s = CrashSummary.Build(list, now);
                Assert(s.Crashes30 == 2 && s.Crashes90 == 4 && s.Crashes.Count == 5);
                Assert(s.TopCode == 0x124 && s.TopCount == 3);
                Assert(s.Hint.Contains("0x00000124") && s.Hint.Contains("hardware") && s.Hint.Contains("not a diagnosis"));
            });
            Run("Summary: 0x9F hint mentions drivers and power", () =>
            {
                var s = CrashSummary.Build(new[] { Ev(now.AddDays(-1), CrashKind.BugCheck, 0x9F), Ev(now.AddDays(-5), CrashKind.BugCheck, 0x9F) }, now);
                Assert(s.Hint.Contains("drivers") && s.Hint.Contains("power"));
            });
            Run("Summary: a lone Kernel-Power crash is kept; unknown code and single crash wording", () =>
            {
                var s = CrashSummary.Build(new[] { Ev(now.AddDays(-3), CrashKind.KernelPower, 0xFFFFFF) }, now);
                Assert(s.Crashes.Count == 1 && s.TopCode == 0xFFFFFF && s.Hint.Contains("Unknown stop code"));
                var one = CrashSummary.Build(new[] { Ev(now.AddDays(-3), CrashKind.BugCheck, 0x0A) }, now);
                Assert(one.Hint.Contains("no pattern yet"));
            });
            Run("Summary: power loss without stop code counts as shutdown, 6008 merged with 41", () =>
            {
                var t = now.AddDays(-4);
                var s = CrashSummary.Build(new[] { Ev(t, CrashKind.KernelPower, 0), Ev(t.AddMinutes(1), CrashKind.UnexpectedShutdown), Ev(now.AddDays(-60), CrashKind.UnexpectedShutdown) }, now);
                Assert(s.Crashes.Count == 0 && s.Shutdowns.Count == 2 && s.Shutdowns30 == 1 && s.Shutdowns90 == 2);
                Assert(s.Hint.Contains("power loss") && s.TopCode == null);
            });
            Run("Summary: empty, null and unsorted input", () =>
            {
                Assert(CrashSummary.Build(null, now).Hint == "No crashes found in the log.");
                Assert(CrashSummary.Build(new List<CrashEvent>(), now).Crashes30 == 0);
                var s = CrashSummary.Build(new[] { Ev(now.AddDays(-30), CrashKind.BugCheck, 1), Ev(now.AddDays(-2), CrashKind.BugCheck, 2), null }, now);
                Assert(s.Crashes[0].StopCode == 2 && s.SummaryText().Contains("last 30 days"));
            });
            Run("Reports: text and HTML (HTML is escaped)", () =>
            {
                var s = CrashSummary.Build(SampleData.Events(now, false), now);
                var dumps = SampleData.Dumps(now, false).Files;
                var txt = ReportWriter.Text(s, dumps, now);
                Assert(txt.Contains("WHEA_UNCORRECTABLE_ERROR") && txt.Contains("DUMP FILES") && txt.Contains("not a diagnosis"));
                var html = ReportWriter.Html(s, dumps, now);
                Assert(html.StartsWith("<!DOCTYPE html>") && html.Contains("WHEA_UNCORRECTABLE_ERROR") && html.Contains("</html>"));
                var evil = new DumpFile { Name = "<script>x</script>", Status = DumpStatus.NotRead, Modified = now };
                var h2 = ReportWriter.Html(s, new List<DumpFile> { evil }, now);
                Assert(!h2.Contains("<script>x") && h2.Contains("&lt;script&gt;"));
                Assert(ReportWriter.Text(CrashSummary.Build(null, now), null, now).Contains("None found"));
            });
            Run("Explain: known, unknown and no-code events", () =>
            {
                Assert(ReportWriter.Explain(0x124, new ulong[] { 0, 1 }).Contains("What to try") && ReportWriter.Explain(0x124).Contains("Common causes"));
                Assert(ReportWriter.Explain(0x7777777).Contains("Unknown stop code"));
                Assert(ReportWriter.Explain(0).Contains("without a clean shutdown") && ReportWriter.Explain(null).Contains("No stop code"));
            });
            Run("Sample data: none gives nothing, sample gives crashes and a denied dump", () =>
            {
                Assert(SampleData.Events(now, true).Count == 0 && SampleData.Dumps(now, true).Files.Count == 0);
                var d = SampleData.Dumps(now, false);
                Assert(d.AnyNeedsAdministrator && d.Files.Any(f => f.Status == DumpStatus.StopCodeRead));
                Assert(CrashSummary.Build(SampleData.Events(now, false), now).Crashes.Count == 6);
                Assert(SampleData.IsNone("None") && !SampleData.IsNone("1"));
            });
            Run("Dump scanner reads headers from temp files (64-bit, 32-bit, junk, empty) and never changes them", () =>
            {
                var dir = Path.Combine(Path.GetTempPath(), "WUH_TEST_bsod_" + Guid.NewGuid().ToString("N"));
                try
                {
                    Directory.CreateDirectory(Path.Combine(dir, "Minidump"));
                    var m = Path.Combine(dir, "Minidump");
                    File.WriteAllBytes(Path.Combine(m, "a.dmp"), Dump64(0x50, 1, 2, 3, 4));
                    File.WriteAllBytes(Path.Combine(m, "b.dmp"), Dump32(0x7A, 1, 2, 3, 4));
                    File.WriteAllBytes(Path.Combine(m, "c.dmp"), new byte[] { 1, 2, 3 });
                    File.WriteAllBytes(Path.Combine(m, "d.dmp"), new byte[0]);
                    File.WriteAllBytes(Path.Combine(dir, "MEMORY.DMP"), Dump64(0x124, 0, 0, 0, 0));
                    File.WriteAllText(Path.Combine(m, "ignore.txt"), "x");
                    var before = Directory.GetFiles(m).Select(f => new FileInfo(f)).ToDictionary(f => f.Name, f => f.Length);
                    var r = DumpScanner.Scan(dir);
                    Assert(r.Files.Count == 5 && !r.FolderDenied && !r.AnyNeedsAdministrator);
                    Assert(r.Files.Single(f => f.Name == @"Minidump\a.dmp").StopCode == 0x50);
                    Assert(r.Files.Single(f => f.Name == @"Minidump\b.dmp").StopCode == 0x7A);
                    Assert(r.Files.Single(f => f.Name == "MEMORY.DMP").StopCode == 0x124);
                    Assert(r.Files.Single(f => f.Name == @"Minidump\c.dmp").Status == DumpStatus.NotRead && r.Files.Single(f => f.Name == @"Minidump\c.dmp").StopCodeText.Contains("not read"));
                    Assert(r.Files.Single(f => f.Name == @"Minidump\d.dmp").Status == DumpStatus.NotRead);
                    var after = Directory.GetFiles(m).Select(f => new FileInfo(f)).ToDictionary(f => f.Name, f => f.Length);
                    Assert(before.Count == after.Count && before.All(k => after[k.Key] == k.Value));
                    Assert(DumpScanner.Scan(Path.Combine(dir, "missing")).Files.Count == 0);
                }
                finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
            });
            Run("Dump size text", () =>
            {
                Assert(DumpFile.SizeText(0) == "1 KB" && DumpFile.SizeText(2048) == "2 KB" && DumpFile.SizeText(5L << 20) == "5.0 MB" && DumpFile.SizeText(3L << 30) == "3.0 GB");
            });

            if (args.Contains("--live"))
            {
                Run("LIVE: System event log is readable and every event parses", () =>
                {
                    var events = CrashLogReader.Read();
                    var s = CrashSummary.Build(events, DateTime.Now);
                    Console.WriteLine("       events read: " + events.Count + ", blue screens (merged): " + s.Crashes.Count + " (30 days: " + s.Crashes30 + ", 90 days: " + s.Crashes90 +
                        "), shutdowns without stop code: " + s.Shutdowns.Count);
                    Assert(events.All(e => e.Time <= DateTime.Now.AddMinutes(5)));
                    Assert(s.Crashes.Count + s.Shutdowns.Count <= events.Count);
                    Assert(s.SummaryText().Length > 0 && ReportWriter.Html(s, new List<DumpFile>(), DateTime.Now).Length > 0);
                });
                Run("LIVE: dump folder scan runs and reports counts only", () =>
                {
                    var r = DumpScanner.Scan();
                    Console.WriteLine("       dump files: " + r.Files.Count + ", folder denied: " + r.FolderDenied + ", stop code read: " + r.Files.Count(f => f.Status == DumpStatus.StopCodeRead) +
                        ", needs administrator: " + r.Files.Count(f => f.Status == DumpStatus.NeedsAdministrator));
                    Assert(r.Files.All(f => f.Name.Length > 0));
                });
            }

            Console.WriteLine();
            Console.WriteLine(_passed + " passed, " + Failures.Count + " failed");
            foreach (var f in Failures) Console.WriteLine("FAILED: " + f);
            return Failures.Count == 0 ? 0 : 1;
        }

        private static void Run(string name, Action test)
        {
            try
            {
                test();
                _passed++;
                Console.WriteLine("  ok   " + name);
            }
            catch (Exception ex)
            {
                Failures.Add(name + ": " + ex.Message);
                Console.WriteLine("  FAIL " + name + ": " + ex.Message);
            }
        }

        private static void Assert(bool condition, string message = "assertion failed")
        {
            if (!condition) throw new Exception(message);
        }
    }
}
