using System;
using System.Collections.Generic;

namespace BsodAnalyzer.Core
{
    /// <summary>Made-up crashes for screenshots (WUH_SAMPLE=1; WUH_SAMPLE=none for no crashes), so a real PC's history is never shown.</summary>
    public static class SampleData
    {
        public static bool IsNone(string value) => string.Equals(value, "none", StringComparison.OrdinalIgnoreCase);

        public static List<CrashEvent> Events(DateTime now, bool none)
        {
            var list = new List<CrashEvent>();
            if (none) return list;
            void Crash(double daysAgo, uint code, ulong p1, ulong p2, ulong p3, ulong p4)
            {
                var t = now.AddDays(-daysAgo).AddMinutes(-(daysAgo * 37 % 50));
                var p = new[] { p1, p2, p3, p4 };
                list.Add(new CrashEvent { Time = t, Kind = CrashKind.BugCheck, StopCode = code, Parameters = p });
                list.Add(new CrashEvent { Time = t.AddMinutes(-1), Kind = CrashKind.KernelPower, StopCode = code, Parameters = p });
                list.Add(new CrashEvent { Time = t.AddMinutes(1), Kind = CrashKind.UnexpectedShutdown });
            }
            Crash(2, 0x124, 0, 0xFFFFA8000A1B2028, 0xBE200000, 0x800403);
            Crash(9, 0x9F, 3, 0xFFFF8E0012345678, 0xFFFFF80011223344, 0xFFFF8E0099887766);
            Crash(16, 0x124, 0, 0xFFFFA8000A1B2028, 0xBE200000, 0x800403);
            Crash(34, 0xD1, 0x20, 2, 0, 0xFFFFF80055667788);
            Crash(51, 0x124, 0, 0xFFFFA8000A1B2028, 0xBE200000, 0x800403);
            Crash(120, 0x133, 1, 0x1E00, 0, 0);
            list.Add(new CrashEvent { Time = now.AddDays(-22), Kind = CrashKind.KernelPower, StopCode = 0 });
            list.Add(new CrashEvent { Time = now.AddDays(-22).AddMinutes(1), Kind = CrashKind.UnexpectedShutdown });
            return list;
        }

        public static DumpScanResult Dumps(DateTime now, bool none)
        {
            var r = new DumpScanResult();
            if (none) return r;
            void Add(string name, double daysAgo, long size, uint code, ulong p1, ulong p2, ulong p3, ulong p4) =>
                r.Files.Add(new DumpFile { Name = name, Modified = now.AddDays(-daysAgo), Size = size, Status = DumpStatus.StopCodeRead, StopCode = code, Parameters = new[] { p1, p2, p3, p4 } });
            Add("MEMORY.DMP", 2, 1900L * 1024 * 1024, 0x124, 0, 0xFFFFA8000A1B2028, 0xBE200000, 0x800403);
            Add("Minidump\\110126-10234-01.dmp", 16, 2400L * 1024, 0x124, 0, 0xFFFFA8000A1B2028, 0xBE200000, 0x800403);
            Add("Minidump\\100126-9875-01.dmp", 34, 2350L * 1024, 0xD1, 0x20, 2, 0, 0xFFFFF80055667788);
            r.Files.Add(new DumpFile { Name = "Minidump\\091026-8123-01.dmp", Modified = now.AddDays(-51), Size = 2200L * 1024, Status = DumpStatus.NeedsAdministrator });
            return r;
        }
    }
}
