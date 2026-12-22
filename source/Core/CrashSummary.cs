using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace BsodAnalyzer.Core
{
    /// <summary>Merges the several log entries one crash leaves behind and works out the counts and hint.</summary>
    public sealed class CrashSummary
    {
        public static readonly TimeSpan MergeWindow = TimeSpan.FromMinutes(30);

        /// <summary>Blue screens, newest first.</summary>
        public List<CrashEvent> Crashes = new List<CrashEvent>();
        /// <summary>Unexpected restarts/shutdowns with no stop code (power loss, freeze, power button), newest first.</summary>
        public List<CrashEvent> Shutdowns = new List<CrashEvent>();
        public int Crashes30, Crashes90, Shutdowns30, Shutdowns90;
        public uint? TopCode;
        public int TopCount;
        public string Hint = "";

        public IEnumerable<CrashEvent> Incidents => Crashes.Concat(Shutdowns).OrderByDescending(e => e.Time);

        public static CrashSummary Build(IEnumerable<CrashEvent> events, DateTime now)
        {
            var s = new CrashSummary();
            var list = (events ?? Enumerable.Empty<CrashEvent>()).Where(e => e != null).OrderBy(e => e.Time).ToList();
            var crashes = new List<CrashEvent>();
            foreach (var e in list.Where(e => e.Kind == CrashKind.BugCheck)) crashes.Add(e);
            foreach (var e in list.Where(e => e.Kind == CrashKind.KernelPower && e.IsCrash))
            {
                var dup = crashes.Any(c => c.Kind == CrashKind.BugCheck && Near(c, e) && (!c.StopCode.HasValue || c.StopCode == e.StopCode));
                if (!dup) crashes.Add(e);
            }
            var shutdowns = new List<CrashEvent>();
            foreach (var e in list.Where(e => e.Kind == CrashKind.KernelPower && !e.IsCrash))
                if (!crashes.Any(c => Near(c, e))) shutdowns.Add(e);
            foreach (var e in list.Where(e => e.Kind == CrashKind.UnexpectedShutdown))
                if (!crashes.Any(c => Near(c, e)) && !shutdowns.Any(c => Near(c, e))) shutdowns.Add(e);

            s.Crashes = crashes.OrderByDescending(e => e.Time).ToList();
            s.Shutdowns = shutdowns.OrderByDescending(e => e.Time).ToList();
            s.Crashes30 = s.Crashes.Count(e => e.Time >= now.AddDays(-30));
            s.Crashes90 = s.Crashes.Count(e => e.Time >= now.AddDays(-90));
            s.Shutdowns30 = s.Shutdowns.Count(e => e.Time >= now.AddDays(-30));
            s.Shutdowns90 = s.Shutdowns.Count(e => e.Time >= now.AddDays(-90));

            var groups = s.Crashes.Where(e => e.StopCode.HasValue && e.StopCode.Value != 0).GroupBy(e => e.StopCode.Value)
                .OrderByDescending(g => g.Count()).ThenByDescending(g => g.Max(e => e.Time)).ToList();
            if (groups.Count > 0) { s.TopCode = groups[0].Key; s.TopCount = groups[0].Count(); }
            s.Hint = MakeHint(s);
            return s;
        }

        private static bool Near(CrashEvent a, CrashEvent b) => Math.Abs((a.Time - b.Time).TotalMinutes) <= MergeWindow.TotalMinutes;

        private static string MakeHint(CrashSummary s)
        {
            if (s.Crashes.Count == 0)
                return s.Shutdowns.Count == 0 ? "No crashes found in the log." :
                    "No blue screens, but the PC restarted without a clean shutdown. Common causes: power loss, a frozen PC, holding the power button, or a hardware or power supply problem.";
            if (!s.TopCode.HasValue) return "The stop code of the crashes could not be read from the log.";
            var info = StopCodes.Lookup(s.TopCode.Value);
            var name = StopCodes.Hex(s.TopCode.Value) + (info != null ? " " + info.Name : "");
            if (info == null)
                return "Most frequent: " + name + (s.TopCount > 1 ? " (" + s.TopCount + " times)" : "") + ". " + StopCodes.UnknownText + ".";
            if (s.TopCount < 2)
                return "Only one crash with a known stop code so far (" + name + "), so there is no pattern yet. Common causes: " + info.Cause + ".";
            return "Most frequent: " + name + " (" + s.TopCount + " times). Common causes: " + info.Cause + ". This is a hint, not a diagnosis.";
        }

        public string SummaryText()
        {
            var sb = new StringBuilder();
            sb.AppendLine("Blue screens in the last 30 days: " + Crashes30 + "   |   last 90 days: " + Crashes90);
            sb.AppendLine("Unexpected shutdowns without a stop code, last 30 days: " + Shutdowns30 + "   |   last 90 days: " + Shutdowns90);
            sb.AppendLine("Most frequent stop code: " + (TopCode.HasValue
                ? StopCodes.Hex(TopCode.Value) + " " + (StopCodes.Lookup(TopCode.Value)?.Name ?? "(unknown)") + " (" + TopCount + (TopCount == 1 ? " time)" : " times)")
                : "none"));
            sb.Append(Hint);
            return sb.ToString();
        }
    }
}
