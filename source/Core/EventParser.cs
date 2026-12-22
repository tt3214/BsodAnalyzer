using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace BsodAnalyzer.Core
{
    /// <summary>Turns the XML of a System log event into a <see cref="CrashEvent"/>. Pure text parsing, no event log access.</summary>
    public static class EventParser
    {
        public const string XPath =
            "*[System[(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting' or @Name='BugCheck'] and EventID=1001)" +
            " or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41)" +
            " or (Provider[@Name='EventLog'] and EventID=6008)]]";

        /// <summary>The same query limited to the last <paramref name="daysBack"/> days.</summary>
        public static string BuildXPath(int daysBack) =>
            "*[System[TimeCreated[timediff(@SystemTime) <= " + (daysBack * 86400000L).ToString(CultureInfo.InvariantCulture) + "] and (" +
            "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting' or @Name='BugCheck'] and EventID=1001)" +
            " or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41)" +
            " or (Provider[@Name='EventLog'] and EventID=6008))]]";

        private static readonly Regex BugCheckText = new Regex(@"0x([0-9a-fA-F]{1,8})\s*\(([^)]*)\)", RegexOptions.Compiled);

        /// <summary>Returns null for events that are not crash-related or whose XML cannot be read.</summary>
        public static CrashEvent Parse(string xml)
        {
            XDocument doc;
            try { doc = XDocument.Parse(xml); }
            catch (System.Xml.XmlException) { return null; }
            var ev = doc.Root;
            if (ev == null) return null;
            var sys = Child(ev, "System");
            if (sys == null) return null;
            var provider = (string)Child(sys, "Provider")?.Attribute("Name") ?? "";
            int id;
            if (!int.TryParse(Child(sys, "EventID")?.Value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out id)) return null;
            var stamp = (string)Child(sys, "TimeCreated")?.Attribute("SystemTime");
            DateTime utc;
            if (stamp == null || !DateTime.TryParse(stamp, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out utc)) return null;
            var time = utc.ToLocalTime();

            var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var all = new List<string>();
            var eventData = Child(ev, "EventData");
            if (eventData != null)
                foreach (var d in eventData.Elements())
                {
                    if (d.Name.LocalName != "Data") continue;
                    all.Add(d.Value);
                    var name = (string)d.Attribute("Name");
                    if (!string.IsNullOrEmpty(name)) data[name] = d.Value.Trim();
                }

            if (id == 1001 && (provider == "Microsoft-Windows-WER-SystemErrorReporting" || provider == "BugCheck"))
            {
                var e = new CrashEvent { Time = time, Kind = CrashKind.BugCheck };
                foreach (var text in all)
                {
                    var m = BugCheckText.Match(text);
                    if (!m.Success) continue;
                    e.StopCode = Convert.ToUInt32(m.Groups[1].Value, 16);
                    e.Parameters = ParseList(m.Groups[2].Value);
                    break;
                }
                return e;
            }
            if (id == 41 && provider == "Microsoft-Windows-Kernel-Power")
            {
                var e = new CrashEvent { Time = time, Kind = CrashKind.KernelPower };
                string code;
                if (data.TryGetValue("BugcheckCode", out code)) e.StopCode = ParseNumber(code);
                if (e.StopCode.HasValue && e.StopCode.Value != 0)
                {
                    var p = new List<ulong>();
                    for (var i = 1; i <= 4; i++)
                    {
                        string v;
                        ulong n;
                        if (data.TryGetValue("BugcheckParameter" + i, out v) && TryNumber(v, out n)) p.Add(n);
                    }
                    if (p.Count > 0) e.Parameters = p.ToArray();
                }
                return e;
            }
            if (id == 6008 && provider == "EventLog")
                return new CrashEvent { Time = time, Kind = CrashKind.UnexpectedShutdown };
            return null;
        }

        private static XElement Child(XElement parent, string localName)
        {
            foreach (var c in parent.Elements()) if (c.Name.LocalName == localName) return c;
            return null;
        }

        private static ulong[] ParseList(string text)
        {
            var result = new List<ulong>();
            foreach (var part in text.Split(','))
            {
                ulong n;
                if (TryNumber(part, out n)) result.Add(n);
            }
            return result.ToArray();
        }

        /// <summary>Accepts "0x1F" (hex) or "159" (decimal).</summary>
        private static bool TryNumber(string text, out ulong value)
        {
            value = 0;
            text = (text ?? "").Trim();
            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return ulong.TryParse(text.Substring(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value);
            return ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
        }

        private static uint? ParseNumber(string text)
        {
            ulong n;
            return TryNumber(text, out n) && n <= uint.MaxValue ? (uint?)n : null;
        }
    }
}
