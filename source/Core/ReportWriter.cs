using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Text;

namespace BsodAnalyzer.Core
{
    public static class ReportWriter
    {
        public const string DateFormat = "yyyy-MM-dd HH:mm";

        /// <summary>Plain-English explanation of one stop code with the next steps.</summary>
        public static string Explain(uint? code, ulong[] parameters = null)
        {
            var sb = new StringBuilder();
            if (!code.HasValue || code.Value == 0)
                return "No stop code was recorded for this event. The PC restarted without a clean shutdown (for example power loss, a freeze or holding the power button).";
            var info = StopCodes.Lookup(code.Value);
            sb.AppendLine(StopCodes.Describe(code.Value));
            if (info == null)
            {
                sb.Append("Search for the code in Microsoft's Bug Check Code Reference: " + StopCodes.ReferenceUrl);
            }
            else
            {
                sb.AppendLine(info.Meaning);
                sb.AppendLine("Common causes: " + info.Cause + ".");
                sb.AppendLine("What to try:");
                for (var i = 0; i < info.Steps.Length; i++) sb.AppendLine("  " + (i + 1) + ". " + info.Steps[i]);
            }
            if (parameters != null && parameters.Length > 0)
            {
                var p = new string[parameters.Length];
                for (var i = 0; i < p.Length; i++) p[i] = "0x" + parameters[i].ToString("X");
                sb.Append("Parameters: " + string.Join(", ", p));
            }
            return sb.ToString().TrimEnd();
        }

        public static string Text(CrashSummary s, IList<DumpFile> dumps, DateTime now)
        {
            var sb = new StringBuilder();
            sb.AppendLine("BSOD Analyzer report");
            sb.AppendLine("Created " + now.ToString(DateFormat, CultureInfo.InvariantCulture));
            sb.AppendLine();
            sb.AppendLine("SUMMARY");
            sb.AppendLine(s.SummaryText());
            sb.AppendLine();
            sb.AppendLine("CRASH HISTORY (duplicate log entries for the same crash are merged)");
            var any = false;
            foreach (var e in s.Incidents)
            {
                any = true;
                sb.AppendLine(e.Time.ToString(DateFormat, CultureInfo.InvariantCulture) + "  " + e.KindText + "  " + (e.IsCrash && e.StopCode.HasValue ? StopCodes.Describe(e.StopCode.Value) : e.IsCrash ? "stop code not recorded" : "no stop code"));
                if (e.ParametersText.Length > 0) sb.AppendLine("    Parameters: " + e.ParametersText);
            }
            if (!any) sb.AppendLine("None found.");
            sb.AppendLine();
            sb.AppendLine("DUMP FILES");
            if (dumps == null || dumps.Count == 0) sb.AppendLine("None found, or they could not be listed.");
            else foreach (var d in dumps)
                    sb.AppendLine(d.Name + "  " + d.Modified.ToString(DateFormat, CultureInfo.InvariantCulture) + "  " + DumpFile.SizeText(d.Size) + "  " + d.StopCodeText);
            sb.AppendLine();
            sb.AppendLine("The hints above are common causes, not a diagnosis. Stop code list: " + StopCodes.ReferenceUrl);
            return sb.ToString();
        }

        public static string Html(CrashSummary s, IList<DumpFile> dumps, DateTime now)
        {
            string H(string t) => WebUtility.HtmlEncode(t ?? "");
            var sb = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>BSOD Analyzer report</title>");
            sb.AppendLine("<style>body{font-family:Segoe UI,Arial,sans-serif;margin:2em;color:#222}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}th{background:#eef}</style></head><body>");
            sb.AppendLine("<h1>BSOD Analyzer report</h1><p>Created " + H(now.ToString(DateFormat, CultureInfo.InvariantCulture)) + "</p>");
            sb.AppendLine("<h2>Summary</h2><p>" + H(s.SummaryText()).Replace("\r\n", "<br>") + "</p>");
            sb.AppendLine("<h2>Crash history</h2><p>Duplicate log entries for the same crash are merged.</p>");
            sb.AppendLine("<table><tr><th>When</th><th>Type</th><th>Stop code</th><th>Parameters</th></tr>");
            foreach (var e in s.Incidents)
                sb.AppendLine("<tr><td>" + H(e.Time.ToString(DateFormat, CultureInfo.InvariantCulture)) + "</td><td>" + H(e.KindText) + "</td><td>" +
                    H(e.IsCrash && e.StopCode.HasValue ? StopCodes.Describe(e.StopCode.Value) : e.IsCrash ? "not recorded" : "none") + "</td><td>" + H(e.ParametersText) + "</td></tr>");
            sb.AppendLine("</table>");
            sb.AppendLine("<h2>Dump files</h2>");
            if (dumps == null || dumps.Count == 0) sb.AppendLine("<p>None found, or they could not be listed.</p>");
            else
            {
                sb.AppendLine("<table><tr><th>File</th><th>Modified</th><th>Size</th><th>Stop code</th></tr>");
                foreach (var d in dumps)
                    sb.AppendLine("<tr><td>" + H(d.Name) + "</td><td>" + H(d.Modified.ToString(DateFormat, CultureInfo.InvariantCulture)) + "</td><td>" + H(DumpFile.SizeText(d.Size)) + "</td><td>" + H(d.StopCodeText) + "</td></tr>");
                sb.AppendLine("</table>");
            }
            sb.AppendLine("<h2>Stop codes seen</h2>");
            var seen = new SortedDictionary<uint, bool>();
            foreach (var e in s.Crashes) if (e.StopCode.HasValue && e.StopCode.Value != 0) seen[e.StopCode.Value] = true;
            foreach (var d in dumps ?? new List<DumpFile>()) if (d.Status == DumpStatus.StopCodeRead) seen[d.StopCode] = true;
            if (seen.Count == 0) sb.AppendLine("<p>None.</p>");
            foreach (var code in seen.Keys) sb.AppendLine("<h3>" + H(StopCodes.Describe(code)) + "</h3><pre>" + H(Explain(code)) + "</pre>");
            sb.AppendLine("<p>The hints are common causes, not a diagnosis. Stop code list: " + H(StopCodes.ReferenceUrl) + "</p></body></html>");
            return sb.ToString();
        }
    }
}
