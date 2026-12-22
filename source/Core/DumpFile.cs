using System;
using System.Collections.Generic;

namespace BsodAnalyzer.Core
{
    public enum DumpStatus { StopCodeRead, NeedsAdministrator, InUse, NotRead }

    public sealed class DumpFile
    {
        public string Name;
        public DateTime Modified;
        public long Size;
        public DumpStatus Status;
        public string Reason = "";
        public uint StopCode;
        public ulong[] Parameters;

        public string StopCodeText
        {
            get
            {
                switch (Status)
                {
                    case DumpStatus.StopCodeRead: return StopCodes.Describe(StopCode);
                    case DumpStatus.NeedsAdministrator: return "Needs administrator to read";
                    case DumpStatus.InUse: return "File is in use; stop code not read";
                    default: return "Stop code not read" + (Reason.Length > 0 ? " (" + Reason.TrimEnd('.') + ")" : "");
                }
            }
        }

        public static string SizeText(long bytes)
        {
            if (bytes >= 1L << 30) return (bytes / (double)(1L << 30)).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + " GB";
            if (bytes >= 1L << 20) return (bytes / (double)(1L << 20)).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + " MB";
            return Math.Max(1, (bytes + 1023) / 1024) + " KB";
        }
    }

    public sealed class DumpScanResult
    {
        public List<DumpFile> Files = new List<DumpFile>();
        /// <summary>The Minidump folder exists but could not be listed without administrator rights.</summary>
        public bool FolderDenied;

        public bool AnyNeedsAdministrator
        {
            get
            {
                if (FolderDenied) return true;
                foreach (var f in Files) if (f.Status == DumpStatus.NeedsAdministrator) return true;
                return false;
            }
        }
    }
}
