using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using BsodAnalyzer.Core;

namespace BsodAnalyzer.Sys
{
    /// <summary>Reads crash-related events from the System log (read-only).</summary>
    public static class CrashLogReader
    {
        public const int MaxEvents = 3000;
        public const int DaysBack = 365;

        public static List<CrashEvent> Read(int daysBack = DaysBack)
        {
            var xpath = EventParser.BuildXPath(daysBack);
            var result = new List<CrashEvent>();
            var query = new EventLogQuery("System", PathType.LogName, xpath) { ReverseDirection = true };
            using (var reader = new EventLogReader(query))
            {
                EventRecord rec;
                while (result.Count < MaxEvents && (rec = reader.ReadEvent()) != null)
                    using (rec)
                    {
                        var e = EventParser.Parse(rec.ToXml());
                        if (e != null) result.Add(e);
                    }
            }
            return result;
        }
    }

    /// <summary>Lists dump files and reads only the small header of each (read-only, never deletes or opens anything for writing).</summary>
    public static class DumpScanner
    {
        public static string WindowsDirectory => Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";

        public static DumpScanResult Scan() => Scan(WindowsDirectory);

        public static DumpScanResult Scan(string windowsDir)
        {
            var result = new DumpScanResult();
            var mini = Path.Combine(windowsDir, "Minidump");
            var paths = new List<string>();
            var full = Path.Combine(windowsDir, "MEMORY.DMP");
            if (File.Exists(full)) paths.Add(full);
            try
            {
                if (Directory.Exists(mini)) paths.AddRange(Directory.GetFiles(mini, "*.dmp"));
            }
            catch (UnauthorizedAccessException) { result.FolderDenied = true; }
            catch (IOException) { result.FolderDenied = true; }
            foreach (var p in paths)
            {
                var f = ReadOne(p, windowsDir);
                if (f != null) result.Files.Add(f);
            }
            result.Files.Sort((a, b) => b.Modified.CompareTo(a.Modified));
            return result;
        }

        public static DumpFile ReadOne(string path, string windowsDir)
        {
            var f = new DumpFile { Name = RelativeName(path, windowsDir) };
            try
            {
                var info = new FileInfo(path);
                f.Modified = info.LastWriteTime;
                f.Size = info.Length;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException) { return null; }
            try
            {
                var buffer = new byte[DumpHeader.BytesNeeded];
                int got;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    got = ReadUpTo(fs, buffer);
                var h = DumpHeader.Parse(buffer, got);
                if (h.Ok) { f.Status = DumpStatus.StopCodeRead; f.StopCode = h.StopCode; f.Parameters = h.Parameters; }
                else { f.Status = DumpStatus.NotRead; f.Reason = h.Reason; }
            }
            catch (UnauthorizedAccessException) { f.Status = DumpStatus.NeedsAdministrator; }
            catch (IOException ex) when (ex is FileNotFoundException == false) { f.Status = DumpStatus.InUse; }
            catch (IOException) { return null; }
            return f;
        }

        private static string RelativeName(string path, string windowsDir)
        {
            var dir = windowsDir.TrimEnd('\\') + "\\";
            return path.StartsWith(dir, StringComparison.OrdinalIgnoreCase) ? path.Substring(dir.Length) : Path.GetFileName(path);
        }

        private static int ReadUpTo(Stream s, byte[] buffer)
        {
            var total = 0;
            int n;
            while (total < buffer.Length && (n = s.Read(buffer, total, buffer.Length - total)) > 0) total += n;
            return total;
        }
    }
}
