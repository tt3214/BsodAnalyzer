using System;

namespace BsodAnalyzer.Core
{
    public sealed class DumpHeaderResult
    {
        public bool Ok;
        public bool Is64Bit;
        public uint StopCode;
        public ulong[] Parameters;
        /// <summary>Why the stop code was not read (when Ok is false).</summary>
        public string Reason = "";
    }

    /// <summary>
    /// Reads only the stop code and its four parameters from the first bytes of a Windows kernel dump (DUMP_HEADER).
    /// Layout (checked against the Volatility "Crash Address Space" documentation and WinDbg's dt nt!_DUMP_HEADER):
    ///   both:   0x00 "PAGE", 0x04 "DU64" (64-bit) or "DUMP" (32-bit)
    ///   64-bit: BugCheckCode (32-bit) at 0x38, four 64-bit parameters from 0x40
    ///   32-bit: BugCheckCode (32-bit) at 0x28, four 32-bit parameters from 0x2C
    /// Nothing from the dump is loaded or executed; only these numbers are read.
    /// </summary>
    public static class DumpHeader
    {
        public const int BytesNeeded = 0x60;

        public static DumpHeaderResult Parse(byte[] bytes, int length)
        {
            if (bytes == null) length = 0;
            else if (length > bytes.Length) length = bytes.Length;
            if (length < 8) return Fail("File too short to be a kernel dump.");
            if (!Tag(bytes, 0, "PAGE"))
                return Fail(Tag(bytes, 0, "MDMP") ? "This is an application (user-mode) dump, not a Windows crash dump." : "Not a Windows kernel dump (signature not recognised).");
            if (Tag(bytes, 4, "DU64"))
            {
                if (length < 0x60) return Fail("Dump header is incomplete.");
                var p = new ulong[4];
                for (var i = 0; i < 4; i++) p[i] = BitConverter.ToUInt64(bytes, 0x40 + 8 * i);
                return new DumpHeaderResult { Ok = true, Is64Bit = true, StopCode = BitConverter.ToUInt32(bytes, 0x38), Parameters = p };
            }
            if (Tag(bytes, 4, "DUMP"))
            {
                if (length < 0x3C) return Fail("Dump header is incomplete.");
                var p = new ulong[4];
                for (var i = 0; i < 4; i++) p[i] = BitConverter.ToUInt32(bytes, 0x2C + 4 * i);
                return new DumpHeaderResult { Ok = true, Is64Bit = false, StopCode = BitConverter.ToUInt32(bytes, 0x28), Parameters = p };
            }
            return Fail("Unknown dump type (stop code not read).");
        }

        private static DumpHeaderResult Fail(string reason) => new DumpHeaderResult { Ok = false, Reason = reason };

        private static bool Tag(byte[] b, int offset, string tag)
        {
            for (var i = 0; i < 4; i++) if (b[offset + i] != (byte)tag[i]) return false;
            return true;
        }
    }
}
