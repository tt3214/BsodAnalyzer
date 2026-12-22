using System;

namespace BsodAnalyzer.Core
{
    public enum CrashKind
    {
        /// <summary>System error reporting event 1001: "The computer has rebooted from a bugcheck".</summary>
        BugCheck,
        /// <summary>Kernel-Power event 41: the PC restarted without a clean shutdown.</summary>
        KernelPower,
        /// <summary>EventLog event 6008: the previous shutdown was unexpected.</summary>
        UnexpectedShutdown,
    }

    public sealed class CrashEvent
    {
        public DateTime Time;                // local time
        public CrashKind Kind;
        public uint? StopCode;               // null when the event has none (or it could not be read)
        public ulong[] Parameters;           // up to 4 stop code parameters, may be null

        /// <summary>True for a bug check event, or a Kernel-Power event with a non-zero stop code.</summary>
        public bool IsCrash => Kind == CrashKind.BugCheck || (Kind == CrashKind.KernelPower && StopCode.HasValue && StopCode.Value != 0);

        public string KindText
        {
            get
            {
                switch (Kind)
                {
                    case CrashKind.BugCheck: return "Blue screen";
                    case CrashKind.KernelPower: return IsCrash ? "Blue screen (Kernel-Power)" : "Unexpected restart";
                    default: return "Unexpected shutdown";
                }
            }
        }

        public string ParametersText
        {
            get
            {
                if (Parameters == null || Parameters.Length == 0) return "";
                var s = new string[Parameters.Length];
                for (var i = 0; i < s.Length; i++) s[i] = "0x" + Parameters[i].ToString("X");
                return string.Join(", ", s);
            }
        }
    }
}
