using System.Collections.Generic;

namespace BsodAnalyzer.Core
{
    public sealed class StopCodeInfo
    {
        public uint Code;
        public string Name;
        /// <summary>Short phrase used in the summary hint: "common causes: ...".</summary>
        public string Cause;
        public string Meaning;
        public string[] Steps;
    }

    /// <summary>
    /// Stop codes (bug check codes) taken from Microsoft's "Bug Check Code Reference". Only codes whose
    /// name is certain are listed; everything else is shown as unknown with a pointer to Microsoft's list.
    /// </summary>
    public static class StopCodes
    {
        public const string ReferenceUrl = "https://learn.microsoft.com/windows-hardware/drivers/debugger/bug-check-code-reference2";
        public const string UnknownText = "Unknown stop code \u2014 search Microsoft's Bug Check Code Reference";

        private static readonly Dictionary<uint, StopCodeInfo> Table = Build();

        public static string Hex(uint code) => "0x" + code.ToString("X8");

        public static StopCodeInfo Lookup(uint code)
        {
            StopCodeInfo info;
            return Table.TryGetValue(code, out info) ? info : null;
        }

        /// <summary>"0x0000000A IRQL_NOT_LESS_OR_EQUAL", or the code with the unknown-code text.</summary>
        public static string Describe(uint code)
        {
            var i = Lookup(code);
            return Hex(code) + " " + (i != null ? i.Name : UnknownText);
        }

        public static int Count => Table.Count;
        public static IEnumerable<StopCodeInfo> All => Table.Values;

        private const string Drv = "Update or roll back the most recently installed or updated driver (graphics, network, storage, antivirus).";
        private const string Upd = "Install pending Windows Updates and the latest drivers from the PC or motherboard maker.";
        private const string Mem = "Run Windows Memory Diagnostic (search the Start menu for it) to test the RAM.";
        private const string Sfc = "Open a Command Prompt as administrator and run: sfc /scannow, then DISM /Online /Cleanup-Image /RestoreHealth.";
        private const string Chk = "Check the disk: run chkdsk C: /scan as administrator and look at the drive's health (SMART) with the maker's tool.";
        private const string Oc = "Turn off overclocking or XMP/EXPO memory profiles in the BIOS and check that fans and heat sinks are clean.";
        private const string Gpu = "Clean-install the latest graphics driver from the graphics card maker's site.";

        private static Dictionary<uint, StopCodeInfo> Build()
        {
            var d = new Dictionary<uint, StopCodeInfo>();
            void Add(uint code, string name, string cause, string meaning, params string[] steps) =>
                d[code] = new StopCodeInfo { Code = code, Name = name, Cause = cause, Meaning = meaning, Steps = steps };

            Add(0x0A, "IRQL_NOT_LESS_OR_EQUAL", "faulty or outdated drivers, or bad memory",
                "Kernel-mode code touched memory it was not allowed to at that moment. Usually a driver bug, sometimes failing RAM.", Drv, Mem, Upd);
            Add(0x19, "BAD_POOL_HEADER", "faulty drivers or bad memory",
                "Windows found damaged data in the memory area drivers use.", Drv, Mem, Sfc);
            Add(0x1A, "MEMORY_MANAGEMENT", "bad memory (RAM) or faulty drivers",
                "A serious problem was found in how Windows manages memory.", Mem, Oc, Drv);
            Add(0x1E, "KMODE_EXCEPTION_NOT_HANDLED", "faulty drivers or software, or bad memory",
                "A kernel-mode program raised an error that nothing handled.", Drv, Upd, Mem);
            Add(0x23, "FAT_FILE_SYSTEM", "disk or file system problems",
                "A problem was found in the FAT or exFAT file system.", Chk, "Disconnect external drives or memory cards and see if the crashes stop.");
            Add(0x24, "NTFS_FILE_SYSTEM", "disk or file system problems",
                "A problem occurred in the NTFS file system driver, often because of disk errors.", Chk, Sfc, "Make a backup of important files soon.");
            Add(0x2E, "DATA_BUS_ERROR", "bad memory or hardware faults",
                "A parity error was detected in system memory or on the data bus.", Mem, Oc, "If it keeps happening, have the hardware checked.");
            Add(0x3B, "SYSTEM_SERVICE_EXCEPTION", "faulty drivers or system files",
                "An error happened while Windows was switching from normal code to kernel code.", Drv, Sfc, Upd);
            Add(0x3F, "NO_MORE_SYSTEM_PTES", "a driver using too much memory",
                "Windows ran out of a system memory resource, normally because a driver leaked it.", Drv, Upd);
            Add(0x44, "MULTIPLE_IRP_COMPLETE_REQUESTS", "faulty drivers",
                "A driver reported the same request as finished twice.", Drv, Upd);
            Add(0x4E, "PFN_LIST_CORRUPT", "faulty drivers or bad memory",
                "The list Windows uses to track memory pages was damaged.", Drv, Mem);
            Add(0x50, "PAGE_FAULT_IN_NONPAGED_AREA", "bad memory, faulty drivers or disk problems",
                "Windows looked for data in memory that should have been there but was not.", Mem, Drv, Chk);
            Add(0x77, "KERNEL_STACK_INPAGE_ERROR", "disk, cable or memory problems",
                "Windows could not read kernel data back from the page file.", Chk, Mem, "Check the drive's data and power cables if it is a desktop PC.");
            Add(0x7A, "KERNEL_DATA_INPAGE_ERROR", "disk, cable or memory problems",
                "Windows could not read needed data from the disk into memory.", Chk, Mem, "Check the drive's data and power cables if it is a desktop PC.");
            Add(0x7B, "INACCESSIBLE_BOOT_DEVICE", "storage drivers or disk problems",
                "Windows lost access to the drive it starts from.", "If it began after a BIOS or storage mode change (AHCI/RAID), undo that change.", Chk, Drv);
            Add(0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "faulty drivers",
                "A system thread raised an error that nothing handled, usually inside a driver.", Drv, Upd, Sfc);
            Add(0x7F, "UNEXPECTED_KERNEL_MODE_TRAP", "bad memory, overheating or faulty hardware",
                "The processor reported a fault that Windows could not recover from.", Mem, Oc, Drv);
            Add(0x80, "NMI_HARDWARE_FAILURE", "hardware faults",
                "The hardware reported a serious error through a non-maskable interrupt.", "Update the BIOS/UEFI and chipset drivers.", Mem, "If it repeats, have the hardware checked.");
            Add(0x8E, "KERNEL_MODE_EXCEPTION_NOT_HANDLED", "faulty drivers or bad memory",
                "A kernel-mode program raised an error that nothing handled.", Drv, Mem, Upd);
            Add(0x9C, "MACHINE_CHECK_EXCEPTION", "hardware faults",
                "The processor reported a fatal hardware error.", Oc, "Update the BIOS/UEFI and check temperatures.", "If it repeats, have the CPU, memory and power supply checked.");
            Add(0x9F, "DRIVER_POWER_STATE_FAILURE", "drivers or power-management (sleep) settings",
                "A driver did not respond correctly while the PC was changing power state (sleep, wake, shut down).", Drv, "Check the power-management options of USB, network and graphics devices in Device Manager.", Upd);
            Add(0xA0, "INTERNAL_POWER_ERROR", "drivers, firmware or power settings",
                "The power manager hit a serious internal error.", Upd, Drv, "Update the BIOS/UEFI.");
            Add(0xBE, "ATTEMPTED_WRITE_TO_READONLY_MEMORY", "faulty drivers",
                "A driver tried to write to memory that is read-only.", Drv, Upd);
            Add(0xC1, "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION", "faulty drivers",
                "A driver wrote outside the memory it was given.", Drv, "If you turned on Driver Verifier, note which driver it blames.");
            Add(0xC2, "BAD_POOL_CALLER", "faulty drivers or software",
                "A driver or program asked Windows for memory in a way that is not allowed.", Drv, Upd, Mem);
            Add(0xC4, "DRIVER_VERIFIER_DETECTED_VIOLATION", "a driver that Driver Verifier is checking",
                "Driver Verifier (a Windows debugging tool) caught a driver breaking the rules.", "If you did not turn Driver Verifier on yourself, run verifier /reset as administrator.", Drv);
            Add(0xC5, "DRIVER_CORRUPTED_EXPOOL", "faulty drivers or bad memory",
                "Memory used by drivers was found damaged at a moment when it should not be touched.", Drv, Mem);
            Add(0xCE, "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS", "faulty drivers",
                "A driver was unloaded while it still had work in progress.", Drv, Upd);
            Add(0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "faulty drivers (often network or graphics)",
                "A driver touched memory it was not allowed to at that moment.", Drv, Upd, Mem);
            Add(0xD5, "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", "faulty drivers",
                "A driver used memory after giving it back to Windows.", Drv, Upd);
            Add(0xE2, "MANUALLY_INITIATED_CRASH", "a crash started on purpose",
                "The crash was started on purpose, for example with a keyboard shortcut or a debugging tool.", "Nothing to fix unless it was not you. Check whether the crash-on-keyboard setting was turned on.");
            Add(0xEA, "THREAD_STUCK_IN_DEVICE_DRIVER", "the graphics driver or graphics card",
                "A driver got stuck in a loop, normally the graphics driver.", Gpu, Drv, Oc);
            Add(0xEF, "CRITICAL_PROCESS_DIED", "damaged system files, disk problems or drivers",
                "A process Windows cannot run without stopped.", Sfc, Chk, Drv);
            Add(0xF4, "CRITICAL_OBJECT_TERMINATION", "disk problems or damaged system files",
                "A process or thread Windows needs was ended, often because the disk stopped responding.", Chk, Sfc, "Check the drive's cables if it is a desktop PC.");
            Add(0xF7, "DRIVER_OVERRAN_STACK_BUFFER", "faulty drivers",
                "A driver wrote past the end of a buffer on its stack.", Drv, Upd);
            Add(0xFC, "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "faulty drivers or bad memory",
                "Windows tried to run code from memory marked as not executable.", Drv, Mem);
            Add(0xFE, "BUGCODE_USB_DRIVER", "USB devices or USB drivers",
                "A problem was found in the USB driver stack.", "Unplug USB devices, then add them back one by one.", Drv);
            Add(0x101, "CLOCK_WATCHDOG_TIMEOUT", "the CPU, firmware or overclocking",
                "A processor core did not respond in time.", "Update the BIOS/UEFI.", Oc, Drv);
            Add(0x109, "CRITICAL_STRUCTURE_CORRUPTION", "bad memory or faulty drivers",
                "Windows found that important kernel data or code had been changed.", Mem, Drv, Oc);
            Add(0x116, "VIDEO_TDR_FAILURE", "the graphics driver or graphics card",
                "The graphics driver stopped responding and Windows could not recover it.", Gpu, Oc, "Check graphics card temperatures and power.");
            Add(0x117, "VIDEO_TDR_TIMEOUT_DETECTED", "the graphics driver or graphics card",
                "The graphics driver did not respond in time.", Gpu, Oc, "Check graphics card temperatures and power.");
            Add(0x119, "VIDEO_SCHEDULER_INTERNAL_ERROR", "the graphics driver or graphics card",
                "The graphics scheduler found a fatal violation.", Gpu, Oc);
            Add(0x124, "WHEA_UNCORRECTABLE_ERROR", "hardware problems (CPU, memory, motherboard, power supply, overheating or overclocking)",
                "The hardware reported a fatal error through Windows Hardware Error Architecture (WHEA).", Oc, "Update the BIOS/UEFI and chipset drivers.", "Check temperatures and the power supply; if it keeps happening, have the hardware tested.");
            Add(0x133, "DPC_WATCHDOG_VIOLATION", "drivers, firmware or storage devices",
                "A driver took too long to finish a time-critical task.", Drv, "Update the SSD firmware and storage drivers.", Upd);
            Add(0x139, "KERNEL_SECURITY_CHECK_FAILURE", "faulty drivers, bad memory or damaged system files",
                "Windows found damaged data in a kernel data structure.", Drv, Mem, Sfc);
            Add(0x13A, "KERNEL_MODE_HEAP_CORRUPTION", "faulty drivers or bad memory",
                "The kernel memory heap was found damaged.", Drv, Mem);
            Add(0x141, "VIDEO_ENGINE_TIMEOUT_DETECTED", "the graphics driver or graphics card",
                "The graphics driver did not respond in time and could not be reset.", Gpu, Oc);
            Add(0x154, "UNEXPECTED_STORE_EXCEPTION", "disk problems, antivirus software or drivers",
                "The Windows memory store component hit an unexpected error, often tied to the disk.", Chk, "Update the SSD firmware and storage drivers.", "Test temporarily without third-party antivirus.");
            Add(0x1CA, "SYNTHETIC_WATCHDOG_TIMEOUT", "drivers, firmware or a system that stopped making progress",
                "A system watchdog timer ran out because the system stopped making progress.", Upd, Drv, "Update the BIOS/UEFI.");
            return d;
        }
    }
}
