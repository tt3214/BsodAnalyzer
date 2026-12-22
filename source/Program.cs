using System;
using BsodAnalyzer.UI;
using WUH.Shared;

namespace BsodAnalyzer
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args) => UtilityForm.RunApp("BSOD Analyzer", () => new MainForm());
    }
}
