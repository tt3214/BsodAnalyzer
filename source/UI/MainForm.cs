using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using BsodAnalyzer.Core;
using BsodAnalyzer.Sys;
using WUH.Shared;

namespace BsodAnalyzer.UI
{
    public sealed class MainForm : UtilityForm
    {
        private const string AppName = "BSOD Analyzer";
        private readonly StatusPanel _status;
        private readonly Label _summary;
        private readonly Label _hint;
        private readonly ThemedListView _events;
        private readonly ThemedListView _dumps;
        private readonly TextBox _detail;
        private readonly Button _refresh;
        private readonly Button _export;
        private readonly Button _copy;
        private readonly Button _admin;
        private CrashSummary _data = CrashSummary.Build(null, DateTime.Now);
        private List<CrashEvent> _shownEvents = new List<CrashEvent>();
        private DumpScanResult _dumpResult = new DumpScanResult();
        private bool _busy;
        private bool _fitting;

        public MainForm() : base(AppName, "See why this PC crashed: crash history, stop codes and what to try next.", 1000)
        {
            _status = NewStatusPanel();
            _status.Visible = false;
            Root.Controls.Add(_status);

            _summary = new Label { AutoSize = true, MaximumSize = new Size(ContentWidth, 0), Font = new Font("Segoe UI", 10.5f, FontStyle.Bold), ForeColor = Theme.Text, Margin = new Padding(0, S(2), 0, S(2)), UseMnemonic = false, Text = "Loading\u2026" };
            _hint = new Label { AutoSize = true, MaximumSize = new Size(ContentWidth, 0), Font = new Font("Segoe UI", 9.5f), ForeColor = Theme.MutedText, Margin = new Padding(0, 0, 0, S(8)), UseMnemonic = false };
            Root.Controls.Add(_summary);
            Root.Controls.Add(_hint);

            Root.Controls.Add(FieldLabel("Crash history (System event log, last 12 months)"));
            _events = NewList("Crash history", 172, new[] { "When", "Type", "Stop code" }, new[] { 140, 190, 110 }, "Details");
            _events.SelectedIndexChanged += (s, e) => ShowEventDetail();
            Root.Controls.Add(_events);

            Root.Controls.Add(FieldLabel("Dump files (C:\\Windows\\Minidump and MEMORY.DMP)"));
            _dumps = NewList("Dump files", 122, new[] { "File", "Modified", "Size" }, new[] { 300, 140, 80 }, "Stop code");
            _dumps.SelectedIndexChanged += (s, e) => ShowDumpDetail();
            Root.Controls.Add(_dumps);

            Root.Controls.Add(FieldLabel("What it means and what to try"));
            _detail = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Size = new Size(ContentWidth, S(96)),
                Font = new Font("Segoe UI", 9.5f),
                BackColor = Theme.InputBackground,
                ForeColor = Theme.Text,
                BorderStyle = BorderStyle.FixedSingle,
                Margin = new Padding(0, S(2), 0, S(10)),
                AccessibleName = "Explanation of the selected stop code",
            };
            Root.Controls.Add(_detail);

            _refresh = SecondaryButton("Refresh", 90);
            _export = SecondaryButton("Export report\u2026", 130);
            _copy = SecondaryButton("Copy summary", 120);
            _admin = SecondaryButton("Restart as administrator", 190);
            _admin.Visible = false;
            var rel = PrimaryButton("Open Reliability Monitor", 200);
            var close = SecondaryButton("Close");
            Root.Controls.Add(ButtonRow(close, rel, _admin, _refresh, _export, _copy));
            Root.Controls.Add(FooterLabel(
                "Version " + Version + "  \u00B7  Read-only: it never deletes dump files or changes settings. Only the small header of each dump is read, and nothing in it is run. " +
                "Hints are common causes, not a diagnosis. Nothing is sent over the internet."));

            _refresh.Click += (s, e) => Reload();
            _export.Click += (s, e) => Export();
            _copy.Click += (s, e) => CopySummary();
            _admin.Click += (s, e) => Elevation.OfferRestartElevated(this, AppName, "Windows only lets administrators read the crash dump files, so their stop codes cannot be shown right now. The crash history from the event log does not need this.");
            rel.Click += (s, e) => OpenReliability();
            close.Click += (s, e) => Close();
            CancelButton = close;
            _export.Enabled = _copy.Enabled = false;
        }

        private ThemedListView NewList(string name, int height, string[] fixedColumns, int[] widths, string lastColumn)
        {
            var list = new ThemedListView(Theme)
            {
                Size = new Size(ContentWidth, S(height)),
                Margin = new Padding(0, S(2), 0, S(8)),
                AccessibleName = name,
                ShowItemToolTips = true,
                MultiSelect = false,
                HideSelection = false,
            };
            for (var i = 0; i < fixedColumns.Length; i++) list.Columns.Add(fixedColumns[i], S(widths[i]));
            list.Columns.Add(lastColumn, S(100));
            list.ClientSizeChanged += (s, e) => FitLastColumn(list);
            return list;
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            Reload();
        }

        /// <summary>Reads the event log and the dump headers on a background thread so the window stays responsive.</summary>
        private void Reload()
        {
            if (_busy) return;
            _busy = true;
            _refresh.Enabled = _export.Enabled = _copy.Enabled = false;
            _summary.Text = "Loading\u2026";
            _hint.Text = "Reading the Windows event log and looking for dump files. This can take a few seconds.";
            _status.Visible = false;
            var sampleEnv = Environment.GetEnvironmentVariable("WUH_SAMPLE");
            System.Threading.Tasks.Task.Run(() =>
            {
                var now = DateTime.Now;
                List<CrashEvent> events = null;
                DumpScanResult dumps = null;
                string logError = null;
                try
                {
                    if (sampleEnv != null) { events = SampleData.Events(now, SampleData.IsNone(sampleEnv)); dumps = SampleData.Dumps(now, SampleData.IsNone(sampleEnv)); }
                    else
                    {
                        try { events = CrashLogReader.Read(); }
                        catch (Exception ex) when (ex is System.Diagnostics.Eventing.Reader.EventLogException || ex is UnauthorizedAccessException) { logError = ex.Message; }
                        dumps = DumpScanner.Scan();
                    }
                }
                catch (Exception ex) { logError = logError ?? ex.Message; }
                try { BeginInvoke((Action)(() => LoadDone(now, events, dumps, logError))); }
                catch (InvalidOperationException) { } // window closed while loading
            });
        }

        private void LoadDone(DateTime now, List<CrashEvent> events, DumpScanResult dumps, string logError)
        {
            _busy = false;
            _refresh.Enabled = true;
            _dumpResult = dumps ?? new DumpScanResult();
            _data = CrashSummary.Build(events, now);
            _shownEvents = _data.Incidents.ToList();

            _events.BeginUpdate();
            _events.Items.Clear();
            foreach (var e in _shownEvents)
            {
                var item = new ListViewItem(e.Time.ToString(ReportWriter.DateFormat)) { Tag = e };
                item.SubItems.Add(e.KindText);
                item.SubItems.Add(e.IsCrash && e.StopCode.HasValue ? StopCodes.Hex(e.StopCode.Value) : e.IsCrash ? "not recorded" : "none");
                item.SubItems.Add(e.IsCrash && e.StopCode.HasValue ? (StopCodes.Lookup(e.StopCode.Value)?.Name ?? StopCodes.UnknownText) : "PC restarted without a clean shutdown");
                if (e.IsCrash) item.ForeColor = Theme.Error;
                item.ToolTipText = e.KindText + (e.ParametersText.Length > 0 ? "\r\nParameters: " + e.ParametersText : "");
                _events.Items.Add(item);
            }
            _events.EndUpdate();

            _dumps.BeginUpdate();
            _dumps.Items.Clear();
            foreach (var d in _dumpResult.Files)
            {
                var item = new ListViewItem(d.Name) { Tag = d };
                item.SubItems.Add(d.Modified.ToString(ReportWriter.DateFormat));
                item.SubItems.Add(DumpFile.SizeText(d.Size));
                item.SubItems.Add(d.StopCodeText);
                item.ToolTipText = d.Name;
                _dumps.Items.Add(item);
            }
            _dumps.EndUpdate();
            FitLastColumn(_events);
            FitLastColumn(_dumps);

            _summary.Text = "Blue screens: " + _data.Crashes30 + " in the last 30 days, " + _data.Crashes90 + " in the last 90 days.   " +
                "Unexpected shutdowns without a stop code: " + _data.Shutdowns30 + " / " + _data.Shutdowns90 + ".";
            _hint.Text = _data.Hint;
            _export.Enabled = _copy.Enabled = logError == null;
            _admin.Visible = _dumpResult.AnyNeedsAdministrator && !Elevation.IsElevated;
            _detail.Text = _shownEvents.Count > 0 ? "Select a crash or a dump file above to see what its stop code means." : "";

            if (logError != null)
                _status.Show(StatusKind.Error, "Windows would not let this tool read the System event log.", logError);
            else if (_dumpResult.FolderDenied)
                _status.Show(StatusKind.Info, "The crash dump folder needs administrator rights to open, so dump files are not listed.", "Choose Restart as administrator to read them. The crash history above comes from the event log.");
            else if (_dumpResult.AnyNeedsAdministrator && !Elevation.IsElevated)
                _status.Show(StatusKind.Info, "Some dump files can only be read by an administrator, so their stop codes are not shown.", "Choose Restart as administrator to read them. The crash history above comes from the event log.");
            else if (_shownEvents.Count == 0)
                _status.Show(StatusKind.Success, "No crashes found in the System event log for the last 12 months.");
            _status.Visible = logError != null || _dumpResult.AnyNeedsAdministrator && !Elevation.IsElevated || _shownEvents.Count == 0;
        }

        private void ShowEventDetail()
        {
            if (_events.SelectedItems.Count == 0) return;
            var e = (CrashEvent)_events.SelectedItems[0].Tag;
            _detail.Text = ReportWriter.Explain(e.IsCrash ? e.StopCode : null, e.Parameters).Replace("\r\n", "\n").Replace("\n", "\r\n");
        }

        private void ShowDumpDetail()
        {
            if (_dumps.SelectedItems.Count == 0) return;
            var d = (DumpFile)_dumps.SelectedItems[0].Tag;
            _detail.Text = d.Status == DumpStatus.StopCodeRead
                ? ReportWriter.Explain(d.StopCode, d.Parameters).Replace("\r\n", "\n").Replace("\n", "\r\n")
                : d.StopCodeText + ".";
        }

        /// <summary>Gives the last column exactly the space left, so no horizontal scroll bar appears.</summary>
        private void FitLastColumn(ListView list)
        {
            if (!list.IsHandleCreated || _fitting) return;
            _fitting = true;
            try
            {
                var used = 0;
                for (var i = 0; i < list.Columns.Count - 1; i++) used += list.Columns[i].Width;
                var w = Math.Max(S(80), list.ClientSize.Width - used - 1);
                var last = list.Columns[list.Columns.Count - 1];
                if (last.Width != w) last.Width = w;
            }
            finally { _fitting = false; }
        }

        private void CopySummary()
        {
            try
            {
                Clipboard.SetText(_data.SummaryText());
                _status.Show(StatusKind.Success, "Summary copied.");
                _status.Visible = true;
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                _status.Show(StatusKind.Error, "Windows would not let this tool use the clipboard right now.", "Try again in a moment.");
                _status.Visible = true;
            }
        }

        private void OpenReliability()
        {
            try { Process.Start(new ProcessStartInfo("perfmon", "/rel") { UseShellExecute = true }); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception || ex is InvalidOperationException)
            {
                _status.Show(StatusKind.Error, "Windows could not open Reliability Monitor.", "Press Windows + R, type perfmon /rel and press Enter.");
                _status.Visible = true;
            }
        }

        /// <summary>Saves the report. Only runs when the user clicks and picks a file.</summary>
        private void Export()
        {
            using (var dlg = new SaveFileDialog
            {
                Title = "Export report",
                Filter = "Web page (*.html)|*.html|Text file (*.txt)|*.txt",
                FileName = "bsod-report",
                OverwritePrompt = true,
                AddExtension = true,
            })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    var html = string.Equals(Path.GetExtension(dlg.FileName), ".html", StringComparison.OrdinalIgnoreCase);
                    var text = html ? ReportWriter.Html(_data, _dumpResult.Files, DateTime.Now) : ReportWriter.Text(_data, _dumpResult.Files, DateTime.Now);
                    File.WriteAllText(dlg.FileName, text, new UTF8Encoding(true));
                    _status.Show(StatusKind.Success, "Report saved.", dlg.FileName);
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    _status.Show(StatusKind.Error, "The file could not be saved.", ex.Message);
                }
                _status.Visible = true;
            }
        }
    }
}
