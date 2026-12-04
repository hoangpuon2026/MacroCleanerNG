using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace MacroCleanerNG
{
    // ================= FILE LOGGER XOAY VÒNG (mục 20) =================
    public static class FileLog
    {
        static readonly object Gate = new object();
        static string Dir
        {
            get { return Path.Combine(Quarantine.RootDataDir, "logs"); }
        }
        const long MaxSize = 5L * 1024 * 1024; // 5MB/file
        const int KeepFiles = 3;

        public static void Write(string line)
        {
            try
            {
                lock (Gate)
                {
                    Directory.CreateDirectory(Dir);
                    string cur = Path.Combine(Dir, "app-" + DateTime.Now.ToString("yyyyMMdd") + ".log");
                    if (File.Exists(cur) && new FileInfo(cur).Length > MaxSize)
                    {
                        // xoay vòng: giữ tối đa KeepFiles bản cũ
                        for (int i = KeepFiles - 1; i >= 1; i--)
                        {
                            string from = cur.Replace(".log", "." + i + ".log");
                            string to = cur.Replace(".log", "." + (i + 1) + ".log");
                            if (File.Exists(from)) File.Move(from, to, true);
                        }
                        File.Move(cur, cur.Replace(".log", ".1.log"), true);
                    }
                    File.AppendAllText(cur, line + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }
    }

    public class MainForm : Form
    {
        readonly TextBox logBox;
        readonly TextBox txtFilter;
        readonly List<string> allLog = new List<string>();
        readonly Button btnScan, btnFix, btnReport, btnCancel;
        readonly Button btnHarden, btnRam, btnRoots, btnRegistry, btnGuard, btnAutostart;
        readonly Button btnQuar, btnRestore, btnRules, btnGuide, btnAbout;
        readonly Label lblStatus, lblHard;
        readonly CheckBox chkUpgrade;
        readonly ProgressBar bar;
        readonly TabControl tabs;
        readonly List<Button> workButtons;
        CancellationTokenSource cts;
        readonly CleanResult lastResult = new CleanResult();

        // ===== Lính gác =====
        readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        readonly Dictionary<string, DateTime> guardRecent = new Dictionary<string, DateTime>();
        readonly ConcurrentDictionary<string, int> guardQueue = new ConcurrentDictionary<string, int>();
        readonly System.Windows.Forms.Timer guardTimer;

        static string DataDir { get { return Quarantine.RootDataDir; } }
        static string GuardFlagPath { get { return Path.Combine(DataDir, "guard_on.txt"); } }
        static string AutostartRunKey { get { return "Software\\Microsoft\\Windows\\CurrentVersion\\Run"; } }

        public MainForm()
        {
            Text = "🛡️ Macro Cleaner NG – Diệt virus macro Word/Excel (Kangatang)";
            Font = new Font("Segoe UI", 15F);
            Size = new Size(1040, 860);
            MinimumSize = new Size(840, 660);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(13, 20, 38);
            AutoScaleMode = AutoScaleMode.Dpi; // hỗ trợ DPI cao
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            var root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3,
                Padding = new Padding(14), BackColor = Color.FromArgb(13, 20, 38)
            };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 96));   // tiêu đề
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));   // tabs
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));   // trạng thái

            // ===== Tiêu đề + subtitle =====
            var header = new Panel { Dock = DockStyle.Fill, BackColor = Color.FromArgb(13, 20, 38) };
            var title = new Label
            {
                Text = "🧼 Macro Cleaner NG — diệt virus macro ẩn trong tài liệu",
                Dock = DockStyle.Fill,
                ForeColor = Color.FromArgb(125, 211, 252),
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 18F, FontStyle.Bold)
            };
            var subtitle = new Label
            {
                Text = "Design by TrumSo",
                Dock = DockStyle.Bottom,
                Height = 30,
                ForeColor = Color.FromArgb(148, 163, 184),
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 11.5F, FontStyle.Italic)
            };
            header.Controls.Add(title);
            header.Controls.Add(subtitle);
            root.Controls.Add(header, 0, 0);

            // ===== Tabs (mục 24) =====
            tabs = new TabControl { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 13F) };

            // ---------- TAB 1: QUÉT ----------
            var tabScan = new TabPage("🔍 Quét & Dọn") { BackColor = Color.FromArgb(13, 20, 38) };
            var scanLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(10), BackColor = Color.FromArgb(13, 20, 38) };
            scanLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 64));   // nút chính
            scanLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 56));   // tùy chọn + progress
            scanLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));   // filter
            scanLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));   // log
            scanLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 56));   // nút phụ

            var scanBtnRow = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, BackColor = Color.FromArgb(13, 20, 38) };
            scanBtnRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            scanBtnRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            btnScan = MakeBtn("🔍 Quét (chỉ xem)", Color.FromArgb(56, 189, 248), Color.FromArgb(8, 47, 73), OnScan);
            btnFix = MakeBtn("🧹 Quét và dọn sạch…", Color.FromArgb(52, 211, 153), Color.FromArgb(6, 78, 59), OnFix);
            scanBtnRow.Controls.Add(btnScan, 0, 0);
            scanBtnRow.Controls.Add(btnFix, 1, 0);
            scanLayout.Controls.Add(scanBtnRow, 0, 0);

            var optRow = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, BackColor = Color.FromArgb(13, 20, 38) };
            optRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42));
            optRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 44));
            optRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 14));
            chkUpgrade = new CheckBox
            {
                Text = "🔁 Nâng cấp .doc/.xls sạch → .docx/.xlsx",
                Checked = false,
                ForeColor = Color.FromArgb(203, 213, 225),
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 12F)
            };
            bar = new ProgressBar { Dock = DockStyle.Fill, Minimum = 0, Maximum = 100, Style = ProgressBarStyle.Continuous };
            btnCancel = MakeBtn("⏹ Dừng", Color.FromArgb(120, 113, 108), Color.FromArgb(255, 251, 245), delegate { if (cts != null) cts.Cancel(); });
            btnCancel.Enabled = false;
            optRow.Controls.Add(chkUpgrade, 0, 0);
            optRow.Controls.Add(bar, 1, 0);
            optRow.Controls.Add(btnCancel, 2, 0);
            scanLayout.Controls.Add(optRow, 0, 1);

            // ===== Log filter/search (mục 24) =====
            var filterRow = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, BackColor = Color.FromArgb(13, 20, 38) };
            filterRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));
            filterRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            filterRow.Controls.Add(new Label
            {
                Text = "🔎 Lọc log:",
                Dock = DockStyle.Fill,
                ForeColor = Color.FromArgb(148, 163, 184),
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 12.5F)
            }, 0, 0);
            txtFilter = new TextBox
            {
                Dock = DockStyle.Fill,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(241, 245, 249),
                Font = new Font("Consolas", 12.5F),
                PlaceholderText = "gõ từ khoá để lọc log (ví dụ: NHIỄM, DỌN, LOI)…"
            };
            txtFilter.TextChanged += delegate { ApplyLogFilter(); };
            filterRow.Controls.Add(txtFilter, 1, 0);
            scanLayout.Controls.Add(filterRow, 0, 2);

            logBox = new TextBox
            {
                Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(2, 6, 23),
                ForeColor = Color.FromArgb(134, 239, 172),
                Font = new Font("Consolas", 12.5F), WordWrap = true
            };
            scanLayout.Controls.Add(logBox, 0, 3);

            var subBtnRow = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, BackColor = Color.FromArgb(13, 20, 38) };
            subBtnRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 34));
            subBtnRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33));
            subBtnRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33));
            btnReport = MakeBtn("💾 Xuất báo cáo", Color.FromArgb(74, 222, 128), Color.FromArgb(5, 46, 22), OnReport);
            var btnClear = MakeBtn("🧽 Xoá log", Color.FromArgb(71, 85, 105), Color.FromArgb(226, 232, 240), delegate { allLog.Clear(); ApplyLogFilter(); });
            var btnCopy = MakeBtn("📋 Copy log", Color.FromArgb(71, 85, 105), Color.FromArgb(226, 232, 240), delegate { try { Clipboard.SetText(logBox.Text); Log("📋 Đã copy log."); } catch { } });
            subBtnRow.Controls.Add(btnReport, 0, 0);
            subBtnRow.Controls.Add(btnClear, 1, 0);
            subBtnRow.Controls.Add(btnCopy, 2, 0);
            scanLayout.Controls.Add(subBtnRow, 0, 4);

            tabScan.Controls.Add(scanLayout);
            tabs.TabPages.Add(tabScan);

            // ---------- TAB 2: HARDENING ----------
            var tabHard = new TabPage("🛡️ Hardening") { BackColor = Color.FromArgb(13, 20, 38) };
            var hardLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 4, Padding = new Padding(10), BackColor = Color.FromArgb(13, 20, 38) };
            for (int i = 0; i < 2; i++) hardLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            for (int i = 0; i < 4; i++) hardLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 25F));
            btnHarden = MakeBtn("🛡️ Bật/tắt chặn macro Internet", Color.FromArgb(167, 139, 250), Color.FromArgb(46, 16, 101), OnHarden);
            btnRam = MakeBtn("🧯 Quét RAM", Color.FromArgb(248, 113, 113), Color.FromArgb(69, 10, 10), OnRam);
            btnRoots = MakeBtn("🎯 Diệt gốc (XLSTART…)", Color.FromArgb(251, 191, 36), Color.FromArgb(69, 39, 3), OnRoots);
            btnRegistry = MakeBtn("🔧 Dọn Registry", Color.FromArgb(251, 146, 60), Color.FromArgb(67, 20, 7), OnRegistry);
            btnGuard = MakeBtn("🪖 Lính gác: TẮT", Color.FromArgb(45, 212, 191), Color.FromArgb(19, 62, 56), OnGuard);
            btnAutostart = MakeBtn("🚀 Khởi động cùng Win", Color.FromArgb(129, 140, 248), Color.FromArgb(30, 27, 75), OnAutostart);
            var hardBtns = new[] { btnHarden, btnRam, btnRoots, btnRegistry, btnGuard, btnAutostart };
            for (int i = 0; i < hardBtns.Length; i++) hardLayout.Controls.Add(hardBtns[i], i % 2, i / 2);
            var hardNote = new Label
            {
                Dock = DockStyle.Fill,
                Text = "💡 Bật 🛡️ là tool chặn macro từ Internet + bật 3 ASR rules của Defender + kiểm tra Trust Center.\n💡 Bật 🪖 là tool tự quét file mới về Downloads/Documents/Zalo trong ~1 giây.",
                ForeColor = Color.FromArgb(148, 163, 184),
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 11.5F, FontStyle.Italic)
            };
            hardLayout.Controls.Add(hardNote, 0, 3);
            hardLayout.SetColumnSpan(hardNote, 2);
            tabHard.Controls.Add(hardLayout);
            tabs.TabPages.Add(tabHard);

            // ---------- TAB 3: CÁCH LY & CÀI ĐẶT ----------
            var tabQuar = new TabPage("📦 Cách ly & Cài đặt") { BackColor = Color.FromArgb(13, 20, 38) };
            var quarLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 3, Padding = new Padding(10), BackColor = Color.FromArgb(13, 20, 38) };
            for (int i = 0; i < 2; i++) quarLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            quarLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 33F));
            quarLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 33F));
            quarLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 33F));
            btnQuar = MakeBtn("📦 Mở vùng cách ly", Color.FromArgb(148, 163, 184), Color.FromArgb(30, 41, 59), delegate { Quarantine.OpenFolder(); });
            btnRestore = MakeBtn("↩️ Khôi phục backup…", Color.FromArgb(96, 165, 250), Color.FromArgb(23, 37, 84), OnRestore);
            btnRules = MakeBtn("📥 Sửa luật & Whitelist", Color.FromArgb(232, 121, 249), Color.FromArgb(59, 7, 100), OnRules);
            btnAbout = MakeBtn("ℹ️ Giới thiệu & Minh bạch", Color.FromArgb(52, 211, 153), Color.FromArgb(6, 78, 59), OnAbout);
            btnGuide = MakeBtn("📖 Hướng dẫn sử dụng", Color.FromArgb(253, 224, 71), Color.FromArgb(66, 53, 6), OnGuide);
            quarLayout.Controls.Add(btnQuar, 0, 0);
            quarLayout.Controls.Add(btnRestore, 1, 0);
            quarLayout.Controls.Add(btnRules, 0, 1);
            quarLayout.Controls.Add(btnAbout, 1, 1);
            var quarNote = new Label
            {
                Dock = DockStyle.Fill,
                Text = "📦 Vùng cách ly: %AppData%\\MacroCleanerNG\\Quarantine — có manifest (hash + đường dẫn gốc).\n↩️ Khôi phục từng file hoặc tất cả, hash được kiểm tra trước khi trả file.\n🗑️ File cách ly cũ hơn 30 ngày tự xoá (đổi: quarantine_days.txt).\n📥 Luật ưu tiên từ rules_signed.txt (ký RSA bằng sign-rules.ps1), nếu không có thì rules.txt.",
                ForeColor = Color.FromArgb(148, 163, 184),
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 11.5F)
            };
            quarLayout.Controls.Add(quarNote, 0, 2);
            quarLayout.SetColumnSpan(quarNote, 2);
            tabQuar.Controls.Add(quarLayout);
            tabs.TabPages.Add(tabQuar);

            root.Controls.Add(tabs, 0, 1);

            // ===== Trạng thái =====
            var statusRow = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, BackColor = Color.FromArgb(13, 20, 38) };
            statusRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            statusRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            lblStatus = new Label
            {
                Dock = DockStyle.Fill, Text = "✅ Sẵn sàng (chế độ dry-run mặc định — quét không sửa).",
                ForeColor = Color.FromArgb(148, 233, 190), TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 12.5F, FontStyle.Italic)
            };
            lblHard = new Label
            {
                Dock = DockStyle.Fill, Text = "", TextAlign = ContentAlignment.MiddleRight,
                ForeColor = Color.FromArgb(196, 181, 253), Font = new Font("Segoe UI", 12F)
            };
            statusRow.Controls.Add(lblStatus, 0, 0);
            statusRow.Controls.Add(lblHard, 1, 0);
            root.Controls.Add(statusRow, 0, 2);

            Controls.Add(root);

            // timer xử lý hàng đợi Lính gác mỗi 5 giây (mục 20: retry có giới hạn, không sleep cứng)
            guardTimer = new System.Windows.Forms.Timer { Interval = 5000 };
            guardTimer.Tick += delegate { ProcessGuardQueue(); };
            guardTimer.Start();
            workButtons = new List<Button> { btnScan, btnFix, btnReport, btnHarden, btnRam, btnRoots, btnRegistry, btnGuard, btnAutostart, btnQuar, btnRestore, btnRules, btnGuide };

            Log("=== 🧼 Macro Cleaner NG (.NET 8) ===");
            Log("👉 Chế độ mặc định là DRY-RUN: 🔍 Quét chỉ xem, không sửa file.");
            Log("👉 Muốn sửa: bấm 🧹 Quét và dọn sạch… rồi xác nhận. Mọi thay đổi đều có backup.");
            UpdateHardLabel();
            UpdateGuardLabel();
            Quarantine.PurgeOld(m => Log(m));
        }

        Button MakeBtn(string text, Color back, Color fore, EventHandler onClick)
        {
            var b = new Button
            {
                Text = text, Dock = DockStyle.Fill, BackColor = back, ForeColor = fore,
                FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 13F, FontStyle.Bold),
                Margin = new Padding(6), TextAlign = ContentAlignment.MiddleCenter, Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderSize = 0;
            b.Click += onClick;
            return b;
        }

        void Log(string msg)
        {
            string line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
            FileLog.Write(line);
            if (InvokeRequired) { BeginInvoke((Action)(() => { allLog.Add(line); if (FilterMatches(line)) logBox.AppendText(line + Environment.NewLine); })); return; }
            allLog.Add(line);
            if (FilterMatches(line)) logBox.AppendText(line + Environment.NewLine);
        }

        bool FilterMatches(string line)
        {
            string f = txtFilter == null ? "" : txtFilter.Text.Trim();
            return f.Length == 0 || line.IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        void ApplyLogFilter()
        {
            logBox.Clear();
            foreach (string line in allLog) if (FilterMatches(line)) logBox.AppendText(line + Environment.NewLine);
        }

        void UpdateHardLabel()
        {
            bool on = Cleaner.IsHardened();
            lblHard.Text = (on ? "🛡️ Chặn macro Internet: BẬT" : "🛡️ Chặn macro Internet: TẮT") + "   |   🪖 Lính gác: " + (watchers.Count > 0 ? "BẬT" : "TẮT");
            btnHarden.Text = on ? "🛡️ Tắt chặn macro Internet" : "🛡️ Bật chặn macro Internet";
        }

        void UpdateGuardLabel()
        {
            btnGuard.Text = watchers.Count > 0 ? "🪖 Tắt Lính gác (đang BẬT)" : "🪖 Bật Lính gác (đang TẮT)";
        }

        void SetBusy(bool busy, string status)
        {
            foreach (var b in workButtons) b.Enabled = !busy;
            btnCancel.Enabled = busy;
            lblStatus.Text = status;
            if (busy) { bar.Style = ProgressBarStyle.Marquee; bar.MarqueeAnimationSpeed = 30; }
            else { bar.Style = ProgressBarStyle.Continuous; bar.Value = 0; }
        }

        HashSet<string> BuildExts()
        {
            var exts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string e in Cleaner.MacroExt) exts.Add(e);
            foreach (string e in Cleaner.LegacyExt) exts.Add(e);
            exts.Add(".rtf");
            return exts;
        }

        void RunBg(string status, Action<CleanResult, CancellationToken> work)
        {
            if (cts != null) return;
            SetBusy(true, status);
            cts = new CancellationTokenSource();
            var res = lastResult;
            Action<string> progress = s => { try { Invoke((Action)(() => lblStatus.Text = s)); } catch { } };
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { Cleaner.ResetRules(); work(res, cts.Token); }
                catch (OperationCanceledException) { res.AddLog("⏹️ Đã dừng theo yêu cầu."); }
                catch (Exception ex) { res.AddLog("💥 [LỖI NGHIÊM TRỌNG] " + ex.Message); }
                finally
                {
                    foreach (string l in res.Log) Log(l);
                    res.Log.Clear();
                    Log("📊 Tổng kết: quét " + res.Scanned + " | dọn " + res.Cleaned + " | chuyển đổi " + res.Converted +
                        " | cách ly " + res.Quarantined + " | bỏ qua " + res.Skipped + " | lỗi " + res.Errors);
                    BeginInvoke((Action)delegate
                    {
                        SetBusy(false, "✅ Hoàn tất. Tổng kết xem ở khung log.");
                        UpdateHardLabel();
                        UpdateGuardLabel();
                        cts = null;
                    });
                }
            });
        }

        string PickFolder()
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = "📁 Chọn thư mục hoặc ổ đĩa cần quét (ví dụ D:\\GIAO AN)";
                dlg.ShowNewFolderButton = false;
                if (dlg.ShowDialog(this) == DialogResult.OK) return dlg.SelectedPath;
            }
            return null;
        }

        void OnScan(object sender, EventArgs e)
        {
            string dir = PickFolder();
            if (dir == null) return;
            RunBg("🔍 Đang quét " + dir + " ...", (res, ct) =>
                Cleaner.ScanDirectory(dir, res, s => { }, ct, false, false, BuildExts()));
        }

        void OnFix(object sender, EventArgs e)
        {
            string dir = PickFolder();
            if (dir == null) return;
            var dr = MessageBox.Show(this,
                "⚠️ SẮP SỬA FILE THẬT trong:\n" + dir + "\n\n" +
                "Tool sẽ: bóc macro khỏi file .docm/.xlsm, chuyển đổi/cách ly file .doc/.xls nhiễm" +
                (chkUpgrade.Checked ? ", nâng cấp cả file sạch sang định dạng mới" : "") +
                ".\n\nMọi thay đổi đều có backup trong vùng cách ly.\n\n❓ Tiến hành?",
                "Xác nhận làm sạch", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (dr != DialogResult.Yes) { Log("ℹ️ Đã huỷ, không sửa gì."); return; }
            bool upgrade = chkUpgrade.Checked;
            RunBg("🧹 Đang dọn " + dir + " ...", (res, ct) =>
                Cleaner.ScanDirectory(dir, res, s => { }, ct, true, upgrade, BuildExts()));
        }

        void OnRoots(object sender, EventArgs e)
        {
            RunBg("🎯 Đang diệt gốc (Templates/XLSTART/STARTUP) ...", (res, ct) => Cleaner.CleanOfficeRoots(res));
        }

        void OnRegistry(object sender, EventArgs e)
        {
            RunBg("🔧 Đang dọn Registry (AltStartup/OPEN) ...", (res, ct) => Cleaner.CleanRegistry(res));
        }

        void OnHarden(object sender, EventArgs e)
        {
            bool target = !Cleaner.IsHardened();
            RunBg(target ? "🛡️ Đang BẬT chặn macro từ Internet..." : "🛡️ Đang TẮT chặn macro từ Internet...",
                (res, ct) => Cleaner.HardenPolicy(res, target));
        }

        void OnRam(object sender, EventArgs e)
        {
            RunBg("🧯 Đang quét RAM ...", (res, ct) =>
            {
                var found = Cleaner.FindOfficeChildren();
                if (found.Count == 0)
                {
                    res.AddLog("🧠 [RAM] Sạch: không phát hiện tiến trình PowerShell/CMD/script nào do Office sinh ra.");
                    return;
                }
                res.AddLog("⚠️ [CẢNH BÁO] Phát hiện " + found.Count + " tiến trình đáng ngờ do Office sinh ra:");
                var sb = new StringBuilder();
                foreach (var p in found)
                {
                    res.AddLog("   💀 " + p.Name + " (PID " + p.Pid + " ← cha: " + p.ParentName + " PID " + p.ParentPid + ")");
                    res.AddLog("      📂 " + (p.ExePath.Length > 0 ? p.ExePath : "(không đọc được)"));
                    res.AddLog("      ⌨️ " + (p.CommandLine.Length > 0 ? p.CommandLine : "(trống)"));
                    sb.AppendLine(p.Name + " (PID " + p.Pid + ")");
                    if (p.ExePath.Length > 0) sb.AppendLine("   Đường dẫn: " + p.ExePath);
                    if (p.CommandLine.Length > 0) sb.AppendLine("   Dòng lệnh: " + p.CommandLine);
                }
                var dr = MessageBox.Show(this,
                    "⚠️ Phát hiện " + found.Count + " tiến trình nguy hiểm do Office sinh ra:\n" + sb.ToString() + "\n❓ Tiêu diệt ngay?",
                    "🚨 Cảnh báo mã độc VBA", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (dr == DialogResult.Yes)
                {
                    int n = Cleaner.KillAll(found);
                    res.AddLog("💀 [RAM] Đã tiêu diệt " + n + " tiến trình.");
                }
                else res.AddLog("ℹ️ [RAM] Bạn chọn giữ nguyên.");
            });
        }

        void OnRestore(object sender, EventArgs e)
        {
            var entries = Quarantine.GetEntries();
            if (entries.Count == 0) { Log("ℹ️ Vùng cách ly trống, không có gì để khôi phục."); return; }

            var dlg = new Form
            {
                Text = "📦 Quản lý vùng cách ly — Macro Cleaner NG",
                Size = new Size(900, 620),
                StartPosition = FormStartPosition.CenterParent,
                BackColor = Color.FromArgb(13, 20, 38),
                Font = new Font("Segoe UI", 12F)
            };
            var list = new CheckedListBox
            {
                Dock = DockStyle.Fill,
                CheckOnClick = true,
                BackColor = Color.FromArgb(2, 6, 23),
                ForeColor = Color.FromArgb(226, 232, 240),
                Font = new Font("Consolas", 11F)
            };
            foreach (var en in entries)
            {
                bool stillExists = File.Exists(en.QuarFile);
                list.Items.Add(en.Time.Replace("T", " ").Substring(0, 16) + "  [" + en.Reason + "]  " + en.Original + (stillExists ? "" : "  (đã xoá)"), stillExists);
            }
            var btnRow = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 70, BackColor = Color.FromArgb(13, 20, 38), Padding = new Padding(8) };
            var btnSel = new Button { Text = "↩️ Khôi phục mục đã tích", AutoSize = true, BackColor = Color.FromArgb(96, 165, 250), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 12F, FontStyle.Bold) };
            var btnAll = new Button { Text = "↩️ Khôi phục TẤT CẢ", AutoSize = true, BackColor = Color.FromArgb(74, 222, 128), ForeColor = Color.FromArgb(5, 46, 22), FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 12F, FontStyle.Bold) };
            var btnClose = new Button { Text = "Đóng", AutoSize = true, BackColor = Color.FromArgb(120, 113, 108), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 12F) };
            btnRow.Controls.Add(btnSel); btnRow.Controls.Add(btnAll); btnRow.Controls.Add(btnClose);
            dlg.Controls.Add(list);
            dlg.Controls.Add(btnRow);

            btnSel.Click += delegate
            {
                var chosen = new List<Quarantine.Entry>();
                for (int i = 0; i < list.Items.Count; i++) if (list.GetItemChecked(i)) chosen.Add(entries[i]);
                if (chosen.Count == 0) { MessageBox.Show(dlg, "Chưa tích mục nào."); return; }
                int n = Quarantine.RestoreEntries(chosen, m => Log(m));
                Log("✅ Đã khôi phục " + n + "/" + chosen.Count + " mục (hash được kiểm tra trước khi trả file).");
                dlg.Close();
            };
            btnAll.Click += delegate
            {
                int n = Quarantine.RestoreEntries(entries, m => Log(m));
                Log("✅ Đã khôi phục " + n + "/" + entries.Count + " mục.");
                dlg.Close();
            };
            btnClose.Click += delegate { dlg.Close(); };
            dlg.ShowDialog(this);
        }

        void OnReport(object sender, EventArgs e)
        {
            RunBg("💾 Đang xuất báo cáo ...", (res, ct) =>
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
                string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                string txtFile = Path.Combine(desktop, "MacroCleanerNG_BaoCao_" + stamp + ".txt");
                string csvFile = Path.Combine(desktop, "MacroCleanerNG_BaoCao_" + stamp + ".csv");
                string jsonFile = Path.Combine(desktop, "MacroCleanerNG_BaoCao_" + stamp + ".json");

                var sb = new StringBuilder();
                sb.AppendLine("╔══════════════════════════════════════════════════╗");
                sb.AppendLine("║  MACRO CLEANER NG — BÁO CÁO QUÉT & DỌN VIRUS     ║");
                sb.AppendLine("╚══════════════════════════════════════════════════╝");
                sb.AppendLine("Thời điểm : " + DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss"));
                sb.AppendLine("Máy       : " + Environment.MachineName + " | User: " + Environment.UserName);
                sb.AppendLine("Design by : TrumSo");
                sb.AppendLine("Nguồn luật: " + Cleaner.RulesSource);
                sb.AppendLine();
                sb.AppendLine("──────── TỔNG KẾT ────────");
                sb.AppendLine("File đã quét        : " + res.Scanned);
                sb.AppendLine("File đã dọn macro   : " + res.Cleaned);
                sb.AppendLine("File đã chuyển đổi  : " + res.Converted);
                sb.AppendLine("File đã cách ly     : " + res.Quarantined);
                sb.AppendLine("File bị bỏ qua      : " + res.Skipped);
                sb.AppendLine("Lỗi                 : " + res.Errors);
                sb.AppendLine("Chặn macro Internet : " + (Cleaner.IsHardened() ? "ĐANG BẬT" : "đang TẮT"));
                sb.AppendLine("Lính gác            : " + (watchers.Count > 0 ? "ĐANG BẬT" : "đang TẮT"));
                sb.AppendLine();
                sb.AppendLine("──────── FILE NGHI NHIỄM / NGHI VẤN ────────");
                foreach (var f in res.Findings) if (f.Infected || f.Danger == Danger.Suspicious) sb.AppendLine("🚨 " + f.Path + "  [" + f.Label + "]");
                sb.AppendLine();
                sb.AppendLine("──────── NHẬT KÝ CHI TIẾT ────────");
                foreach (string l in res.Log) sb.AppendLine(l);
                File.WriteAllText(txtFile, sb.ToString(), Encoding.UTF8);

                var csv = new StringBuilder();
                csv.AppendLine("DuongDan;KetLuan;Diem;QuyTacKhop;HanhDong;SHA256");
                foreach (var f in res.Findings)
                {
                    if (!f.Infected && f.Danger != Danger.Suspicious) continue;
                    string hash = "";
                    try { hash = Quarantine.Sha256(f.Path).ToLowerInvariant(); } catch { }
                    csv.AppendLine(string.Join(";",
                        f.Path,
                        f.Danger + " - " + f.Label,
                        f.Score.ToString(),
                        (f.Note ?? "").Replace(";", ","),
                        (f.Action ?? "").Replace(";", ","),
                        hash));
                }

                var json = new StringBuilder();
                json.AppendLine("{");
                json.AppendLine("  \"thoi_diem\": \"" + DateTime.Now.ToString("s") + "\",");
                json.AppendLine("  \"may\": \"" + Environment.MachineName + "\",");
                json.AppendLine("  \"nguon_luat\": \"" + Cleaner.RulesSource.Replace("\"", "'") + "\",");
                json.AppendLine("  \"tong_ket\": { \"quet\": " + res.Scanned + ", \"don\": " + res.Cleaned + ", \"chuyen_doi\": " + res.Converted + ", \"cach_ly\": " + res.Quarantined + ", \"bo_qua\": " + res.Skipped + ", \"loi\": " + res.Errors + " },");
                json.AppendLine("  \"files\": [");
                bool first = true;
                foreach (var f in res.Findings)
                {
                    if (!f.Infected && f.Danger != Danger.Suspicious) continue;
                    if (!first) json.AppendLine(",");
                    first = false;
                    string hash = "";
                    try { hash = Quarantine.Sha256(f.Path).ToLowerInvariant(); } catch { }
                    json.AppendLine("    { \"path\": \"" + f.Path.Replace("\"", "'") + "\", \"danger\": \"" + f.Danger + "\", \"score\": " + f.Score +
                        ", \"rule\": \"" + (f.Note ?? "").Replace("\"", "'") + "\", \"action\": \"" + (f.Action ?? "").Replace("\"", "'") + "\", \"sha256\": \"" + hash.ToLowerInvariant() + "\" }");
                }
                json.AppendLine("  ]");
                json.AppendLine("}");
                File.WriteAllText(csvFile, csv.ToString(), new UTF8Encoding(true));
                File.WriteAllText(jsonFile, json.ToString(), new UTF8Encoding(true));

                res.AddLog("💾 Đã xuất báo cáo:");
                res.AddLog("   📄 " + txtFile);
                res.AddLog("   📊 " + csvFile);
                res.AddLog("   🧾 " + jsonFile);
                Process.Start("explorer.exe", "/select,\"" + txtFile + "\"");
            });
        }

        // ================= LÍNH GÁC =================
        static List<string> GuardDirs()
        {
            var list = new List<string>();
            try { list.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")); } catch { }
            try { list.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)); } catch { }
            try
            {
                string ad = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                foreach (string baseDir in Directory.GetDirectories(ad, "Zalo*", SearchOption.TopDirectoryOnly))
                    foreach (string d in Directory.GetDirectories(baseDir, "*ownload*", SearchOption.AllDirectories)) list.Add(d);
                foreach (string d in Directory.GetDirectories(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "*Zalo*", SearchOption.TopDirectoryOnly)) list.Add(d);
            }
            catch { }
            try
            {
                string cfg = Path.Combine(DataDir, "guard_dirs.txt");
                if (File.Exists(cfg))
                    foreach (string line in File.ReadAllLines(cfg, Encoding.UTF8))
                    {
                        string t = line.Trim();
                        if (t.Length == 0 || t.StartsWith("#")) continue;
                        if (t.Length > 260 || t.Contains("..")) continue;
                        list.Add(t);
                    }
            }
            catch { }
            return list.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        void EnableGuard(bool on)
        {
            foreach (var w in watchers) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch { } }
            watchers.Clear();
            if (!on)
            {
                try { File.WriteAllText(GuardFlagPath, "0"); } catch { }
                UpdateGuardLabel(); UpdateHardLabel();
                Log("🪖 Lính gác ĐÃ TẮT.");
                return;
            }
            var dirs = GuardDirs();
            foreach (string dir in dirs)
            {
                try
                {
                    var w = new FileSystemWatcher(dir)
                    {
                        EnableRaisingEvents = true,
                        IncludeSubdirectories = false,
                        NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName
                    };
                    w.Created += OnGuardFileCreated;
                    watchers.Add(w);
                }
                catch { }
            }
            try { Directory.CreateDirectory(DataDir); File.WriteAllText(GuardFlagPath, "1"); } catch { }
            UpdateGuardLabel(); UpdateHardLabel();
            Log("🪖 Lính gác ĐANG BẬT: giám sát " + watchers.Count + " thư mục:");
            foreach (string d in dirs) Log("   👁️ " + d);
            Log("   (thêm thư mục riêng: " + DataDir + "\\guard_dirs.txt)");
        }

        void OnGuard(object sender, EventArgs e)
        {
            EnableGuard(watchers.Count == 0);
        }

        void OnGuardFileCreated(object sender, FileSystemEventArgs e)
        {
            string f = e.FullPath;
            lock (guardRecent)
            {
                DateTime t;
                if (guardRecent.TryGetValue(f, out t) && (DateTime.Now - t).TotalSeconds < 10) return; // debounce
                guardRecent[f] = DateTime.Now;
            }
            string ext = Path.GetExtension(f).ToLowerInvariant();
            var scanExts = new[] { ".doc", ".dot", ".xls", ".ppt", ".docm", ".dotm", ".xlsm", ".pptm", ".xlam", ".xlsb", ".ppam", ".docx", ".xlsx", ".pptx", ".rtf" };
            if (Array.IndexOf(scanExts, ext) < 0) return;
            guardQueue[f] = 0; // vào hàng đợi, guardTimer xử lý khi file sẵn sàng
        }

        void ProcessGuardQueue()
        {
            foreach (var kvp in guardQueue)
            {
                string f = kvp.Key;
                if (!File.Exists(f)) { guardQueue.TryRemove(f, out _); continue; }
                try
                {
                    using (var fs = File.Open(f, FileMode.Open, FileAccess.Read, FileShare.None)) { }
                    guardQueue.TryRemove(f, out _);
                    ScanGuardFile(f);
                }
                catch (IOException)
                {
                    int tries = kvp.Value + 1;
                    if (tries >= 10)
                    {
                        guardQueue.TryRemove(f, out _);
                        Log("🪖 ⏭️ Bỏ qua (file bị khoá lâu quá): " + f);
                    }
                    else guardQueue[f] = tries; // retry lần sau
                }
                catch { guardQueue.TryRemove(f, out _); }
            }
        }

        void ScanGuardFile(string f)
        {
            try
            {
                var v = Cleaner.Inspect(f);
                if (v.Infected)
                {
                    string q = Quarantine.Store(f, "linh-gac-" + v.Danger);
                    try { File.Delete(f); } catch { }
                    Log("🪖🚨 ĐÃ CHẶN: " + f + " — " + v.Label + " → vùng cách ly");
                    BeginInvoke((Action)delegate
                    {
                        MessageBox.Show(this,
                            "🚨 LÍNH GÁC vừa chặn file nhiễm virus:\n\n" + f + "\n\n" + v.Label +
                            "\n\nFile đã được chuyển vào vùng cách ly — chưa ai mở được nó.",
                            "🪖 Đã chặn virus macro", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    });
                }
                else if (v.Danger == Danger.Suspicious)
                {
                    Log("🪖 🟡 File mới nghi vấn (điểm " + v.Score + "): " + f + " — " + v.Note);
                }
                else
                {
                    Log("🪖 ✔ File mới sạch: " + f);
                }
            }
            catch (Exception ex) { Log("🪖 ❌ " + ex.Message); }
        }

        // ================= KHỞI ĐỘNG CÙNG WIN =================
        void OnAutostart(object sender, EventArgs e)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(AutostartRunKey, true))
                {
                    object cur = k.GetValue("MacroCleanerNG");
                    if (cur != null)
                    {
                        k.DeleteValue("MacroCleanerNG", false);
                        Log("🚀 Đã TẮT khởi động cùng Windows.");
                    }
                    else
                    {
                        k.SetValue("MacroCleanerNG", "\"" + Application.ExecutablePath + "\"");
                        Log("🚀 Đã BẬT khởi động cùng Windows.");
                    }
                }
            }
            catch (Exception ex) { Log("🚀 ❌ " + ex.Message); }
        }

        bool AutostartEnabled()
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(AutostartRunKey))
                    return k != null && k.GetValue("MacroCleanerNG") != null;
            }
            catch { return false; }
        }

        // ================= LUẬT & WHITELIST =================
        void OnRules(object sender, EventArgs e)
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                if (!File.Exists(Cleaner.RulesPath))
                    File.WriteAllText(Cleaner.RulesPath,
                        "# Luật nhận dạng bổ sung cho Macro Cleaner NG\n" +
                        "# Mỗi dòng: TEN_LUAT|regex (tối đa 300 ký tự, mỗi luật khớp +4 điểm)\n" +
                        "# Muốn luật ĐƯỢC KÝ SỐ: sửa xong rồi chạy sign-rules.ps1 (kèm bộ tool)\n", Encoding.UTF8);
                if (!File.Exists(Cleaner.WhitelistPath))
                    File.WriteAllText(Cleaner.WhitelistPath,
                        "# Whitelist — file KHÔNG BAO GIỜ bị cảnh báo/cách ly\n" +
                        "# Theo mã băm:   hash:<64 ký tự SHA-256>\n" +
                        "# Theo tên file: ten:phan_mem_hop_le\n" +
                        "# Lưu ý: file có chữ ký số hợp lệ được tự động bỏ qua.\n", Encoding.UTF8);
                Process.Start("notepad.exe", "\"" + Cleaner.RulesPath + "\"");
                Log("📥 Đã mở file luật + whitelist (nếu chưa có thì tool tự tạo mẫu).");
                Log("   Nguồn luật hiện tại: " + Cleaner.RulesSource);
            }
            catch (Exception ex) { Log("📥 ❌ " + ex.Message); }
        }

        // ================= HƯỚNG DẪN =================
        // ===== Mục 25: trang Giới thiệu — minh bạch về phiên bản, hash, giấy phép, quyền riêng tư =====
        void OnAbout(object sender, EventArgs e)
        {
            // tự hash chính file exe đang chạy — người dùng tự đối chiếu với bản phát hành
            string exePath = Environment.ProcessPath ?? Application.ExecutablePath;
            string myHash = "(không đọc được)";
            try { using (var fs = File.OpenRead(exePath)) myHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs)).ToLowerInvariant(); } catch { }
            long sizeMb = 0; try { sizeMb = new FileInfo(exePath).Length / (1024 * 1024); } catch { }

            var sb = new StringBuilder();
            sb.AppendLine("╔══════════════════════════════════════════════════════════╗");
            sb.AppendLine("║     ℹ️  MACRO CLEANER NG — THÔNG TIN MINH BẠCH             ║");
            sb.AppendLine("║        Design by TrumSo                    ║");
            sb.AppendLine("╚══════════════════════════════════════════════════════════╝");
            sb.AppendLine();
            sb.AppendLine("📌 PHIÊN BẢN");
            sb.AppendLine("   Tên: Macro Cleaner NG v" + Application.ProductVersion);
            sb.AppendLine("   File đang chạy: " + exePath);
            sb.AppendLine("   Kích thước: " + sizeMb + " MB (bản .NET 8 self-contained + ReadyToRun)");
            sb.AppendLine("   SHA-256 của chính file này:");
            sb.AppendLine("   " + myHash);
            sb.AppendLine("   → Chỉ tin tưởng khi hash khớp bản phát hành chính thức của TrumSo.");
            sb.AppendLine();
            sb.AppendLine("📄 GIẤY PHÉP (MIT License)");
            sb.AppendLine("   Miễn phí sử dụng, sao chép, sửa đổi, phân phối lại");
            sb.AppendLine("   cho mọi mục đích, kể cả thương mại. Không bảo hành.");
            sb.AppendLine("   File LICENSE.txt kèm theo chương trình có văn bản đầy đủ.");
            sb.AppendLine();
            sb.AppendLine("🔒 QUYỀN RIÊNG TƯ — CHƯƠNG TRÌNH KHÔNG GỬI DỮ LIỆU RA MẠNG");
            sb.AppendLine("   • Không gọi mạng, không cập nhật tự động, không thống kê, không quảng cáo.");
            sb.AppendLine("   • Không gửi hash, danh sách file hay nội dung file đi bất kỳ đâu.");
            sb.AppendLine("   • Firewall sẽ không thấy tiến trình này kết nối ra ngoài.");
            sb.AppendLine("   • Dữ liệu chỉ nằm trong máy: vùng cách ly + log tại %AppData%\\MacroCleanerNG.");
            sb.AppendLine("   • Sau này nếu có thêm chức năng dùng mạng (ví dụ cập nhật luật),");
            sb.AppendLine("     thông tin kết nối sẽ được ghi rõ ở trang này và trong file changes.txt.");
            sb.AppendLine();
            sb.AppendLine("⚠️ QUYỀN HẠN CỦA CHƯƠNG TRÌNH (xin phép rõ ràng)");
            sb.AppendLine("   Chương trình yêu cầu quyền Admin vì nó có thể:");
            sb.AppendLine("   • Đọc/sửa/xoá file Office trong các thư mục bạn chọn quét");
            sb.AppendLine("   • Kết thúc tiến trình Office (WINWORD, EXCEL, POWERPNT) khi diệt gốc");
            sb.AppendLine("   • Ghi Registry: khóa Office Trust Center + khóa Run (chỉ khi bạn bấm nút)");
            sb.AppendLine("   Mọi thao tác phá hủy đều có backup trong vùng cách ly, khôi phục được.");
            sb.AppendLine();
            sb.AppendLine("🔍 MÃ NGUỒN VÀ KIỂM ĐỊNH BÊN THỨ BA");
            sb.AppendLine("   • Mã nguồn (Cleaner.cs, Program.cs) được cung cấp kèm bản phát hành.");
            sb.AppendLine("   • Bộ kiểm thử tự động TestRunner (15 bài test) chạy bằng");
            sb.AppendLine("     'dotnet run --project TestRunner' — ai cũng có thể tự xác nhận.");
            sb.AppendLine("   • Rất khuyến khích: gửi 2 file .cs cho bên thứ ba rà soát");
            sb.AppendLine("     hoặc tự biên dịch lại bằng lệnh 'dotnet publish' rồi so hash.");
            sb.AppendLine("     Hash trùng = mã nguồn và file chạy khớp nhau 100%.");
            sb.AppendLine();
            sb.AppendLine("📞 LIÊN HỆ");
            sb.AppendLine("   Tác giả: TrumSo — Zalo: xin số qua tin nhắn riêng (số không công khai)");
            sb.AppendLine("   Hoặc mở Issue tại: github.com/hoangpuon2026/MacroCleanerNG");
            sb.AppendLine("   Báo lỗi, đề xuất, xin mã nguồn: nhắn Zalo hoặc mở Issue.");

            var dlg = new Form
            {
                Text = "ℹ️ Giới thiệu & Minh bạch — Macro Cleaner NG",
                Size = new Size(760, 640),
                StartPosition = FormStartPosition.CenterParent,
                BackColor = Color.FromArgb(13, 20, 38),
                MinimizeBox = false, MaximizeBox = false,
                ShowInTaskbar = false
            };
            var txt = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(15, 23, 42),
                ForeColor = Color.FromArgb(226, 232, 240),
                Font = new Font("Consolas", 10.5F),
                Text = sb.ToString()
            };
            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 56, BackColor = Color.FromArgb(13, 20, 38) };
            var btnCopy = new Button
            {
                Text = "📋 Copy toàn bộ",
                Width = 150, Height = 38,
                Left = 12, Top = 9,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 11F)
            };
            btnCopy.Click += delegate { Clipboard.SetText(sb.ToString()); MessageBox.Show(dlg, "✅ Đã copy vào clipboard!", "Macro Cleaner NG"); };
            var btnClose = new Button
            {
                Text = "❌ Đóng",
                Width = 100, Height = 38,
                Left = 172, Top = 9,
                BackColor = Color.FromArgb(59, 7, 100),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 11F)
            };
            btnClose.Click += delegate { dlg.Close(); };
            bottom.Controls.Add(btnCopy);
            bottom.Controls.Add(btnClose);
            dlg.Controls.Add(txt);
            dlg.Controls.Add(bottom);
            dlg.ShowDialog(this);
        }

        void OnGuide(object sender, EventArgs e)
        {
            var sb = new StringBuilder();
            sb.AppendLine("╔══════════════════════════════════════════════════════╗");
            sb.AppendLine("║        📖 HƯỚNG DẪN SỬ DỤNG MACRO CLEANER NG          ║");
            sb.AppendLine("║   Design by TrumSo                      ║");
            sb.AppendLine("╚══════════════════════════════════════════════════════╝");
            sb.AppendLine();
            sb.AppendLine("🦠 VIRUS MACRO LÀ GÌ?");
            sb.AppendLine("   Virus ẩn trong file Word/Excel (.doc, .xls, .docm, .xlsm).");
            sb.AppendLine("   Khi mở file và bấm 'Enable Content / Bật macro' thì virus");
            sb.AppendLine("   mới chạy — nó tự chép vào mọi file bạn mở/lưu sau đó.");
            sb.AppendLine();
            sb.AppendLine("📋 QUY TRÌNH CHUẨN");
            sb.AppendLine("1. 🔍 Quét (chỉ xem) — liệt kê file nhiễm, KHÔNG sửa gì.");
            sb.AppendLine("2. 🧹 Quét và dọn sạch… — bóc VBA/ActiveX khỏi .docm/.xlsm;");
            sb.AppendLine("   .doc/.xls nhiễm → chuyển .docx/.xlsx (Word/LibreOffice) hoặc cách ly.");
            sb.AppendLine("3. 🎯 Diệt gốc — Normal.dotm, XLSTART, STARTUP (bắt buộc sau khi dọn!).");
            sb.AppendLine("4. 🔧 Dọn Registry — AltStartup/add-in lạ của Excel.");
            sb.AppendLine("5. 🛡️ Bật chặn macro Internet + ASR rules của Defender.");
            sb.AppendLine("6. 🪖 Bật Lính gác — tự chặn file mới về máy.");
            sb.AppendLine();
            sb.AppendLine("🛟 AN TOÀN DỮ LIỆU");
            sb.AppendLine("📦 Vùng cách ly có manifest (hash + đường dẫn gốc).");
            sb.AppendLine("↩️ Khôi phục từng file hoặc tất cả, có kiểm tra hash.");
            sb.AppendLine("💾 Báo cáo TXT + CSV + JSON ra Desktop.");
            sb.AppendLine();
            sb.AppendLine("⚠️ 5 ĐIỀU VÀNG");
            sb.AppendLine("1. KHÔNG bấm 'Enable Content' với file lạ.");
            sb.AppendLine("2. Ưu tiên .docx/.xlsx — không chứa macro được.");
            sb.AppendLine("3. Để Lính gác soát file từ Zalo/email trước khi mở.");
            sb.AppendLine("4. Lỡ bật macro → 🧯 Quét RAM + 🎯 Diệt gốc ngay.");
            sb.AppendLine("5. Dọn xong nhớ 🎯 Diệt gốc — không là virus lây lại ngay.");
            sb.AppendLine();
            sb.AppendLine("💡 Chạy trên Windows 10/11 (khuyên dùng). Hỗ trợ DPI cao.");
            sb.AppendLine("   Bản .NET 8 self-contained: KHÔNG cần cài framework.");

            var form = new Form
            {
                Text = "📖 Hướng dẫn sử dụng — Macro Cleaner NG",
                Size = new Size(760, 720),
                StartPosition = FormStartPosition.CenterParent,
                BackColor = Color.FromArgb(13, 20, 38),
                MinimizeBox = false,
                MaximizeBox = false
            };
            var txt = new TextBox
            {
                Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(2, 6, 23),
                ForeColor = Color.FromArgb(226, 232, 240),
                Font = new Font("Consolas", 11.5F),
                Text = sb.ToString(),
                WordWrap = false
            };
            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 64, BackColor = Color.FromArgb(13, 20, 38) };
            var ok = new Button
            {
                Text = "👍 Đã hiểu",
                Width = 160, Height = 44,
                BackColor = Color.FromArgb(52, 211, 153),
                ForeColor = Color.FromArgb(6, 78, 59),
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 13F, FontStyle.Bold),
                Left = (760 - 160) / 2,
                Top = 10
            };
            ok.FlatAppearance.BorderSize = 0;
            ok.Click += delegate { form.Close(); };
            bottom.Controls.Add(ok);
            form.Controls.Add(txt);
            form.Controls.Add(bottom);
            form.ShowDialog(this);
            Log("📖 Đã mở hướng dẫn sử dụng.");
        }
    }

    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.SetHighDpiMode(HighDpiMode.PerMonitorV2); // DPI cao (mục 24)
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Quarantine.LockDataDir(); // khoá ACL thư mục cấu hình
            Application.Run(new MainForm());
        }
    }
}
