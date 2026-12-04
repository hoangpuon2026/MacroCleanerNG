using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace MacroCleanerNG
{
    public enum Danger { None, HasVba, AutoExec, Shell, ActiveX, Suspicious, Unreadable }

    public class FileVerdict
    {
        public string Path;
        public Danger Danger;
        public int Score;
        public string Note = "";
        public string Action = "";
        public bool Infected { get { return Danger == Danger.Shell || Danger == Danger.AutoExec || Danger == Danger.HasVba || Danger == Danger.ActiveX; } }
        public string Label
        {
            get
            {
                switch (Danger)
                {
                    case Danger.Shell: return "🚨 NGUY HIỂM (điểm " + Score + ")";
                    case Danger.AutoExec: return "🚨 Tự chạy khi mở file (điểm " + Score + ")";
                    case Danger.Suspicious: return "🟡 Nghi vấn (điểm " + Score + ")";
                    case Danger.HasVba: return "⚠️ Có macro VBA";
                    case Danger.ActiveX: return "⚠️ Có ActiveX";
                    case Danger.Unreadable: return "❓ Không đọc được";
                    default: return "✅ Sạch";
                }
            }
        }
    }

    public class CleanResult
    {
        public int Scanned, Cleaned, Converted, Quarantined, Skipped, Errors;
        public readonly object Gate = new object();
        public readonly List<string> Log = new List<string>();
        public readonly ConcurrentBag<FileVerdict> Findings = new ConcurrentBag<FileVerdict>();
        public void AddLog(string msg) { lock (Gate) Log.Add(msg); }
    }

    // ===== Vùng cách ly có manifest, khôi phục được =====
    public static class Quarantine
    {
        public static string Dir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MacroCleanerNG", "Quarantine"); }
        }
        public static string RootDataDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MacroCleanerNG"); }
        }

        // Khoá ACL: chỉ user hiện tại (và SYSTEM/Administrators) được ghi vào thư mục cấu hình
        public static void LockDataDir()
        {
            try
            {
                Directory.CreateDirectory(Dir);
                string user = System.Security.Principal.WindowsIdentity.GetCurrent().Name;
                var di = new DirectoryInfo(RootDataDir);
                var ac = di.GetAccessControl();
                ac.SetAccessRuleProtection(true, false); // tắt kế thừa, xoá quyền của Others
                ac.ResetAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    user, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                ac.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    "SYSTEM", System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                ac.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    "Administrators", System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                di.SetAccessControl(ac);
            }
            catch { }
        }
        static string ManifestPath { get { return Path.Combine(Dir, "manifest.csv"); } }

        static readonly object StoreLock = new object();

        public static string Store(string original, string reason)
        {
            Directory.CreateDirectory(Dir);
            string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            string name = stamp + "_" + Guid.NewGuid().ToString("N").Substring(0, 6) + "_" + Path.GetFileName(original) + ".qtn";
            string dest = Path.Combine(Dir, name);
            string hash;
            lock (StoreLock)
            {
                File.Copy(original, dest, true);
                // xác minh bản sao: hash phải khớp file gốc trước khi ghi manifest
                string hashSrc = Sha256(original);
                hash = Sha256(dest);
                if (hash != hashSrc)
                {
                    try { File.Delete(dest); } catch { }
                    throw new IOException("Backup thất bại: hash bản sao không khớp file gốc");
                }
                File.AppendAllText(ManifestPath,
                    string.Join("|", new[] { DateTime.Now.ToString("s"), hash, original, dest, reason }) + Environment.NewLine, Encoding.UTF8);
            }
            return dest;
        }

        public static string Sha256(string file)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(file))
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
        }

        public static string[] ReadManifest()
        {
            return File.Exists(ManifestPath) ? File.ReadAllLines(ManifestPath, Encoding.UTF8) : new string[0];
        }

        public class Entry
        {
            public string Time, Hash, Original, QuarFile, Reason;
        }

        public static List<Entry> GetEntries()
        {
            var list = new List<Entry>();
            foreach (string line in ReadManifest())
            {
                string[] p = line.Split('|');
                if (p.Length < 5) continue;
                list.Add(new Entry { Time = p[0], Hash = p[1], Original = p[2], QuarFile = p[3], Reason = p[4] });
            }
            return list;
        }

        // Tự xoá các file cách ly cũ hơn N ngày (mặc định 30, đặt lại bằng file quarantine_days.txt)
        public static int PurgeOld(Action<string> log)
        {
            int days = 30;
            try
            {
                string cfg = Path.Combine(RootDataDir, "quarantine_days.txt");
                if (File.Exists(cfg)) days = Math.Max(1, Math.Min(365, int.Parse(File.ReadAllText(cfg).Trim())));
            }
            catch { }
            int n = 0;
            try
            {
                if (!Directory.Exists(Dir)) return 0;
                foreach (string f in Directory.GetFiles(Dir, "*.qtn"))
                {
                    if ((DateTime.Now - File.GetCreationTime(f)).TotalDays > days)
                    {
                        File.Delete(f); n++;
                    }
                }
                if (n > 0 && log != null) log("🗑️ Đã tự xoá " + n + " file cách ly cũ hơn " + days + " ngày.");
            }
            catch { }
            return n;
        }

        // Khôi phục danh sách mục (có kiểm tra hash trước khi trả về vị trí cũ)
        public static int RestoreEntries(List<Entry> entries, Action<string> log)
        {
            int n = 0;
            foreach (var e in entries)
            {
                try
                {
                    if (!File.Exists(e.QuarFile)) { log("⚠️ File cách ly không còn: " + e.Original); continue; }
                    string cur = Sha256(e.QuarFile);
                    if (!string.Equals(cur, e.Hash, StringComparison.OrdinalIgnoreCase))
                    {
                        log("🚨 BỎ QUA (hash không khớp — file cách ly đã bị can thiệp): " + e.Original);
                        continue;
                    }
                    string dir = Path.GetDirectoryName(e.Original);
                    if (dir != null) Directory.CreateDirectory(dir);
                    File.Copy(e.QuarFile, e.Original, true);
                    log("↩️ Đã khôi phục: " + e.Original);
                    n++;
                }
                catch (Exception ex) { log("❌ Không khôi phục được " + e.Original + " : " + ex.Message); }
            }
            return n;
        }

        public static int RestoreAll(Action<string> log)
        {
            return RestoreEntries(GetEntries(), log);
        }

        public static void OpenFolder()
        {
            Directory.CreateDirectory(Dir);
            Process.Start("explorer.exe", "\"" + Dir + "\"");
        }
    }

    public static class Cleaner
    {
        public static readonly string[] MacroExt = { ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam", ".xlsb", ".ppam" };
        public static readonly string[] LegacyExt = { ".doc", ".xls", ".ppt", ".dot" };
        public static readonly string[] SkipDirs = { "$Recycle.Bin", "System Volume Information", "Windows", "WinSxS", "node_modules", "MacroCleanerNG" };

        static readonly Regex AutoExecRe = new Regex("(AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec|AutoClose)", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex ShellRe = new Regex("(WScript\\.Shell|Shell\\s*[(\"]|PowerShell|cmd\\.exe /c|mshta|rundll32|regsvr32|Invoke-Expression)", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex UrlDlRe = new Regex("(URLDownloadToFile|DownloadFile|DownloadString|WinHttp|XMLHTTP)", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex IpRe = new Regex("\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex ChrRe = new Regex("(?i)chr\\s*\\(", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex DdeRe = new Regex("(?i)DDEAUTO|\\bDDE\\s", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex AttachedTplRe = new Regex("(?i)attachedTemplate[^\"]*https?://", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex HiddenSheetRe = new Regex("state=\"(veryHidden|hidden)\"", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex ObjDataRe = new Regex("\\\\objdata|\\\\objclass", RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        static readonly Regex MacroPartRe = new Regex("(?i)(vbaProject\\.|vbaData\\.xml|vbaProjectSignature\\.bin|activeX[0-9]+\\.(bin|xml))", RegexOptions.Compiled);
        static readonly Regex RelMacroRe = new Regex("<Relationship\\b[^>]*Target=\"[^\"]*(?i:vbaProject|vbaData|activeX)[^\"]*\"[^>]*/>", RegexOptions.Compiled);
        static readonly Regex OverrideMacroRe = new Regex("<Override\\b[^>]*PartName=\"[^\"]*(?i:vbaProject|vbaData|activeX)[^\"]*\"[^>]*/>", RegexOptions.Compiled);

        public static bool IsMacroExt(string f) { return Array.IndexOf(MacroExt, Path.GetExtension(f).ToLowerInvariant()) >= 0; }
        public static bool IsLegacyExt(string f) { return Array.IndexOf(LegacyExt, Path.GetExtension(f).ToLowerInvariant()) >= 0; }

        static bool ShouldSkipDir(string dir)
        {
            string name = Path.GetFileName(dir.TrimEnd(Path.DirectorySeparatorChar));
            if (Array.IndexOf(SkipDirs, name) >= 0) return true;
            if (name.EndsWith("_BACKUP", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static IEnumerable<string> EnumerateTargets(string root, HashSet<string> exts)
        {
            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                try
                {
                    foreach (string d in Directory.GetDirectories(dir)) { if (!ShouldSkipDir(d)) stack.Push(d); }
                }
                catch { }
                string[] files = null;
                try { files = Directory.GetFiles(dir); } catch { }
                if (files == null) continue;
                foreach (string f in files)
                {
                    if (exts.Contains(Path.GetExtension(f).ToLowerInvariant())) yield return f;
                }
            }
        }

        // ================= PHÁT HIỆN =================
        // OLE2/CFB: yêu cầu đúng chữ ký container + tên stream VBA lưu dạng UTF-16LE
        // trong bảng thư mục => giảm mạnh báo nhiễm oán so với mò chuỗi ASCII.
        static readonly byte[] CfbSig = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };

        static int IndexOf(byte[] hay, byte[] needle)
        {
            if (needle.Length == 0 || hay.Length < needle.Length) return -1;
            int limit = hay.Length - needle.Length;
            for (int i = 0; i <= limit; i++)
            {
                int j = 0;
                for (; j < needle.Length; j++) { if (hay[i + j] != needle[j]) break; }
                if (j == needle.Length) return i;
            }
            return -1;
        }

        static bool ContainsUtf16Name(byte[] b, string name)
        {
            return IndexOf(b, Encoding.Unicode.GetBytes(name)) >= 0;
        }

        public static bool CfbContainsVba(string path)
        {
            try
            {
                byte[] buf;
                using (var fs = File.OpenRead(path))
                using (var br = new BinaryReader(fs))
                    buf = br.ReadBytes((int)Math.Min(fs.Length, 128L * 1024 * 1024));
                if (buf.Length < 8 || IndexOf(buf, CfbSig) != 0) return false;
                if (ContainsUtf16Name(buf, "_VBA_PROJECT")) return true;
                if (ContainsUtf16Name(buf, "VBA") &&
                    (ContainsUtf16Name(buf, "Macros") || ContainsUtf16Name(buf, "ThisDocument") ||
                     ContainsUtf16Name(buf, "ThisWorkbook") || ContainsUtf16Name(buf, "_ EVALUATION")))
                    return true;
            }
            catch { }
            return false;
        }

        // ================= GIẢI NÉN LUỒNG VBA (MS-OVBA) =================
        // Virus thường giấu mã trong luồng VBA nén — đọc thô sẽ sót.
        // Hàm này tìm và giải nén mọi CompressedContainer hợp lệ trong byte array.
        static bool ValidChunkHeader(byte[] d, int pos)
        {
            if (pos + 2 > d.Length) return false;
            int h = d[pos] | (d[pos + 1] << 8);
            if (((h >> 12) & 7) != 3) return false; // signature 0b011
            int total = (h & 0x0FFF) + 3;
            return pos + total <= d.Length;
        }

        static string DecompressOvba(byte[] d, int start)
        {
            if (start < 0 || start >= d.Length || d[start] != 0x01) return null;
            var sb = new StringBuilder();
            int pos = start + 1;
            int chunks = 0;
            while (pos + 2 <= d.Length && chunks < 4096)
            {
                int h = d[pos] | (d[pos + 1] << 8);
                if (((h >> 12) & 7) != 3) break;
                int total = (h & 0x0FFF) + 3; // tổng độ dài chunk gồm header 2 byte
                bool compressed = (h & 0x8000) != 0;
                if (!compressed)
                {
                    if (total != 4098) break; // chunk không nén luôn dài 4098
                    if (pos + 2 + 4096 > d.Length) break;
                    sb.Append(Encoding.ASCII.GetString(d, pos + 2, 4096));
                    pos += total;
                }
                else
                {
                    int end = pos + total;
                    if (end > d.Length) break;
                    byte[] ob = new byte[4096];
                    int ol = 0;
                    int p = pos + 2;
                    bool ok = true;
                    while (p < end && ol < 4096)
                    {
                        byte flags = d[p++];
                        for (int bit = 0; bit < 8 && p < end && ol < 4096; bit++)
                        {
                            if ((flags & (1 << bit)) == 0)
                            {
                                ob[ol++] = d[p++];
                            }
                            else
                            {
                                if (p + 2 > end) { ok = false; break; }
                                int token = d[p] | (d[p + 1] << 8); p += 2;
                                int bc = 4;
                                for (int tmp = ol - 1; tmp >= 16; tmp >>= 1) bc++;
                                int lengthMask = 0xFFFF >> bc;
                                int offsetMask = ~lengthMask & 0xFFFF;
                                int length = (token & lengthMask) + 3;
                                int offset = ((token & offsetMask) >> (16 - bc)) + 1;
                                if (offset > ol || offset == 0) { ok = false; break; }
                                for (int i = 0; i < length && ol < 4096; i++) { ob[ol] = ob[ol - offset]; ol++; }
                            }
                        }
                        if (!ok) break;
                    }
                    sb.Append(Encoding.ASCII.GetString(ob, 0, ol));
                    pos = end;
                }
                chunks++;
            }
            return chunks > 0 ? sb.ToString() : null;
        }

        static string ExtractVbaText(byte[] data, int maxScan)
        {
            if (data == null) return "";
            int limit = Math.Min(data.Length, maxScan);
            var sb = new StringBuilder();
            int found = 0;
            for (int i = 0; i < limit && found < 64; i++)
            {
                if (data[i] != 0x01 || !ValidChunkHeader(data, i + 1)) continue;
                string s = DecompressOvba(data, i);
                if (s != null && s.Length > 32) { sb.AppendLine(s); found++; }
            }
            return sb.ToString();
        }

        // ================= LUẬT NHẬN DẠNG BỔ SUNG (rules.txt) =================
        static List<Regex> _extraRules;
        public static string RulesPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MacroCleanerNG", "rules.txt"); }
        }
        public static void ResetRules() { _extraRules = null; _wlHashes = null; _wlNames = null; }
        public static List<Regex> GetExtraRules()
        {
            if (_extraRules != null) return _extraRules;
            List<Regex> list = null;
            try
            {
                // ƯU TIÊN file luật có chữ ký hợp lệ — nguồn đáng tin hơn file tự do
                if (File.Exists(SignedRulesPath))
                {
                    string content = File.ReadAllText(SignedRulesPath, Encoding.UTF8);
                    if (VerifySignedRulesFile(content))
                    {
                        list = ParseRules(content);
                        _rulesSource = "luật có chữ ký (rules_signed.txt)";
                    }
                }
                if (list == null && File.Exists(RulesPath))
                {
                    list = ParseRules(File.ReadAllText(RulesPath, Encoding.UTF8));
                    _rulesSource = "rules.txt chưa ký (chỉ tin nếu tự bạn tạo)";
                }
            }
            catch { }
            if (list == null) list = new List<Regex>();
            _extraRules = list;
            return list;
        }
        static string _rulesSource = "";
        public static string RulesSource { get { GetExtraRules(); return _rulesSource; } }

        // ================= LUẬT CÓ CHỮ KÝ SỐ (cập nhật không cần phát hành lại exe) =================
        // File rules_signed.txt: dòng 1+ là luật, dòng cuối: #SIGNATURE:<base64> (RSA-SHA256 ký toàn bộ phần luật).
        // Khoá công khai nhúng trong exe — chỉ ai giữ rules_private_key.xml mới ký được luật.
        public const string RulesPubKeyXml = "<RSAKeyValue><Modulus>znW1N8YxTrnehTLKXfZAvKlrZAMWSOOo39OWrqK4Ao24f7RKyeReFb+Dma1D1lvljVe2UJ8O2RzZ/a1mr8uyGhuQksxHFfWKHtfdjo9PrWPyXadVaRnmm2SlpobVZNL7rTuetPbP+VzJ1s3qAFAlJmNiAifuc6RhEop0iEPb7WeVFrHYVyxyAC6+vV0HIJkM3wEcpcmbeqdB3wlJLukqoXJEXK+jEaOZrD8tnBpgV4yPfDBmfcyA7LSXAqDrVgaansCUPoYeZ6Rt5fx8Rd8+f+dAM+3Z8ZBvKq879unnTWhIa5+dOK+B07kZVl4BUxyzYNmIAnWwUYFaXwlV2Ee1zQ==</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";
        public static string SignedRulesPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MacroCleanerNG", "rules_signed.txt"); }
        }

        static bool VerifySignedRulesFile(string content)
        {
            try
            {
                int i = content.LastIndexOf("#SIGNATURE:");
                if (i < 0) return false;
                string rules = content.Substring(0, i);
                string sig = content.Substring(i + 11).Trim();
                using (var rsa = new System.Security.Cryptography.RSACryptoServiceProvider())
                {
                    rsa.FromXmlString(RulesPubKeyXml);
                    return rsa.VerifyData(Encoding.UTF8.GetBytes(rules),
                        System.Security.Cryptography.SHA256.Create(), Convert.FromBase64String(sig));
                }
            }
            catch { return false; }
        }

        static List<Regex> ParseRules(string content)
        {
            var list = new List<Regex>();
            foreach (string line in content.Split('\n'))
            {
                string t = line.Trim();
                if (t.Length == 0 || t.StartsWith("#")) continue;
                int i = t.IndexOf('|');
                if (i <= 0) continue;
                if (list.Count >= 100) break;
                string pattern = t.Substring(i + 1);
                if (pattern.Length > 300) continue;
                try { list.Add(new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1))); } catch { }
            }
            return list;
        }

        static string CheckExtraRules(string text)
        {
            foreach (Regex r in GetExtraRules())
            {
                try { if (r.IsMatch(text, 0)) return r.ToString(); } catch { } // timeout ReDoS bị bắt ở đây
            }
            return null;
        }

        // ================= WHITELIST (theo SHA-256 / tên / chữ ký số) =================
        static List<string> _wlHashes;
        static List<string> _wlNames;
        public static string WhitelistPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MacroCleanerNG", "whitelist.txt"); }
        }
        static void LoadWhitelist()
        {
            if (_wlHashes != null) return;
            _wlHashes = new List<string>(); _wlNames = new List<string>();
            try
            {
                if (File.Exists(WhitelistPath))
                    foreach (string line in File.ReadAllLines(WhitelistPath, Encoding.UTF8))
                    {
                        string t = line.Trim().ToLowerInvariant();
                        if (t.Length == 0 || t.StartsWith("#") || _wlHashes.Count + _wlNames.Count >= 500) continue;
                        if (t.StartsWith("hash:")) { string h = t.Substring(5).Trim(); if (h.Length == 64) _wlHashes.Add(h); }
                        else if (t.StartsWith("ten:")) { string n = t.Substring(4).Trim(); if (n.Length > 0 && n.Length <= 120) _wlNames.Add(n); }
                    }
            }
            catch { }
        }

        // file có bảng chứng ký số trong PE (không xác minh chuỗi tin cậy — whitelist theo hash vẫn chính xác hơn)
        static bool HasAuthenticode(string path)
        {
            try
            {
                using (var fs = File.OpenRead(path))
                using (var br = new BinaryReader(fs))
                {
                    if (fs.Length < 512 || br.ReadUInt16() != 0x5A4D) return false;
                    fs.Position = 0x3C; int pe = br.ReadInt32();
                    if (pe <= 0 || pe + 264 > fs.Length) return false;
                    fs.Position = pe; if (br.ReadUInt32() != 0x00004550) return false;
                    fs.Position = pe + 24; ushort magic = br.ReadUInt16();
                    int dd = pe + 24 + (magic == 0x20B ? 112 : 96) + 32; // data directory #4 (Certificate Table)
                    if (dd + 8 > fs.Length) return false;
                    fs.Position = dd;
                    return br.ReadUInt32() > 0 && br.ReadUInt32() > 0;
                }
            }
            catch { return false; }
        }

        static bool IsWhitelisted(string path)
        {
            LoadWhitelist();
            try
            {
                string low = Path.GetFileName(path).ToLowerInvariant();
                foreach (string n in _wlNames) if (low.Contains(n)) return true;
                if (HasAuthenticode(path)) return true;
                string hash = Quarantine.Sha256(path).ToLowerInvariant();
                foreach (string h in _wlHashes) if (h == hash) return true;
            }
            catch { }
            return false;
        }

        // ================= CHẤM ĐIỂM NGUY HIỂM =================
        public const int ScoreWarn = 5;      // >= 5: cảnh báo nhiễm, tự xử lý khi dọn
        public const int ScoreSuspicious = 2; // 2-4: nghi vấn, chỉ liệt kê, không tự xử lý

        static int ScoreText(string text, List<string> notes)
        {
            int score = 0;
            if (AutoExecRe.IsMatch(text)) { score += 2; notes.Add("tự chạy khi mở file (+2)"); }
            if (ShellRe.IsMatch(text)) { score += 3; notes.Add("gọi Shell/PowerShell (+3)"); }
            if (UrlDlRe.IsMatch(text)) { score += 4; notes.Add("tải file từ mạng (+4)"); }
            if (IpRe.IsMatch(text)) { score += 3; notes.Add("IP cứng (+3)"); }
            int chrCount = ChrRe.Matches(text).Count;
            if (chrCount >= 10) { score += 3; notes.Add("mã hoá Chr() dày đặc x" + chrCount + " (+3)"); }
            if (DdeRe.IsMatch(text)) { score += 5; notes.Add("DDE/DDEAUTO (+5) — tự thực thi khi mở"); }
            if (AttachedTplRe.IsMatch(text)) { score += 3; notes.Add("attachedTemplate từ URL (+3)"); }
            if (HiddenSheetRe.IsMatch(text)) { score += 2; notes.Add("có sheet ẩn/veryHidden (+2)"); }
            if (ObjDataRe.IsMatch(text)) { score += 3; notes.Add("RTF nhúng OLE (+3)"); }
            string extra = CheckExtraRules(text);
            if (extra != null) { score += 4; notes.Add("luật ngoài: " + extra + " (+4)"); }
            return score;
        }

        static void SetVerdict(FileVerdict v, int score, List<string> notes)
        {
            v.Score = score;
            if (notes.Count > 0) v.Note = string.Join("; ", notes.ToArray());
            if (score >= ScoreWarn) v.Danger = Danger.Shell;
            else if (score >= ScoreSuspicious) v.Danger = Danger.Suspicious;
        }

        public static FileVerdict Inspect(string path)
        {
            var v = new FileVerdict { Path = path };
            try
            {
                if (IsWhitelisted(path)) { v.Note = "whitelist/chữ ký số"; return v; }
                string ext = Path.GetExtension(path).ToLowerInvariant();
                var notes = new List<string>();

                // RTF có OLE nhúng
                if (ext == ".rtf")
                {
                    string text;
                    using (var fs = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (var sr = new StreamReader(fs, Encoding.ASCII, false, 4096, true))
                    {
                        char[] buf = new char[4 * 1024 * 1024];
                        int n = sr.Read(buf, 0, buf.Length);
                        text = new string(buf, 0, n);
                    }
                    int score = ScoreText(text, notes);
                    SetVerdict(v, score, notes);
                    return v;
                }

                // file OLE2 đời cũ (.doc/.dot/.xls/.ppt)
                if (ext == ".doc" || ext == ".dot" || ext == ".xls" || ext == ".ppt")
                {
                    if (!CfbContainsVba(path)) return v;
                    notes.Add("OLE2 nhúng VBA (kiểu Kangatang)");
                    int score = ScoreText(ReadRawText(path), notes);
                    SetVerdict(v, score, notes);
                    if (v.Danger == Danger.None) v.Danger = Danger.HasVba;
                    return v;
                }

                // zip container (.docm/.xlsm/.pptm/.xlsb/.ppam/.dotm/.xlam...)
                using (var zip = ZipFile.OpenRead(path))
                {
                    foreach (var e in zip.Entries)
                    {
                        string rel = e.FullName.Replace('\\', '/');
                        if (rel.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase))
                        {
                            v.Note = "Có vbaProject.bin";
                            byte[] buf;
                            using (var s = e.Open())
                            using (var br = new BinaryReader(s))
                                buf = br.ReadBytes((int)Math.Min(e.Length, 8L * 1024 * 1024));
                            string dec = ExtractVbaText(buf, buf.Length);
                            v.Score += ScoreText(dec + Encoding.ASCII.GetString(buf), notes);
                            // VBA stomping: p-code còn nhưng mã nguồn nén đã bị xoá/không đọc được
                            if (buf.Length > 4096 && dec.Trim().Length < 64)
                                { v.Score += 2; notes.Add("nghi VBA stomping: p-code còn, mã nguồn đã bị xoá (+2)"); }
                        }
                        else if (Regex.IsMatch(rel, "(?i)activeX[0-9]+\\.bin$"))
                        {
                            if (!notes.Any(s => s.Contains("ActiveX"))) notes.Add("có control ActiveX (+2)");
                            v.Score += 2;
                        }
                        else if (rel.EndsWith(".xml") || rel.EndsWith(".rels"))
                        {
                            // soi document.xml (DDE), rels (attachedTemplate từ URL), workbook.xml (sheet ẩn)
                            if (rel.StartsWith("word/") || rel.StartsWith("xl/workbook") || rel == "xl/workbook.xml")
                            {
                                string xml;
                                using (var s = e.Open())
                                using (var sr = new StreamReader(s, Encoding.UTF8, true, 4096, true))
                                {
                                    char[] buf = new char[2 * 1024 * 1024];
                                    int n = sr.Read(buf, 0, buf.Length);
                                    xml = new string(buf, 0, n);
                                }
                                v.Score += ScoreText(xml, notes);
                            }
                        }
                    }
                    SetVerdict(v, v.Score, notes);
                    if (v.Danger == Danger.None && v.Note.Contains("vbaProject.bin")) v.Danger = Danger.HasVba;
                }
            }
            catch { v.Danger = Danger.Unreadable; }
            return v;
        }

        static string ReadRawText(string path)
        {
            using (var fs = File.OpenRead(path))
            using (var br = new BinaryReader(fs))
            {
                byte[] buf = br.ReadBytes((int)Math.Min(fs.Length, 32L * 1024 * 1024));
                // soi cả phần VBA đã giải nén (MS-OVBA) trong file OLE2
                return Encoding.ASCII.GetString(buf) + Encoding.Unicode.GetString(buf) + ExtractVbaText(buf, buf.Length);
            }
        }

        // ================= DỌN ZIP CONTAINER (đúng cách) =================
        const long MaxEntryBytes = 200L * 1024 * 1024; // 200MB/entry — chống ZIP bomb
        const int MaxEntries = 5000;

        public static bool SanitizeOpenXml(string path, CleanResult res)
        {
            string tmp = path + ".tmp_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            try
            {
                using (var src = ZipFile.Open(path, ZipArchiveMode.Read))
                {
                    if (src.Entries.Count > MaxEntries)
                        throw new InvalidDataException("File có quá nhiều entry (nghi ZIP bomb)");
                    using (var dst = ZipFile.Open(tmp, ZipArchiveMode.Create))
                    {
                        foreach (ZipArchiveEntry e in src.Entries)
                        {
                            string rel = e.FullName.Replace('\\', '/');
                            if (rel.Contains("..")) throw new InvalidDataException("Entry có đường dẫn trỏ ngược (path traversal)");
                            if (e.Length > MaxEntryBytes)
                                throw new InvalidDataException("Entry quá lớn (" + (e.Length / 1024 / 1024) + "MB) — nghi ZIP bomb");
                            if (MacroPartRe.IsMatch(rel)) continue; // bỏ part macro
                        ZipArchiveEntry ne = dst.CreateEntry(rel, CompressionLevel.Optimal);
                        using (Stream ins = e.Open())
                        using (Stream ons = ne.Open())
                        {
                            if (rel == "[Content_Types].xml")
                            {
                                // xoá Override của part đã bỏ + đổi content-type macroEnabled sang thường
                                string xml = ReadAll(ins);
                                xml = OverrideMacroRe.Replace(xml, "");
                                xml = xml
                                    .Replace("application/vnd.ms-word.document.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml")
                                    .Replace("application/vnd.ms-excel.sheet.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml")
                                    .Replace("application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml");
                                WriteAll(ons, xml);
                            }
                            else if (rel.EndsWith(".rels", StringComparison.OrdinalIgnoreCase))
                            {
                                // xoá Relationship trỏ tới part đã bỏ => file không bị Office coi là hỏng
                                string xml = ReadAll(ins);
                                xml = RelMacroRe.Replace(xml, "");
                                WriteAll(ons, xml);
                            }
                            else if (rel.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                            {
                                string xml = ReadAll(ins);
                                WriteAll(ons, SanitizePartXml(rel, xml));
                            }
                            else
                            {
                                ins.CopyTo(ons);
                            }
                        }
                    }
                }
                } // đóng using(src) — nhả lock file gốc trước khi kiểm tra & thay thế
                // ===== kiểm tra hợp lệ bản tạm trước khi thay thế =====
                using (var check = ZipFile.OpenRead(tmp))
                {
                    bool hasTypes = false;
                    foreach (var e in check.Entries)
                        if (e.FullName == "[Content_Types].xml") { hasTypes = true; break; }
                    if (!hasTypes)
                        throw new InvalidDataException("Bản dọn thiếu [Content_Types].xml — không hợp lệ");
                }
                // ===== thay thế ATOMIC: file gốc không bao giờ ở trạng thái nửa chừng =====
                try
                {
                    File.Replace(tmp, path, null); // NTFS: thay thế nguyên tử
                }
                catch (PlatformNotSupportedException)
                {
                    File.Delete(path);
                    File.Move(tmp, path);
                }
                return true;
            }
            catch (Exception ex)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                string hint = ex is IOException ? " (file đang mở bởi Word/Excel? Hãy đóng rồi thử lại)" : "";
                res.AddLog("❌ [LỖI] " + path + " : " + ex.Message + hint);
                return false;
            }
        }

        static string SanitizePartXml(string rel, string xml)
        {
            if (rel.StartsWith("word/"))
            {
                xml = Regex.Replace(xml, "<w:instrText[^>]*>\\s*MACROBUTTON[^<]*</w:instrText>", "<w:instrText> </w:instrText>");
                xml = Regex.Replace(xml, "<w:fldSimple\\b[^>]*w:instr=\"\\s*MACROBUTTON[^\"]*\"([^>]*)>", "<w:fldSimple w:instr=\" \">");
            }
            if (rel.StartsWith("xl/") || rel.StartsWith("ppt/"))
            {
                xml = Regex.Replace(xml, "\\smacro\\s*=\\s*\"[^\"]*\"", "");
                xml = xml.Replace("<x:FmlaMacro>", "<x:FmlaMacroRemoved>");
            }
            return xml;
        }

        static string ReadAll(Stream s)
        {
            using (var sr = new StreamReader(s, Encoding.UTF8, true, 4096, true)) return sr.ReadToEnd();
        }
        static void WriteAll(Stream s, string text)
        {
            byte[] b = Encoding.UTF8.GetBytes(text);
            s.Write(b, 0, b.Length);
        }

        // ================= CHUYỂN ĐỔI .doc/.xls/.ppt SANG ĐỊNH DẠNG MỚI =================
        // LibreOffice headless: chuyển đổi .doc/.xls/.ppt KHÔNG cần Microsoft Office (mục 19)
        public static string FindLibreOffice()
        {
            foreach (string p in new[] {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + "\\LibreOffice\\program\\soffice.exe",
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) + "\\LibreOffice\\program\\soffice.exe" })
                if (File.Exists(p)) return p;
            try
            {
                var psi = new ProcessStartInfo("cmd.exe", "/c where soffice") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true };
                using (var pr = Process.Start(psi))
                {
                    string outp = pr.StandardOutput.ReadToEnd().Trim();
                    if (outp.Length > 0 && File.Exists(outp.Split('\n')[0].Trim())) return outp.Split('\n')[0].Trim();
                }
            }
            catch { }
            return null;
        }

        static string ConvertViaLibreOffice(string path, string targetExt, CleanResult res)
        {
            string soffice = FindLibreOffice();
            if (soffice == null) return null;
            try
            {
                string outDir = Path.GetDirectoryName(path);
                var psi = new ProcessStartInfo(soffice,
                    "--headless --norestore --convert-to " + targetExt + " --outdir \"" + outDir + "\" \"" + path + "\"")
                { CreateNoWindow = true, UseShellExecute = false };
                using (var pr = Process.Start(psi)) pr.WaitForExit(120000);
                string expect = Path.ChangeExtension(path, targetExt);
                return File.Exists(expect) ? expect : null;
            }
            catch (Exception ex) { res.AddLog("⚠️ [LIBREOFFICE] " + ex.Message); return null; }
        }

        public static string TryConvertLegacy(string path, CleanResult res)
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();
            string target = Path.ChangeExtension(path,
                (ext == ".dot" || ext == ".doc" || ext == ".rtf") ? ".docx" :
                (ext == ".xls" || ext == ".xlsb") ? ".xlsx" : ".pptx");
            if (File.Exists(target))
                target = Path.Combine(Path.GetDirectoryName(path),
                    Path.GetFileNameWithoutExtension(path) + "_" + DateTime.Now.ToString("HHmmss") + Path.GetExtension(target));
            try
            {
                // ƯU TIÊN LibreOffice headless — không cần cài Office, không chạy macro
                string via = ext == ".rtf" ? null : ConvertViaLibreOffice(path, (ext == ".xls" || ext == ".xlsb") ? "xlsx" : ext == ".ppt" ? "pptx" : "docx", res);
                if (via != null) return via;

                if (ext == ".doc" || ext == ".dot") return ConvertWithWord(path, target, res) ? target : null;
                if (ext == ".xls" || ext == ".xlsb") return ConvertWithExcel(path, target, res) ? target : null;
                if (ext == ".ppt" || ext == ".ppam") return ConvertWithPowerPoint(path, target, res) ? target : null;
                if (ext == ".rtf") return ConvertWithWord(path, target, res) ? target : null;
            }
            catch (Exception ex)
            {
                res.AddLog("❌ [CHUYỂN ĐỔI] " + path + " : " + ex.Message);
            }
            return null;
        }

        static bool ConvertWithWord(string path, string target, CleanResult res)
        {
            Type t = Type.GetTypeFromProgID("Word.Application");
            if (t == null) { res.AddLog("⚠️ Máy chưa cài Microsoft Word — không chuyển đổi được .doc."); return false; }
            dynamic word = null;
            try
            {
                word = Activator.CreateInstance(t);
                word.Visible = false;
                word.DisplayAlerts = 0;
                word.AutomationSecurity = 3; // msoAutomationSecurityForceDisable: KHÔNG kích hoạt macro khi mở
                dynamic doc = word.Documents.Open(path, false, true, false); // ReadOnly=true: chỉ đọc rồi SaveAs ra bản sạch
                doc.SaveAs2(target, 16); // wdFormatXMLDocument
                doc.Close(false);
                return true;
            }
            finally { try { word.Quit(); } catch { } }
        }

        static bool ConvertWithExcel(string path, string target, CleanResult res)
        {
            Type t = Type.GetTypeFromProgID("Excel.Application");
            if (t == null) { res.AddLog("⚠️ Máy chưa cài Microsoft Excel — không chuyển đổi được .xls."); return false; }
            dynamic app = null;
            try
            {
                app = Activator.CreateInstance(t);
                app.Visible = false;
                app.DisplayAlerts = false;
                app.AutomationSecurity = 3; // KHÔNG kích hoạt macro khi mở
                dynamic wb = app.Workbooks.Open(path, 0, true); // ReadOnly=true
                wb.SaveAs(target, 51); // xlOpenXMLWorkbook
                wb.Close(false);
                return true;
            }
            finally { try { app.Quit(); } catch { } }
        }

        static bool ConvertWithPowerPoint(string path, string target, CleanResult res)
        {
            Type t = Type.GetTypeFromProgID("PowerPoint.Application");
            if (t == null) { res.AddLog("⚠️ Máy chưa cài Microsoft PowerPoint — không chuyển đổi được .ppt."); return false; }
            dynamic app = null;
            try
            {
                app = Activator.CreateInstance(t);
                app.AutomationSecurity = 3; // KHÔNG kích hoạt macro khi mở
                try { app.Visible = false; } catch { } // PowerPoint một số bản không cho ẩn
                app.DisplayAlerts = 2; // ppAlertsNone
                dynamic pres = app.Presentations.Open(path, true, false, false); // ReadOnly=true
                pres.SaveAs(target, 24); // ppSaveAsOpenXMLPresentation
                pres.Close();
                return true;
            }
            finally { try { app.Quit(); } catch { } }
        }

        // ===== xử lý 1 file legacy: chuyển đổi (ưu tiên) hoặc cách ly. Trả về hành động đã làm =====
        public static string HandleLegacyFile(string f, CleanResult res, bool fix, bool quarantineEvenIfClean)
        {
            if (!fix) return "Chỉ quét";
            FileVerdict v = Inspect(f);
            if (!v.Infected && !quarantineEvenIfClean) { Interlocked.Increment(ref res.Skipped); return "Sạch"; }
            string reason = v.Infected ? "nhiem-" + v.Danger : "nang-cap-dinh-dang";
            string q = Quarantine.Store(f, reason);
            string converted = TryConvertLegacy(f, res);
            if (converted != null)
            {
                try { File.Delete(f); } catch { }
                Interlocked.Increment(ref res.Converted);
                res.AddLog("🔁 [CHUYỂN ĐỔI] " + Path.GetFileName(f) + " → " + Path.GetFileName(converted) + " (bản gốc còn ở vùng cách ly)");
                return "Đã chuyển đổi sang định dạng mới (backup: " + Path.GetFileName(q) + ")";
            }
            try { File.Delete(f); } catch { }
            Interlocked.Increment(ref res.Quarantined);
            res.AddLog("📦 [CÁCH LY] " + f + (v.Infected ? " (nhiễm VBA)" : " (nâng cấp không thành công)") + " → " + q);
            return "Đã cách ly (backup: " + Path.GetFileName(q) + ")";
        }

        // ================= QUÉT SONG SONG + CÓ TIẾN ĐỘ + HỦY ĐƯỢC =================
        public static void ScanDirectory(string root, CleanResult res, Action<string> progress, CancellationToken ct,
            bool fix, bool upgradeCleanLegacy, HashSet<string> exts)
        {
            List<string> files = EnumerateTargets(root, exts).ToList();
            int total = files.Count;
            if (total == 0) { res.AddLog("ℹ️ Không tìm thấy file Word/Excel/PowerPoint nào trong " + root); return; }
            res.AddLog("🔎 Tìm thấy " + total + " file cần kiểm tra trong " + root);

            int done = 0;
            var legacyTodo = new ConcurrentQueue<string>();

            Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount), CancellationToken = ct },
                delegate(string f)
                {
                    ct.ThrowIfCancellationRequested();
                    FileVerdict v = Inspect(f);
                    res.Findings.Add(v);
                    Interlocked.Increment(ref res.Scanned);
                    int d = Interlocked.Increment(ref done);
                    if (progress != null && d % 25 == 0) progress("⏳ Đang quét " + d + "/" + total + " file...");

                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    bool isZipMacro = Array.IndexOf(MacroExt, ext) >= 0;
                    if (v.Danger == Danger.Suspicious)
                    {
                        // nghi vấn (điểm thấp): chỉ ghi nhận, KHÔNG tự xử lý để tránh làm hỏng file người dùng
                        v.Action = "Nghi vấn — bỏ qua, không tự xử lý";
                        res.AddLog("🟡 [NGHI VẤN] " + f + " — " + v.Label + " (" + v.Note + ") — không tự xử lý, bạn tự kiểm tra");
                        Interlocked.Increment(ref res.Skipped);
                    }
                    else if (isZipMacro)
                    {
                        if (v.Infected)
                        {
                            if (fix)
                            {
                                string q = Quarantine.Store(f, "nhiem-" + v.Danger);
                                if (SanitizeOpenXml(f, res))
                                {
                                    Interlocked.Increment(ref res.Cleaned);
                                    v.Action = "Đã dọn macro (backup: " + Path.GetFileName(q) + ")";
                                    res.AddLog("🧹 [DỌN] " + f + " — " + v.Label + " → đã bóc macro (backup: " + Path.GetFileName(q) + ")");
                                    // xác minh lại
                                    FileVerdict re = Inspect(f);
                                    if (re.Infected) res.AddLog("⚠️ [KIỂM LẠI] " + f + " vẫn còn dấu hiệu nhiễm, nên cách ly tay!");
                                }
                                else { Interlocked.Increment(ref res.Errors); v.Action = "LỖI khi dọn"; }
                            }
                            else { Interlocked.Increment(ref res.Skipped); v.Action = "Chỉ quét — phát hiện nhiễm"; res.AddLog("🚨 [PHÁT HIỆN] " + f + " — " + v.Label); }
                        }
                        else v.Action = "Sạch";
                    }
                    else if (IsLegacyExt(f) || ext == ".rtf")
                    {
                        if (v.Infected || (upgradeCleanLegacy && IsLegacyExt(f))) legacyTodo.Enqueue(f);
                        else { Interlocked.Increment(ref res.Skipped); v.Action = "Sạch"; }
                    }
                });

            // legacy: xử lý tuần tự vì COM Word/Excel không thích chạy song song
            string leg = null;
            while (legacyTodo.TryDequeue(out leg))
            {
                ct.ThrowIfCancellationRequested();
                string outcome = HandleLegacyFile(leg, res, fix, upgradeCleanLegacy);
                foreach (var fv in res.Findings) if (fv.Path == leg) { fv.Action = outcome; break; }
                if (progress != null) progress("🔁 Đang chuyển đổi file đời cũ... (" + res.Converted + " file xong)");
            }
        }

        // ================= DIỆT GỐC =================
        public static string[] OfficeRootDirs()
        {
            var list = new List<string>();
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string ad = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            foreach (string baseDir in new[] { pf, pf86 })
            {
                list.Add(Path.Combine(baseDir, "Microsoft Office\\root\\Office16\\XLSTART"));
                list.Add(Path.Combine(baseDir, "Microsoft Office\\root\\Office16\\STARTUP"));
                list.Add(Path.Combine(baseDir, "Microsoft Office\\Office16\\XLSTART"));
                list.Add(Path.Combine(baseDir, "Microsoft Office\\Office16\\STARTUP"));
                list.Add(Path.Combine(baseDir, "Microsoft Office\\Office15\\XLSTART"));
            }
            list.Add(Path.Combine(ad, "Microsoft\\Excel\\XLSTART"));
            list.Add(Path.Combine(ad, "Microsoft\\Word\\STARTUP"));
            list.Add(Path.Combine(ad, "Microsoft\\Templates"));
            return list.Where(Directory.Exists).Distinct().ToArray();
        }

        public static void CleanOfficeRoots(CleanResult res)
        {
            int items = 0;
            foreach (string dir in OfficeRootDirs())
            {
                string[] files = null;
                try { files = Directory.GetFiles(dir); } catch { continue; }
                foreach (string f in files)
                {
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    bool isZipMacro = Array.IndexOf(MacroExt, ext) >= 0;
                    bool isLegacy = Array.IndexOf(LegacyExt, ext) >= 0 || ext == ".xla";
                    if (!isZipMacro && !isLegacy) continue;
                    if (f.EndsWith(".BAK", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".qtn", StringComparison.OrdinalIgnoreCase)) continue;

                    FileVerdict v = Inspect(f);
                    if (!v.Infected && f.IndexOf("Normal.dot", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        // Normal.dotm sạch vẫn có VBA hợp lệ — chỉ dọn khi có dấu hiệu nguy hiểm
                        if (!(f.IndexOf("Normal", StringComparison.OrdinalIgnoreCase) >= 0 && (v.Danger == Danger.Shell || v.Danger == Danger.AutoExec)))
                            continue;
                    }

                    string q = Quarantine.Store(f, "goc-" + (v.Infected ? v.Danger.ToString() : "theo-ten"));
                    if (isZipMacro && SanitizeOpenXml(f, res))
                    {
                        res.AddLog("🎯 [GỐC] Đã bóc macro khỏi " + f + " " + v.Label);
                    }
                    else
                    {
                        try { File.Delete(f); res.AddLog("🎯 [GỐC] Đã cách ly " + f + " " + v.Label); }
                        catch (Exception ex) { res.AddLog("❌ [LỖI] Không xử lý được " + f + " : " + ex.Message + " (đang mở bởi Office?)"); continue; }
                    }
                    items++;
                }
            }
            res.AddLog(items > 0
                ? "🎯 Diệt gốc xong: xử lý " + items + " mục trong Templates/XLSTART/STARTUP (đều có backup)."
                : "✅ Diệt gốc xong: vùng khởi động Word/Excel sạch, không có gì đáng ngờ.");
        }

        // ================= REGISTRY =================
        public static void CleanRegistry(CleanResult res)
        {
            Directory.CreateDirectory(Quarantine.Dir);
            string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            int items = 0;
            string[] keyPaths = {
                "Software\\Microsoft\\Office\\16.0\\Excel\\Options",
                "Software\\Microsoft\\Office\\15.0\\Excel\\Options",
                "Software\\Microsoft\\Office\\14.0\\Excel\\Options"
            };
            foreach (string keyPath in keyPaths)
            {
                try
                {
                    using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(keyPath, true))
                    {
                        if (k == null) continue;
                        object alt = k.GetValue("AltStartup");
                        if (alt != null && alt.ToString().Length > 0)
                        {
                            string bak = Path.Combine(Quarantine.Dir, "REG_AltStartup_" + stamp + ".BAK.txt");
                            File.WriteAllText(bak, "AltStartup=" + alt, Encoding.UTF8);
                            k.DeleteValue("AltStartup", false);
                            res.AddLog("🔧 [REGISTRY] Đã xóa AltStartup trỏ tới: " + alt);
                            items++;
                        }
                        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).ToLowerInvariant();
                        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).ToLowerInvariant();
                        foreach (string name in k.GetValueNames())
                        {
                            if (!Regex.IsMatch(name, "^OPEN\\d*$")) continue;
                            object val = k.GetValue(name);
                            if (val == null) continue;
                            string s = val.ToString();
                            if (s.Length == 0) continue;
                            string low = s.ToLowerInvariant();
                            if (low.Contains(pf) || low.Contains(pf86)) continue;
                            string bak = Path.Combine(Quarantine.Dir, "REG_" + name + "_" + stamp + ".BAK.txt");
                            File.WriteAllText(bak, name + "=" + s, Encoding.UTF8);
                            k.DeleteValue(name, false);
                            res.AddLog("🔧 [REGISTRY] Add-in lạ (" + name + "): " + s + " → đã xóa (backup: " + Path.GetFileName(bak) + ")");
                            items++;
                        }
                    }
                }
                catch (Exception ex) { res.AddLog("❌ [LỖI] Registry " + keyPath + " : " + ex.Message); }
            }
            res.AddLog(items > 0 ? "🔧 Registry xong: đã gỡ " + items + " khóa đáng ngờ." : "✅ Registry xong: không thấy khóa AltStartup/add-in lạ nào.");
        }

        // ================= GIA CỐ (bật/tắt) =================
        public static bool IsHardened()
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey("Software\\Policies\\Microsoft\\Office\\16.0\\word\\security"))
                {
                    if (k == null) return false;
                    object v = k.GetValue("blockcontentexecutionfrominternet");
                    return v is int && (int)v == 1;
                }
            }
            catch { return false; }
        }

        public static void HardenPolicy(CleanResult res, bool enable)
        {
            string[] apps = { "word", "excel", "powerpoint" };
            foreach (string app in apps)
            {
                try
                {
                    using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey("Software\\Policies\\Microsoft\\Office\\16.0\\" + app + "\\security"))
                        k.SetValue("blockcontentexecutionfrominternet", enable ? 1 : 0, Microsoft.Win32.RegistryValueKind.DWord);
                }
                catch (Exception ex) { res.AddLog("❌ [LỖI] Policy " + app + ": " + ex.Message); }
            }
            res.AddLog(enable
                ? "🛡️ [GIA CỐ] ĐÃ BẬT: Macro tải từ Internet bị chặn tuyệt đối trên Word, Excel, PowerPoint!"
                : "🛡️ [GIA CỐ] Đã TẮT chặn macro từ Internet (trở về mặc định).");

            if (!enable) return;

            // ===== Bật ASR rules của Defender (chặn Office gọi tiến trình con, sinh nội dung thực thi, gọi Win32 từ macro) =====
            string[] asrIds = {
                "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",  // Block Office creating child processes
                "3B576869-A4EC-4529-8536-B70A77697206",  // Block Office creating executable content
                "92E97FA1-2EDF-4476-BCB6-9B0F16CF0E5C"   // Block Win32 API calls from Office macro
            };
            try
            {
                foreach (string id in asrIds)
                {
                    var psi = new ProcessStartInfo("powershell.exe",
                        "-NoProfile -Command \"try { $p = Get-MpPreference; if ($p.AttackSurfaceReductionRules_Ids -notcontains '" + id + "') { Add-MpPreference -AttackSurfaceReductionRules_Ids '" + id + "' -AttackSurfaceReductionRules_Actions Enabled; Write-Output OK } else { Write-Output EXISTS } } catch { Write-Output FAIL }\"")
                    { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true };
                    using (var pr = Process.Start(psi))
                    {
                        string outp = pr.StandardOutput.ReadToEnd().Trim();
                        res.AddLog(outp == "FAIL"
                            ? "⚠️ [ASR] Không bật được rule " + id + " (Defender có thể bị tắt hoặc máy dùng AV khác)"
                            : "🛡️ [ASR] Rule " + id.Substring(0, 8) + "…: " + (outp == "OK" ? "đã bật" : "đã có sẵn"));
                    }
                }
            }
            catch (Exception ex) { res.AddLog("⚠️ [ASR] Không chạy được PowerShell: " + ex.Message); }

            // ===== Kiểm toán Trusted Locations & Trusted Publishers =====
            AuditTrustCenter(res);
        }

        static void AuditTrustCenter(CleanResult res)
        {
            string[] vers = { "16.0", "15.0" };
            foreach (string ver in vers)
            foreach (string app in new[] { "word", "excel", "powerpoint" })
            {
                try
                {
                    using (var root = Microsoft.Win32.Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Office\\" + ver + "\\" + app + "\\TrustCenter\\Trusted Locations"))
                    {
                        if (root == null) continue;
                        foreach (string locName in root.GetSubKeyNames())
                        {
                            using (var loc = root.OpenSubKey(locName))
                            {
                                string p = (loc.GetValue("Path") ?? "").ToString();
                                if (p.Length == 0) continue;
                                string low = p.ToLowerInvariant();
                                bool ok = low.Contains("program files") || low.Contains("\\templates\\") || low.StartsWith("%appdata%") || low.Contains("appdata\\roaming\\microsoft");
                                if (!ok)
                                    res.AddLog("🚨 [TRUST CENTER] Vị trí tin cậy LẠ của " + app + ": " + p + " — virus có thể đang lợi dụng! Nên xóa trong Word → Options → Trust Center.");
                            }
                        }
                    }
                    using (var tp = Microsoft.Win32.Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Office\\" + ver + "\\" + app + "\\Security\\Trusted Publishers"))
                    {
                        if (tp != null && tp.GetValueNames().Length > 0)
                            res.AddLog("ℹ️ [TRUST CENTER] " + app + " có " + tp.GetValueNames().Length + " nhà phát hành macro được tin cậy (xem lại: File → Options → Trust Center → Trusted Publishers).");
                    }
                }
                catch { }
            }
        }

        // ================= RAM =================
        public static readonly string[] DangerousChildren = { "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "bitsadmin", "certutil" };

        public class ProcInfo
        {
            public string Name; public int Pid; public int ParentPid; public string ParentName;
            public string ExePath; public string CommandLine;
        }

        public static List<ProcInfo> FindOfficeChildren()
        {
            var found = new List<ProcInfo>();
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process"))
                {
                    var all = searcher.Get().Cast<ManagementObject>().ToList();
                    var byPid = new Dictionary<int, ManagementObject>();
                    foreach (var mo in all) { try { byPid[Convert.ToInt32(mo["ProcessId"])] = mo; } catch { } }
                    foreach (var mo in all)
                    {
                        try
                        {
                            string name = ((mo["Name"] ?? "").ToString()).ToLowerInvariant();
                            string baseName = Path.GetFileNameWithoutExtension(name);
                            if (Array.IndexOf(DangerousChildren, baseName) < 0) continue;
                            int parent;
                            if (!Int32.TryParse((mo["ParentProcessId"] ?? "").ToString(), out parent)) continue;
                            ManagementObject p;
                            if (!byPid.TryGetValue(parent, out p)) continue;
                            string pn = ((p["Name"] ?? "").ToString()).ToLowerInvariant();
                            if (pn.Contains("winword") || pn.Contains("excel") || pn.Contains("powerpnt") || pn.Contains("msaccess"))
                            {
                                found.Add(new ProcInfo
                                {
                                    Name = name,
                                    Pid = Convert.ToInt32(mo["ProcessId"]),
                                    ParentPid = parent,
                                    ParentName = pn,
                                    ExePath = (mo["ExecutablePath"] ?? "").ToString(),
                                    CommandLine = (mo["CommandLine"] ?? "").ToString()
                                });
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return found;
        }

        public static int KillAll(List<ProcInfo> infos)
        {
            int killed = 0;
            foreach (var info in infos)
            {
                try
                {
                    var p = Process.GetProcessById(info.Pid);
                    p.Kill(); p.WaitForExit(3000); killed++;
                }
                catch { }
            }
            return killed;
        }    }
}
