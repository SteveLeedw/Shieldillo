// 조치: 발견한 문제를 실제로 해결하는 부분.
//
// 검사는 읽기만 하지만, 사용자가 '조치'를 누르면 항목 종류에 맞는 일을 합니다.
//   파일              → 격리함으로 옮김(복원 가능)
//   자동 실행 항목     → 끔(작업 관리자의 '시작 앱'과 같은 방식, 다시 켤 수 있음). 위험 판정이면 대상 파일도 격리
//   실행 중인 프로그램 → 끝낸 뒤 파일을 격리
//   PC 설정·브라우저   → 이 프로그램이 대신 바꾸지 않고, 바꿀 화면을 열어 줌(직접 조치)
// 조치가 끝난 항목은 '해결'로 바뀌고, 위험·주의 개수와 종합 점수를 다시 계산합니다.
//
// 허용: 사용자가 "아는 항목"이라고 정한 것은 허용 목록에 넣어 다음 검사부터 문제로 세지 않습니다.
// 파일은 내용(SHA-256)으로 기억하므로, 같은 이름이라도 내용이 바뀌면 다시 표시됩니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.Engine
{
    public enum RemedyKind
    {
        Manual = 0,                 // 직접 조치(화면을 열어 줌)
        Quarantine = 1,             // 파일 격리
        DisableAutorun = 2,         // 자동 실행 끄기
        DisableAndQuarantine = 3,   // 자동 실행을 끄고 대상 파일 격리
        KillAndQuarantine = 4,      // 프로그램을 끝내고 파일 격리
        OpenSettings = 5,           // 설정 화면 열기(직접 변경)
        FixSetting = 6              // PC 설정을 이 프로그램이 고침(되돌릴 수 있음)
    }

    public class AllowEntry
    {
        public string Key;
        public string Label;
        public DateTime When;
    }

    /// <summary>사용자가 허용한 항목 목록. 한 줄에 "키 | 날짜 | 이름"으로 저장합니다.</summary>
    public class AllowList
    {
        readonly string path;
        readonly Dictionary<string, AllowEntry> items = new Dictionary<string, AllowEntry>(StringComparer.Ordinal);

        public AllowList(string dataDir)
        {
            path = Path.Combine(dataDir, "allowed.txt");
            Load();
        }

        public string FilePath { get { return path; } }
        public int Count { get { return items.Count; } }

        void Load()
        {
            items.Clear();
            if (!File.Exists(path)) return;
            foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                string[] p = line.Split('\t');
                if (p.Length < 1 || p[0].Length == 0) continue;
                AllowEntry e = new AllowEntry();
                e.Key = p[0];
                DateTime when;
                e.When = p.Length > 1 && DateTime.TryParse(p[1], out when) ? when : DateTime.MinValue;
                e.Label = p.Length > 2 ? p[2] : "";
                items[e.Key] = e;
            }
        }

        void Save()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("# Shieldillo 허용 목록. 여기 있는 항목은 검사에서 문제로 세지 않습니다. 한 줄: 키<TAB>허용한 때<TAB>이름\r\n"));
            foreach (AllowEntry e in List())
                sb.Append(e.Key).Append('\t').Append(e.When.ToString("yyyy-MM-dd HH:mm")).Append('\t').Append(Clean(e.Label)).Append("\r\n");
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        static string Clean(string s) { return (s ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' '); }

        public bool Contains(string key) { return !string.IsNullOrEmpty(key) && items.ContainsKey(key); }

        public void Add(string key, string label)
        {
            if (string.IsNullOrEmpty(key)) throw new ArgumentException(I18n.T("허용할 항목의 키가 없습니다."));
            AllowEntry e = new AllowEntry();
            e.Key = key; e.Label = Clean(label); e.When = DateTime.Now;
            items[key] = e;
            Save();
        }

        public bool Remove(string key)
        {
            if (!items.Remove(key)) return false;
            Save();
            return true;
        }

        public List<AllowEntry> List()
        {
            List<AllowEntry> list = new List<AllowEntry>(items.Values);
            list.Sort(delegate(AllowEntry a, AllowEntry b) { int c = b.When.CompareTo(a.When); return c != 0 ? c : string.CompareOrdinal(a.Key, b.Key); });
            return list;
        }
    }

    public static class Remedy
    {
        /// <summary>
        /// 항목을 가리키는 고정된 이름. 검사를 다시 해도 같은 항목이면 같은 값이 나옵니다.
        /// 파일은 내용(SHA-256)을 쓰므로 내용이 바뀌면 다른 항목이 됩니다.
        /// </summary>
        public static string KeyOf(ThreatItem t)
        {
            if (t.Setting != null) return "setting|" + t.Setting.Id;
            if (t.Autorun != null)
                return "autorun|" + t.Autorun.Id + "|" + (t.Autorun.File != null && t.Autorun.File.Sha256 != null ? t.Autorun.File.Sha256 : "");
            if (t.File != null)
                return t.File.Sha256 != null ? "file|" + t.File.Sha256 : "path|" + (t.File.Path ?? "").ToLowerInvariant();
            if (t.Extension != null) return "ext|" + t.Extension.Browser + "|" + t.Extension.Id;
            // 제목은 화면 언어와 개수에 따라 달라지므로("…사이트 9개" / "…: 9"), 언어와 개수를 뺀 모양으로 키를 만듭니다.
            if (t.Finding != null) return "browser|" + t.Finding.Browser + "|" + (t.Finding.Profile ?? "") + "|" + NeutralTitle(t.Finding.Title);
            if (t.Proc != null) return "proc|" + (t.Proc.Path ?? "").ToLowerInvariant() + "|" + t.Proc.Name;
            return "other|" + I18n.Canon(t.Category) + "|" + I18n.Canon(t.Title);
        }

        /// <summary>제목에서 화면 언어와 개수를 걷어 낸 모양. 같은 종류의 항목은 언어나 개수가 달라도 같은 글이 됩니다.</summary>
        public static string NeutralTitle(string title)
        {
            string canon = I18n.Canon(title ?? "");
            return System.Text.RegularExpressions.Regex.Replace(canon, "[0-9]+\uAC1C?", "").Trim();
        }

        public static RemedyKind KindOf(ThreatItem t)
        {
            if (t.Setting != null) return SettingFix.CanFix(t.Setting) ? RemedyKind.FixSetting : RemedyKind.OpenSettings;
            if (t.Autorun != null)
            {
                if (t.Autorun.CanToggle) return t.Verdict == Verdict.Danger && t.File != null ? RemedyKind.DisableAndQuarantine : RemedyKind.DisableAutorun;
                return t.Verdict == Verdict.Danger && t.File != null ? RemedyKind.Quarantine : RemedyKind.Manual;
            }
            if (t.Proc != null) return t.File != null ? RemedyKind.KillAndQuarantine : RemedyKind.Manual;
            if (t.File != null) return RemedyKind.Quarantine;
            return RemedyKind.Manual;
        }

        /// <summary>쓰는 사람 눈으로 본 조치 방식 셋: 이 프로그램이 대신 하는 것, 직접 바꿔야 하는 것, 바꿀 것 없이 확인만 하는 것(기록).</summary>
        public enum Way { Auto = 0, Manual = 1, Review = 2 }

        public static Way WayOf(ThreatItem t)
        {
            // 이벤트 기록 항목(백신 탐지 기록, 로그온 실패 …)은 바꿀 설정이 없습니다. 읽고 확인하는 항목입니다.
            if (t.Setting != null && (t.Setting.Id ?? "").StartsWith("evt-", StringComparison.Ordinal)) return Way.Review;
            return IsAutomatic(KindOf(t)) ? Way.Auto : Way.Manual;
        }

        /// <summary>
        /// 기록 항목을 '확인했음'으로 넘길 때 허용 목록에 넣는 키. 항목과 그때의 내용(탐지 이름·횟수·날짜)을 함께 담으므로,
        /// 내용이 달라지면(새 기록이 생기면) 키가 달라져 항목이 다시 나타납니다.
        /// </summary>
        public static string SeenKey(ThreatItem t)
        {
            string text = I18n.Canon(t.Detail ?? "");
            uint h = 2166136261;
            foreach (char c in text) { h ^= c; h *= 16777619; }
            return "seen|" + (t.Setting != null ? t.Setting.Id : KeyOf(t)) + "|" + h.ToString("x8");
        }

        // ── 조치를 되돌렸을 때: 지난 검사 결과에서 '해결'로 표시했던 항목을 다시 남은 항목으로 돌립니다 ──
        // ('조치·복구'에서 되돌린 것이 '점검' 화면에 바로 보이게 하려는 것. 돌린 항목 수를 돌려줍니다.)

        static void Reopen(ThreatItem t) { t.Resolved = false; t.Resolution = null; }

        /// <summary>격리했던 파일을 원래 자리로 되돌렸을 때.</summary>
        public static int ReopenFile(AuditResult a, string path)
        {
            int n = 0;
            if (a == null || string.IsNullOrEmpty(path)) return 0;
            foreach (ThreatItem t in a.Threats)
                if (t.Resolved && t.File != null && string.Equals(t.File.Path, path, StringComparison.OrdinalIgnoreCase)) { Reopen(t); n++; }
            return n;
        }

        /// <summary>껐던 자동 실행을 다시 켰을 때.</summary>
        public static int ReopenAutorun(AuditResult a, string hive, string key, string value)
        {
            int n = 0;
            if (a == null) return 0;
            foreach (ThreatItem t in a.Threats)
                if (t.Resolved && t.Autorun != null && t.Autorun.CanToggle && t.Autorun.ToggleHive == hive && t.Autorun.ToggleKey == key && t.Autorun.ToggleValue == value)
                { t.Autorun.Enabled = true; Reopen(t); n++; }
            return n;
        }

        /// <summary>고쳤던 PC 설정을 되돌렸을 때. now는 되돌린 뒤 다시 읽은 상태이며, 여전히 양호하면(되돌리기가 먹지 않았으면) 해결 표시를 그대로 둡니다.</summary>
        public static int ReopenSetting(AuditResult a, HardeningItem now)
        {
            int n = 0;
            if (a == null || now == null || (now.Status != CheckStatus.Bad && now.Status != CheckStatus.Caution)) return 0;
            foreach (ThreatItem t in a.Threats)
                if (t.Resolved && t.Setting != null && t.Setting.Id == now.Id)
                {
                    t.Setting = now; t.Title = now.Title; t.Detail = now.Detail; t.Advice = now.Advice;
                    t.Verdict = now.Status == CheckStatus.Bad ? Verdict.Danger : Verdict.Caution;
                    Reopen(t); n++;
                }
            return n;
        }

        /// <summary>허용(문제 아님·확인했음)을 취소했을 때: 허용으로 빼 두었던 항목이 목록으로 돌아옵니다.</summary>
        public static int ReopenAllowed(AuditResult a, string key)
        {
            int n = 0;
            if (a == null || string.IsNullOrEmpty(key)) return 0;
            for (int i = a.Allowed.Count - 1; i >= 0; i--)
            {
                ThreatItem t = a.Allowed[i];
                if (t.Key != key && KeyOf(t) != key && !(WayOf(t) == Way.Review && SeenKey(t) == key)) continue;
                a.Allowed.RemoveAt(i);
                a.Threats.Add(t);
                n++;
            }
            return n;
        }

        /// <summary>목록의 줄에 적는 짧은 표시: "자동 · 격리", "직접 바꾸기", "확인만".</summary>
        public static string RowLabel(ThreatItem t)
        {
            switch (WayOf(t))
            {
                case Way.Review: return I18n.T("확인만");
                case Way.Manual: return I18n.T("직접 바꾸기");
            }
            switch (KindOf(t))
            {
                case RemedyKind.Quarantine: return I18n.T("자동 · 격리");
                case RemedyKind.DisableAutorun: return I18n.T("자동 · 끄기");
                case RemedyKind.DisableAndQuarantine: return I18n.T("자동 · 끄고 격리");
                case RemedyKind.KillAndQuarantine: return I18n.T("자동 · 끝내고 격리");
                default: return I18n.T("자동 · 설정 고치기");
            }
        }

        /// <summary>해결하지 않은 항목을 조치 방식별로 셉니다: [자동, 직접, 확인만].</summary>
        public static int[] CountWays(IEnumerable<ThreatItem> items)
        {
            int[] n = new int[3];
            if (items != null) foreach (ThreatItem t in items) if (!t.Resolved) n[(int)WayOf(t)]++;
            return n;
        }

        /// <summary>검사 결과 아래에 적는 한 줄: 무엇을 얼마나 할 수 있는지.</summary>
        public static string WaySummary(int[] n)
        {
            if (n[0] + n[1] + n[2] == 0) return I18n.T("남은 항목이 없습니다.");
            return string.Format(I18n.T("자동 조치 {0} · 직접 바꾸기 {1} · 확인만 {2}"), n[0], n[1], n[2]);
        }

        /// <summary>이 프로그램이 바로 처리할 수 있는 조치인지(아니면 화면을 열어 직접 하게 함).</summary>
        public static bool IsAutomatic(RemedyKind k) { return k != RemedyKind.Manual && k != RemedyKind.OpenSettings; }

        public static string Describe(RemedyKind k)
        {
            switch (k)
            {
                case RemedyKind.Quarantine: return I18n.T("격리");
                case RemedyKind.DisableAutorun: return I18n.T("자동 실행 끄기");
                case RemedyKind.DisableAndQuarantine: return I18n.T("자동 실행 끄고 격리");
                case RemedyKind.KillAndQuarantine: return I18n.T("끝내고 격리");
                case RemedyKind.OpenSettings: return I18n.T("직접 변경(설정 화면)");
                case RemedyKind.FixSetting: return I18n.T("설정 고치기");
                default: return I18n.T("직접 조치(안내 참고)");
            }
        }

        /// <summary>조치하면 쓰는 사람에게 무엇이 달라지는지 한 줄(확인 창에 씀).</summary>
        public static string Effect(ThreatItem t)
        {
            switch (KindOf(t))
            {
                case RemedyKind.Quarantine: return I18n.T("달라지는 것: 이 파일이 원래 자리에서 사라집니다. 이 파일로 실행하던 프로그램은 실행되지 않습니다.");
                case RemedyKind.DisableAutorun: return I18n.T("달라지는 것: Windows를 켤 때 자동으로 시작되지 않습니다. 직접 실행하는 것은 그대로 됩니다.");
                case RemedyKind.DisableAndQuarantine: return I18n.T("달라지는 것: 자동으로 시작되지 않고, 대상 파일이 원래 자리에서 사라져 실행되지 않습니다.");
                case RemedyKind.KillAndQuarantine: return I18n.T("달라지는 것: 실행 중인 이 프로그램이 바로 꺼지고(저장하지 않은 작업은 사라짐), 파일이 사라져 다시 실행되지 않습니다.");
                case RemedyKind.FixSetting: return t.Setting == null ? "" : SettingFix.Effect(t.Setting.Id);
                default: return "";
            }
        }

        /// <summary>쓰는 방식에 따라 그대로 두는 것이 맞을 수도 있는 항목인지. '위험 항목 모두 조치'에서는 빼고, 직접 체크했을 때만 조치합니다.</summary>
        public static bool IsUsageChoice(ThreatItem t)
        {
            return t != null && t.Setting != null && SettingFix.IsUsageChoice(t.Setting.Id);
        }

        /// <summary>
        /// 허용해도 되는 항목인지. 백신이 악성으로 진단했거나 차단 목록에 있는 파일은 허용하지 않습니다.
        /// </summary>
        public static bool CanAllow(ThreatItem t, out string why)
        {
            why = null;
            FileCheckResult f = t.File;
            if (f == null) return true;
            if (f.HashBlocked) { why = I18n.T("차단 목록(blocked-hashes.txt)에 있는 파일은 허용할 수 없습니다."); return false; }
            if (f.Defender == AvStatus.Detected || f.Amsi == AvStatus.Detected)
            {
                why = I18n.T("백신이 악성으로 진단한 파일은 허용할 수 없습니다. 오진이라고 판단되면 백신에서 예외로 지정하세요.");
                return false;
            }
            return true;
        }

        /// <summary>항목마다 키를 매기고, 허용 목록에 있는 것은 문제 목록에서 빼 '허용한 항목'으로 옮깁니다.</summary>
        public static void ApplyAllowList(AuditResult a, AllowList allow)
        {
            List<ThreatItem> keep = new List<ThreatItem>();
            foreach (ThreatItem t in a.Threats)
            {
                t.Key = KeyOf(t);
                string why;
                if (allow != null && allow.Contains(t.Key) && CanAllow(t, out why)) a.Allowed.Add(t);
                // 기록 항목을 '확인했음'으로 넘긴 경우: 그때와 내용이 같을 때만 뺍니다(새 기록이 생기면 다시 보임).
                else if (allow != null && WayOf(t) == Way.Review && allow.Contains(SeenKey(t))) a.Allowed.Add(t);
                else keep.Add(t);
            }
            a.Threats = keep;
        }

        /// <summary>
        /// 해결하지 않은 문제만으로 종합 점수를 다시 계산합니다. 100점에서 깎는 방식이고,
        /// 종류별로 깎는 한도가 있습니다(자동 실행 30, 브라우저 25, 파일·프로그램 40 — 그중 주의 판정은 16까지).
        /// </summary>
        public static void Rescore(AuditResult a)
        {
            a.Score = ScoreOf(a.Threats);
            a.Grade = HealthScore.Grade(a.Score);
        }

        public static int ScoreOf(IList<ThreatItem> threats)
        {
            int minus = 0, auto = 0, browser = 0, dangerFiles = 0, cautionFiles = 0;
            foreach (ThreatItem t in threats)
            {
                if (t.Resolved) continue;
                bool danger = t.Verdict == Verdict.Danger;
                if (t.Setting != null) minus += danger ? t.Setting.Weight : t.Setting.Weight / 2;
                else if (t.Autorun != null) auto += danger ? 15 : 3;
                else if (t.Extension != null) browser += danger ? 10 : 3;
                else if (t.Finding != null) browser += danger ? 8 : 3;
                else if (danger) dangerFiles += 20;
                else cautionFiles += 2;
            }
            // 주의 파일은 개수가 많아도 16점까지만 깎습니다. 그래야 위험 파일을 조치했을 때 점수가 오릅니다.
            minus += Math.Min(auto, 30) + Math.Min(browser, 25) + Math.Min(Math.Min(dangerFiles, 40) + Math.Min(cautionFiles, 16), 40);
            return minus >= 100 ? 0 : 100 - minus;
        }

        /// <summary>
        /// 항목 하나를 조치합니다. 성공하면 항목을 '해결'로 표시하고 true를 돌려줍니다.
        /// 직접 조치가 필요한 종류(설정·브라우저)는 여기서 처리하지 않고 false와 안내를 돌려줍니다.
        /// </summary>
        public static bool Apply(ThreatItem t, QuarantineStore store, out string message)
        {
            RemedyKind kind = KindOf(t);
            message = null;
            if (!IsAutomatic(kind)) { message = I18n.T("이 항목은 직접 조치해야 합니다."); return false; }
            if (kind == RemedyKind.FixSetting) { message = I18n.T("PC 설정은 여러 항목을 묶어 한 번에 조치합니다(FixRunner)."); return false; }
            try
            {
                List<string> did = new List<string>();
                if (kind == RemedyKind.KillAndQuarantine && t.Proc != null && t.Proc.Pids.Count > 0)
                {
                    string report;
                    int ended = Perf.Kill(t.Proc.Pids, out report);
                    if (ended < t.Proc.Pids.Count) { message = I18n.T("프로그램을 끝내지 못했습니다: ") + report.Trim(); return false; }
                    did.Add(I18n.T("끝냄"));
                    System.Threading.Thread.Sleep(300);     // 파일 잠금이 풀릴 시간
                }
                if (kind == RemedyKind.DisableAutorun || kind == RemedyKind.DisableAndQuarantine)
                {
                    Autoruns.SetEnabled(t.Autorun, false);
                    t.Autorun.Enabled = false;
                    did.Add(I18n.T("자동 실행 끔"));
                }
                if (kind == RemedyKind.Quarantine || kind == RemedyKind.DisableAndQuarantine || kind == RemedyKind.KillAndQuarantine)
                {
                    string why;
                    if (!Scanner.CanQuarantine(t.File, out why))
                    {
                        if (did.Count == 0) { message = why; return false; }
                        did.Add(I18n.T("파일은 그대로 둠(") + why + ")");
                    }
                    else if (!File.Exists(t.File.Path)) did.Add(I18n.T("파일은 이미 없음"));
                    else
                    {
                        store.Add(t.File.Path, QuarantineReason.Of(t.File, false), t.File.Sha256);
                        did.Add(I18n.T("격리함"));
                    }
                }
                t.Resolved = true;
                t.Resolution = string.Join(", ", did.ToArray());
                message = t.Resolution;
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                message = I18n.T("권한이 없습니다. '환경' 화면에서 관리자 권한으로 다시 실행한 뒤 시도하세요.");
                return false;
            }
            catch (Exception e)
            {
                message = e.Message;
                return false;
            }
        }

        /// <summary>
        /// 이전 버전의 자가 진단이 임시 폴더에 남긴 시험 파일 폴더를 찾습니다.
        /// 서명이 깨진 시험용 실행 파일 등이 들어 있어, 남아 있으면 검사에서 위험으로 잡힙니다.
        /// </summary>
        public static List<string> FindStaleTestFolders()
        {
            List<string> found = new List<string>();
            try
            {
                string temp = Path.GetTempPath();
                string old = Path.Combine(temp, "AnsimCheckTest");
                if (Directory.Exists(old)) found.Add(old);
                foreach (string pattern in new string[] { "Shieldillo-selftest-*", "Svalinn-selftest-*", "SecurityCheck-selftest-*" })
                    foreach (string d in Directory.GetDirectories(temp, pattern))
                    {
                        // 지금 돌고 있는 자가 진단의 폴더를 건드리지 않도록 한 시간 넘은 것만.
                        if (DateTime.Now - Directory.GetLastWriteTime(d) > TimeSpan.FromHours(1)) found.Add(d);
                    }
            }
            catch { }
            return found;
        }

        /// <summary>폴더를 통째로 지웁니다. 읽기 전용 파일도 속성을 풀고 지웁니다. 지운 파일 수를 돌려줍니다.</summary>
        public static int DeleteFolder(string dir)
        {
            int n = 0;
            foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
            {
                try { File.SetAttributes(f, FileAttributes.Normal); File.Delete(f); n++; } catch { }
            }
            try { Directory.Delete(dir, true); } catch { }
            return n;
        }
    }
}
