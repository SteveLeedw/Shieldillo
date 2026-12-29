// '의견 보내기' 파일의 내용을 만듭니다. 쓰는 사람이 불편했던 점을 적어 만든 사람에게 직접 보내는 글 파일입니다.
// 이 프로그램은 파일을 만들기만 하고 어디로도 보내지 않습니다.
// 담는 것: 프로그램 버전, Windows 종류, 화면 배율, 백신 이름, 검사 결과의 개수(종류별).
// 담지 않는 것: 파일 이름·경로, 사용자 이름, PC 이름, 찾은 번호, 검사에서 나온 항목의 제목.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class FeedbackInfo
    {
        public string Version = "", Built = "", Os = "", Language = "", Antivirus = "", Amsi = "";
        public bool Is64, Admin, GuardOn, ReadAuditOn;
        public int ScalePercent;
        public string ScreenSize = "";
        /// <summary>마지막 점검: 없으면 Score가 -1.</summary>
        public int Score = -1, Danger, Caution, FilesChecked;
        public string Mode = "";
        public double AuditSeconds;
        /// <summary>종류(파일, 자동 실행, PC 설정, 브라우저 …)별 [위험, 주의] 개수.</summary>
        public readonly SortedDictionary<string, int[]> ByCategory = new SortedDictionary<string, int[]>(StringComparer.Ordinal);
        /// <summary>취약·주의로 나온 PC 설정 항목의 이름표(예: rdp, fw). 값은 담지 않습니다.</summary>
        public readonly List<string> SettingIds = new List<string>();
        /// <summary>마지막 개인정보 검사: 없으면 PiiScanned가 -1.</summary>
        public int PiiScanned = -1, PiiFiles, PiiConfirmed;
        public double PiiSeconds;
        /// <summary>확장자별 개인정보 파일 수, 번호 종류별 파일 수.</summary>
        public readonly SortedDictionary<string, int> PiiByExt = new SortedDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public readonly SortedDictionary<string, int> PiiByKind = new SortedDictionary<string, int>(StringComparer.Ordinal);
        /// <summary>조치·복구 목록의 종류별 개수.</summary>
        public readonly SortedDictionary<string, int> Actions = new SortedDictionary<string, int>(StringComparer.Ordinal);
        public int PiiOkCount;
        /// <summary>예기치 않은 오류의 요약 줄(종류 @ 코드 자리 · 횟수). 오류 문구와 경로는 담지 않습니다.</summary>
        public readonly List<string> Crashes = new List<string>();
        public int CrashTotal;
        /// <summary>사용 기록 부분(UsageLog.Report가 만든 글). 기록을 꺼 두었으면 null.</summary>
        public string Usage;
    }

    public static class Feedback
    {
        public const string Mark = "----- ";

        public static string Build(FeedbackInfo f, DateTime now)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("Shieldillo 의견 보내기")).Append(" · ").Append(now.ToString("yyyy-MM-dd HH:mm")).Append("\r\n");
            sb.Append(I18n.T("이 파일을 프로그램을 건네준 사람에게 보내 주세요(메신저, 메일 아무거나). 프로그램이 대신 보내지는 않습니다.")).Append("\r\n");
            sb.Append(I18n.T("아래 '환경', '검사 결과', '사용 기록'에는 개수와 시간, 이 프로그램의 화면·버튼 이름만 들어 있습니다. 파일 이름, 폴더, 사용자 이름, PC 이름, 찾은 번호는 없습니다. 보내기 전에 직접 읽어 보셔도 됩니다.")).Append("\r\n\r\n");

            sb.Append(Mark).Append(I18n.T("1. 불편했거나 이상했던 점 (여기에 적어 주세요)")).Append("\r\n");
            sb.Append(I18n.T("어느 화면에서, 무엇을 눌렀을 때, 어떻게 됐는지 적어 주시면 고치기 쉽습니다.")).Append("\r\n\r\n\r\n\r\n");
            sb.Append(Mark).Append(I18n.T("2. 잘못 잡았다고 생각하는 것 (여기에 적어 주세요)")).Append("\r\n");
            sb.Append(I18n.T("예: \"게임 설정 파일을 개인정보 파일이라고 함\", \"늘 쓰는 프로그램을 주의로 표시함\". 파일 내용이나 번호는 적지 마세요.")).Append("\r\n\r\n\r\n\r\n");
            sb.Append(Mark).Append(I18n.T("3. 있었으면 하는 기능 (여기에 적어 주세요)")).Append("\r\n\r\n\r\n\r\n");

            sb.Append(Mark).Append(I18n.T("환경 (프로그램이 채움)")).Append("\r\n");
            sb.Append("Shieldillo ").Append(f.Version).Append(string.IsNullOrEmpty(f.Built) ? "" : " (" + f.Built + ")").Append("\r\n");
            sb.Append("Windows: ").Append(f.Os).Append(f.Is64 ? " · 64-bit" : " · 32-bit").Append("\r\n");
            // 한 줄을 통째로 한 문구로 둡니다(짧은 조각으로 나누면 다른 기록의 번역과 섞임).
            sb.Append(string.Format(I18n.T("화면 {0} · 배율 {1}% · 언어 {2}"), f.ScreenSize, f.ScalePercent, f.Language)).Append("\r\n");
            sb.Append(string.Format(I18n.T("권한 {0} · 백신 {1} · AMSI {2}"), f.Admin ? I18n.T("관리자") : I18n.T("일반 사용자"), string.IsNullOrEmpty(f.Antivirus) ? "-" : f.Antivirus, string.IsNullOrEmpty(f.Amsi) ? "-" : f.Amsi)).Append("\r\n");
            sb.Append(string.Format(I18n.T("실시간 감시 {0} · 파일 읽기 감사 {1}"), f.GuardOn ? I18n.T("켜짐") : I18n.T("꺼짐"), f.ReadAuditOn ? I18n.T("켜짐") : I18n.T("꺼짐"))).Append("\r\n\r\n");

            sb.Append(Mark).Append(I18n.T("검사 결과 (프로그램이 채움, 개수만)")).Append("\r\n");
            if (f.Score < 0) sb.Append(I18n.T("이번에 프로그램을 켠 뒤로 점검을 하지 않았습니다.")).Append("\r\n");
            else
            {
                sb.Append(string.Format(I18n.T("점검({0}): 종합 {1}점 · 위험 {2} · 주의 {3} · 검사한 파일 {4} · {5}초"), f.Mode, f.Score, f.Danger, f.Caution, f.FilesChecked, f.AuditSeconds.ToString("0"))).Append("\r\n");
                foreach (KeyValuePair<string, int[]> kv in f.ByCategory)
                    sb.Append("  · ").Append(string.Format(I18n.T("{0}: 위험 {1} · 주의 {2}"), kv.Key, kv.Value[0], kv.Value[1])).Append("\r\n");
                if (f.SettingIds.Count > 0) sb.Append(I18n.T("  · 고쳐야 한다고 나온 PC 설정: ")).Append(string.Join(", ", f.SettingIds.ToArray())).Append("\r\n");
            }
            if (f.PiiScanned < 0) sb.Append(I18n.T("이번에 프로그램을 켠 뒤로 개인정보 검사를 하지 않았습니다.")).Append("\r\n");
            else
            {
                sb.Append(string.Format(I18n.T("개인정보 검사: 확인한 문서 {0} · 개인정보 파일 {1} · '개인정보 아님'으로 뺀 것 {2} · {3}초"), f.PiiScanned, f.PiiFiles, f.PiiConfirmed, f.PiiSeconds.ToString("0"))).Append("\r\n");
                if (f.PiiByExt.Count > 0)
                {
                    sb.Append(I18n.T("  · 확장자별: "));
                    bool first = true;
                    foreach (KeyValuePair<string, int> kv in f.PiiByExt) { sb.Append(first ? "" : ", ").Append(kv.Key.Length == 0 ? "-" : kv.Key).Append(' ').Append(kv.Value); first = false; }
                    sb.Append("\r\n");
                }
                if (f.PiiByKind.Count > 0)
                {
                    sb.Append(I18n.T("  · 번호 종류별(파일 수): "));
                    bool first = true;
                    foreach (KeyValuePair<string, int> kv in f.PiiByKind) { sb.Append(first ? "" : ", ").Append(kv.Key).Append(' ').Append(kv.Value); first = false; }
                    sb.Append("\r\n");
                }
            }
            sb.Append(I18n.T("조치·복구 목록: "));
            if (f.Actions.Count == 0) sb.Append(I18n.T("없음"));
            else
            {
                bool first = true;
                foreach (KeyValuePair<string, int> kv in f.Actions) { sb.Append(first ? "" : ", ").Append(kv.Key).Append(' ').Append(kv.Value); first = false; }
            }
            sb.Append("\r\n");
            if (f.CrashTotal == 0) sb.Append(I18n.T("예기치 않은 오류: 기록 없음")).Append("\r\n");
            else
            {
                sb.Append(string.Format(I18n.T("예기치 않은 오류: {0}번 (오류의 종류와 프로그램 코드의 자리만 적습니다)"), f.CrashTotal)).Append("\r\n");
                foreach (string line in f.Crashes) sb.Append("  · ").Append(line).Append("\r\n");
            }

            // 사용 기록: 어느 화면과 버튼을 썼는지, 검사에 걸린 시간과 개수. 만든 사람이 여러 사람의 기록을 모아 고칠 곳을 찾는 데 씁니다.
            sb.Append("\r\n").Append(Mark).Append(I18n.T("사용 기록 (프로그램이 채움 · 이 PC에만 있던 기록 · 화면과 버튼 이름, 개수, 시간만)")).Append("\r\n");
            if (f.Usage == null) sb.Append(I18n.T("사용 기록: 꺼 둠('환경' 화면의 '사용 기록 남기기')")).Append("\r\n");
            else sb.Append(f.Usage);
            return sb.ToString();
        }

        /// <summary>의견 페이지의 글 칸에 붙여 넣을 수 있는 길이(글자 수). Google 설문지의 장문 칸에서 20,000자는 들어가고 35,000자는 "응답이 너무 큽니다"로 막히는 것을 확인했습니다.</summary>
        public const int PasteLimit = 20000;

        /// <summary>
        /// 붙여 넣을 글이 한도를 넘으면 끝의 '사용 기록' 줄(시각|순번|종류|이름|값)을 오래된 것부터 덜어 한도 안에 맞춥니다.
        /// 요약과 그 위의 글은 그대로 두고, 뺀 줄 수를 그 자리에 한 줄로 적습니다. cut에는 뺀 줄 수.
        /// </summary>
        public static string FitForPaste(string text, int limit, out int cut)
        {
            cut = 0;
            if (string.IsNullOrEmpty(text) || text.Length <= limit) return text;
            string[] lines = text.Replace("\r\n", "\n").Split('\n');
            int end = lines.Length;
            while (end > 0 && lines[end - 1].Trim().Length == 0) end--;
            int start = end;
            while (start > 0 && IsUsageLine(lines[start - 1])) start--;
            int total = 0;
            for (int i = 0; i < end; i++) total += lines[i].Length + 2;
            int first = start;
            // 뺀 줄을 알리는 한 줄이 들어갈 자리(넉넉히 200자)를 남기고 맞춥니다.
            while (first < end && total > limit - 200) { total -= lines[first].Length + 2; first++; }
            cut = first - start;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < start; i++) sb.Append(lines[i]).Append("\r\n");
            if (cut > 0) sb.Append(string.Format(I18n.T("(붙여 넣을 수 있는 길이에 맞추느라 오래된 기록 {0}줄을 뺐습니다. 전부 보내려면 [파일로 저장]으로 만든 파일을 보내 주세요.)"), cut)).Append("\r\n");
            for (int i = first; i < end; i++) sb.Append(lines[i]).Append("\r\n");
            string fitted = sb.ToString();
            // 기록 줄이 아닌 부분만으로도 한도를 넘는 드문 경우: 끝을 자르고 그렇다고 적습니다.
            if (fitted.Length > limit)
            {
                string note = "\r\n" + I18n.T("(붙여 넣을 수 있는 길이를 넘어 여기서 잘랐습니다. 전부 보내려면 [파일로 저장]으로 만든 파일을 보내 주세요.)") + "\r\n";
                fitted = fitted.Substring(0, Math.Max(0, limit - note.Length)) + note;
            }
            return fitted;
        }

        /// <summary>사용 기록의 한 줄인지: "12-28 15:42:41|1|page|환경|-" 꼴(언어와 상관없이 같은 모양).</summary>
        static bool IsUsageLine(string line)
        {
            if (line == null || line.Length < 18) return false;
            if (!(char.IsDigit(line[0]) && char.IsDigit(line[1]) && line[2] == '-' && char.IsDigit(line[3]) && char.IsDigit(line[4]) && line[5] == ' ')) return false;
            if (!(line[8] == ':' && line[11] == ':' && line[14] == '|')) return false;
            int bars = 0;
            foreach (char c in line) if (c == '|') bars++;
            return bars >= 4;
        }

        /// <summary>
        /// 만든 글에 들어가면 안 되는 것이 섞였는지 봅니다(자가 진단과 저장 직전 확인에 씀): 드라이브 경로, 사용자 폴더, 주어진 이름들.
        /// 문제없으면 null, 있으면 걸린 까닭.
        /// </summary>
        public static string Leak(string text, params string[] forbidden)
        {
            if (string.IsNullOrEmpty(text)) return null;
            for (int i = 0; i + 2 < text.Length; i++)
                if (char.IsLetter(text[i]) && text[i] < 128 && text[i + 1] == ':' && text[i + 2] == '\\' && (i == 0 || !char.IsLetterOrDigit(text[i - 1]))) return "path";
            if (text.IndexOf("\\Users\\", StringComparison.OrdinalIgnoreCase) >= 0 || text.IndexOf("\\\\", StringComparison.Ordinal) >= 0) return "path";
            if (forbidden != null)
                foreach (string w in forbidden)
                    if (!string.IsNullOrEmpty(w) && w.Length >= 3 && text.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0) return "name";
            return null;
        }
    }

    /// <summary>실행 파일이 언제 만들어졌는지(실행 파일 머리의 시각). 오래된 버전이면 새로 받으라고 알릴 때 씁니다.</summary>
    public static class BuildInfo
    {
        public const int StaleDays = 120;

        /// <summary>읽지 못했거나 값이 말이 안 되면 DateTime.MinValue.</summary>
        public static DateTime Read(string exePath, DateTime now)
        {
            try
            {
                using (FileStream fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    byte[] head = new byte[0x40];
                    if (fs.Read(head, 0, head.Length) < head.Length || head[0] != 'M' || head[1] != 'Z') return DateTime.MinValue;
                    int pe = BitConverter.ToInt32(head, 0x3C);
                    if (pe <= 0 || pe > fs.Length - 12) return DateTime.MinValue;
                    fs.Position = pe;
                    byte[] h = new byte[12];
                    if (fs.Read(h, 0, 12) < 12 || h[0] != 'P' || h[1] != 'E') return DateTime.MinValue;
                    return FromStamp(BitConverter.ToUInt32(h, 8), now);
                }
            }
            catch (IOException) { return DateTime.MinValue; }
            catch (UnauthorizedAccessException) { return DateTime.MinValue; }
        }

        public static DateTime FromStamp(uint seconds, DateTime now)
        {
            DateTime t = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(seconds).ToLocalTime();
            // 빌드 도구에 따라 이 칸에 시각이 아닌 값을 넣기도 합니다. 말이 되는 범위일 때만 씁니다.
            if (t.Year < 2024 || t > now.AddDays(2)) return DateTime.MinValue;
            return t;
        }

        public static int AgeDays(DateTime built, DateTime now)
        {
            return built == DateTime.MinValue ? -1 : Math.Max(0, (int)(now - built).TotalDays);
        }

        public static bool IsStale(DateTime built, DateTime now)
        {
            return built != DateTime.MinValue && (now - built).TotalDays >= StaleDays;
        }
    }
}
