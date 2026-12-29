// 예기치 않은 오류의 기록. PC 안에만 남깁니다(밖으로 보내지 않음).
// 남기는 것: 시각, 오류의 종류(예: NullReferenceException), 오류가 난 이 프로그램의 코드 자리(메서드 이름 몇 개), 어느 스레드였는지.
// 남기지 않는 것: 오류 문구(경로나 파일 이름이 들어 있을 수 있음), 파일·폴더·사용자 이름.
// 의견을 보낼 때는 "어떤 오류가 몇 번"만 함께 들어갑니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class CrashEntry
    {
        public DateTime When;
        public string Type = "", Where = "", Site = "";
        /// <summary>이 프로그램 코드의 호출 자리(위에서부터 몇 개). " < "로 이음.</summary>
        public string Frames = "";
        public string Version = "";
        /// <summary>바로 앞과 같은 오류가 5초 안에 또 난 것(기록하지 않고, 알림도 다시 띄우지 않음).</summary>
        public bool Repeated;
        public string Signature { get { return Type + " @ " + (Site.Length > 0 ? Site : "?"); } }
    }

    public static class CrashLog
    {
        public const string FileName = "crash.log";
        public const int MaxLines = 200;
        /// <summary>기록을 둘 폴더(프로그램 데이터 폴더). 비어 있으면 기록하지 않습니다.</summary>
        public static string Dir;
        public static string Version = "";
        static readonly object gate = new object();
        static string lastSignature;
        static DateTime lastWhen;

        public static string PathOf { get { return string.IsNullOrEmpty(Dir) ? null : Path.Combine(Dir, FileName); } }

        /// <summary>오류 하나를 적습니다. 실패해도 조용히 넘어갑니다(오류 처리 중에 또 오류를 내지 않게).</summary>
        public static CrashEntry Record(Exception e, string where)
        {
            CrashEntry c = Describe(e, where, DateTime.Now);
            try
            {
                string path = PathOf;
                if (path == null) return c;
                lock (gate)
                {
                    // 같은 오류가 잇달아 나면(예: 1초마다 도는 일에서) 5초에 한 번만 적습니다.
                    if (lastSignature == c.Signature && (c.When - lastWhen).TotalSeconds < 5) { c.Repeated = true; return c; }
                    lastSignature = c.Signature; lastWhen = c.When;
                    List<string> lines = new List<string>();
                    if (File.Exists(path)) lines.AddRange(File.ReadAllLines(path, Encoding.UTF8));
                    lines.Add(Line(c));
                    if (lines.Count > MaxLines) lines.RemoveRange(0, lines.Count - MaxLines);
                    Directory.CreateDirectory(Dir);
                    File.WriteAllLines(path, lines.ToArray(), new UTF8Encoding(false));
                }
            }
            catch (Exception) { }
            return c;
        }

        public static CrashEntry Describe(Exception e, string where, DateTime now)
        {
            CrashEntry c = new CrashEntry();
            c.When = now;
            c.Where = Clean(where);
            c.Version = Clean(Version);
            Exception inner = e;
            while (inner != null && inner.InnerException != null && (inner is System.Reflection.TargetInvocationException || inner is AggregateException)) inner = inner.InnerException;
            c.Type = inner == null ? "?" : inner.GetType().Name;
            List<string> frames = OwnFrames(inner == null ? null : inner.StackTrace, 5);
            c.Site = frames.Count > 0 ? frames[0] : "";
            c.Frames = string.Join(" < ", frames.ToArray());
            return c;
        }

        /// <summary>호출 스택 글에서 이 프로그램의 메서드 이름만 뽑습니다("SecurityCheck.App.MainForm.ShowPii" → "MainForm.ShowPii"). 파일 경로와 줄 번호는 버립니다.</summary>
        public static List<string> OwnFrames(string stack, int max)
        {
            List<string> list = new List<string>();
            if (string.IsNullOrEmpty(stack)) return list;
            foreach (string raw in stack.Split('\n'))
            {
                string line = raw.Trim();
                int at = line.IndexOf("SecurityCheck.", StringComparison.Ordinal);
                if (at < 0) continue;
                string name = line.Substring(at);
                int paren = name.IndexOf('(');
                if (paren > 0) name = name.Substring(0, paren);
                int space = name.IndexOf(' ');
                if (space > 0) name = name.Substring(0, space);
                string[] parts = name.Split('.');
                if (parts.Length >= 2) name = parts[parts.Length - 2] + "." + parts[parts.Length - 1];
                name = Clean(name);
                if (name.Length == 0 || (list.Count > 0 && list[list.Count - 1] == name)) continue;
                list.Add(name);
                if (list.Count >= max) break;
            }
            return list;
        }

        /// <summary>기록에 넣어도 되는 글자만 남깁니다(영문·숫자·몇 가지 기호). 경로나 한글 이름이 섞여 들어오지 못하게 합니다.</summary>
        static string Clean(string s)
        {
            StringBuilder sb = new StringBuilder();
            foreach (char ch in s ?? "")
                if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '<' || ch == '>' || ch == '-' || ch == '`') sb.Append(ch);
            return sb.Length > 80 ? sb.ToString(0, 80) : sb.ToString();
        }

        static string Line(CrashEntry c)
        {
            return c.When.ToString("yyyy-MM-dd HH:mm:ss") + "\t" + c.Version + "\t" + c.Type + "\t" + c.Where + "\t" + c.Frames;
        }

        public static List<CrashEntry> Read()
        {
            List<CrashEntry> list = new List<CrashEntry>();
            try
            {
                string path = PathOf;
                if (path == null || !File.Exists(path)) return list;
                string[] lines;
                lock (gate) lines = File.ReadAllLines(path, Encoding.UTF8);
                foreach (string line in lines)
                {
                    string[] f = line.Split('\t');
                    if (f.Length < 5) continue;
                    CrashEntry c = new CrashEntry();
                    DateTime.TryParse(f[0], out c.When);
                    c.Version = Clean(f[1]); c.Type = Clean(f[2]); c.Where = Clean(f[3]);
                    List<string> frames = new List<string>();
                    foreach (string part in f[4].Split(new string[] { " < " }, StringSplitOptions.RemoveEmptyEntries)) { string p = Clean(part); if (p.Length > 0) frames.Add(p); }
                    c.Site = frames.Count > 0 ? frames[0] : "";
                    c.Frames = string.Join(" < ", frames.ToArray());
                    list.Add(c);
                }
            }
            catch (Exception) { }
            return list;
        }

        /// <summary>의견에 넣을 줄들: 같은 오류끼리 묶어 "종류 @ 자리 · N번 · 마지막 날짜 · 버전 · 호출 자리". 많이 난 것부터 max개.</summary>
        public static List<string> Summary(List<CrashEntry> entries, int max)
        {
            Dictionary<string, int> count = new Dictionary<string, int>(StringComparer.Ordinal);
            Dictionary<string, CrashEntry> last = new Dictionary<string, CrashEntry>(StringComparer.Ordinal);
            List<string> order = new List<string>();
            foreach (CrashEntry c in entries)
            {
                string key = c.Signature;
                if (!count.ContainsKey(key)) { count[key] = 0; order.Add(key); }
                count[key]++;
                if (!last.ContainsKey(key) || last[key].When <= c.When) last[key] = c;
            }
            order.Sort(delegate(string a, string b) { int d = count[b].CompareTo(count[a]); return d != 0 ? d : last[b].When.CompareTo(last[a].When); });
            List<string> lines = new List<string>();
            for (int i = 0; i < order.Count && i < max; i++)
            {
                CrashEntry c = last[order[i]];
                lines.Add(order[i] + " · x" + count[order[i]] + " · " + c.When.ToString("yyyy-MM-dd") + " · " + (c.Version.Length > 0 ? c.Version : "?") + (c.Where.Length > 0 ? " · " + c.Where : "") + (c.Frames.Length > 0 ? " · " + c.Frames : ""));
            }
            return lines;
        }

        public static void Clear()
        {
            try { string path = PathOf; if (path != null && File.Exists(path)) lock (gate) File.Delete(path); } catch (Exception) { }
        }
    }

    /// <summary>
    /// 의견을 받을 곳. config 폴더의 feedback-to.txt 한 줄(메일 주소 또는 https 주소)에서 읽습니다.
    /// 그 밖의 것(프로그램 경로, 다른 종류의 주소)은 받지 않습니다: 설정 파일 한 줄로 아무 프로그램이나 실행되게 하지 않으려는 것입니다.
    /// </summary>
    public static class FeedbackTo
    {
        public const string FileName = "feedback-to.txt";

        public static string[] DefaultLines
        {
            get
            {
                return new string[] {
                    I18n.T("# 의견을 받을 곳입니다. 한 줄에 메일 주소 하나 또는 https:// 로 시작하는 주소 하나를 적습니다."),
                    I18n.T("# 비워 두면 [의견 보내기]는 파일로 저장하기만 합니다."),
                    I18n.T("# 이 프로그램은 의견을 스스로 보내지 않습니다. 쓰는 사람이 단추를 누르면 메일 쓰기 창이나 그 주소를 열 뿐입니다.")
                };
            }
        }

        /// <summary>파일에서 받을 곳을 읽습니다. 없거나 받을 수 없는 값이면 null.</summary>
        public static string Read(string configDir)
        {
            try
            {
                if (string.IsNullOrEmpty(configDir)) return null;
                string path = Path.Combine(configDir, FileName);
                if (!File.Exists(path))
                {
                    try { Directory.CreateDirectory(configDir); File.WriteAllLines(path, DefaultLines, new UTF8Encoding(true)); } catch (Exception) { }
                    return null;
                }
                foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith("#")) continue;
                    return Normalize(line);
                }
            }
            catch (Exception) { }
            return null;
        }

        /// <summary>받을 수 있는 값이면 열 주소("mailto:…" 또는 "https://…")로, 아니면 null.</summary>
        public static string Normalize(string value)
        {
            string v = (value ?? "").Trim();
            if (v.Length == 0 || v.Length > 300) return null;
            foreach (char ch in v) if (ch <= ' ' || ch == '"' || ch == '\'' || ch == '<' || ch == '>' || ch == '|' || ch == '^' || ch == '`' || ch == '\\') return null;
            if (v.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)) v = v.Substring(7);
            if (v.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                Uri u;
                if (!Uri.TryCreate(v, UriKind.Absolute, out u) || u.Scheme != Uri.UriSchemeHttps || u.Host.IndexOf('.') < 0 || u.UserInfo.Length > 0) return null;
                return u.AbsoluteUri;
            }
            if (IsMail(v)) return "mailto:" + v;
            return null;
        }

        public static bool IsMailTarget(string target) { return target != null && target.StartsWith("mailto:", StringComparison.Ordinal); }

        static bool IsMail(string v)
        {
            int at = v.IndexOf('@');
            if (at <= 0 || at != v.LastIndexOf('@') || at >= v.Length - 3) return false;
            string host = v.Substring(at + 1);
            if (host.IndexOf('.') <= 0 || host.EndsWith(".") || host.StartsWith(".")) return false;
            foreach (char ch in v)
                if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '@' || ch == '.' || ch == '_' || ch == '-' || ch == '+')) return false;
            return true;
        }

        /// <summary>메일 쓰기 창을 여는 주소. 본문은 길이 제한이 있어 넣지 않고(복사해 둔 것을 붙여 넣게 함) 제목과 짧은 안내만 넣습니다.</summary>
        public static string MailLink(string target, string subject, string hint)
        {
            return target + "?subject=" + Uri.EscapeDataString(subject ?? "") + "&body=" + Uri.EscapeDataString(hint ?? "");
        }
    }
}
