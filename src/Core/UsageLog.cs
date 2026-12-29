// 사용 기록. 이 프로그램을 어떻게 썼는지(연 화면, 누른 버튼, 검사에 걸린 시간과 개수, 조치의 성공·실패, 뜬 안내·경고)를 이 PC에만 적어 둡니다.
// 어디로도 보내지 않습니다. 쓰는 사람이 [의견 보내기]로 글을 만들 때 그 글에 실리고, 보내기 전에 전부 읽어 볼 수 있습니다.
// 적는 것: 시각, 이 프로그램의 화면·버튼·안내 문구의 이름(프로그램에 들어 있는 글), 개수, 걸린 시간, 확장자, 오류의 종류.
// 적지 않는 것: 파일 이름·폴더, 사용자 이름, PC 이름, 찾은 번호, 검사에서 나온 항목의 이름, 다른 프로그램의 창 제목.
// 그래서 이름 칸에는 번역 표(I18n)에 있는 문구나 코드에 적어 둔 낱말만 들어갑니다(Name/KeyOf). 그 밖의 글은 "(그 밖)"으로 적습니다.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class UsageEvent
    {
        public DateTime When;
        public int Session;
        public string Kind = "", Name = "", Detail = "";

        /// <summary>값 칸("sec=12;risk=1")에서 그 이름의 숫자를 꺼냅니다. 없으면 fallback.</summary>
        public long Num(string key, long fallback)
        {
            foreach (string part in Detail.Split(';'))
            {
                int eq = part.IndexOf('=');
                if (eq <= 0 || part.Substring(0, eq) != key) continue;
                long v;
                return long.TryParse(part.Substring(eq + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : fallback;
            }
            return fallback;
        }
    }

    public static class UsageLog
    {
        public const string FileName = "usage.log";
        public const string Format = "usage-v1";
        /// <summary>파일에 두는 줄 수. 넘으면 오래된 것부터 버립니다.</summary>
        public const int MaxLines = 4000, TrimTo = 3000;
        /// <summary>의견 글에 싣는 최근 줄 수.</summary>
        public const int TailLines = 400;
        public static readonly string Other = I18n.T("(그 밖)");

        // 기록의 종류(파일에는 이 낱말 그대로 적습니다).
        public const string Start = "start", Stop = "stop", Ready = "ready", Page = "page", Click = "click", Check = "check", Dialog = "dialog",
            InfoBox = "info", WarnBox = "warn", AskBox = "ask", Scan = "scan", ScanError = "scan-error", Pii = "pii", PiiRetry = "pii-retry", NotPii = "not-pii",
            Fix = "fix", Remedy = "remedy", Undo = "undo", Allow = "allow", Guard = "guard", Inventory = "inventory", Notice = "notice", Tray = "tray",
            Language = "lang", Memory = "mem", Crash = "crash", Feedback = "feedback", FileScan = "file-scan", Incidents = "incidents";

        static readonly object gate = new object();
        static readonly List<string> pending = new List<string>();
        static string dir;
        static bool on;
        static int session;
        static DateTime startedAt = DateTime.MinValue;
        static long peakMb;
        static int sinceTrim = 200;     // 켠 뒤 처음 쓸 때 한 번은 줄 수를 봅니다

        /// <summary>기록 중이면 true.</summary>
        public static bool On { get { lock (gate) return on; } }
        public static int Session { get { lock (gate) return session; } }
        public static string FilePath { get { lock (gate) return dir == null ? null : Path.Combine(dir, FileName); } }

        /// <summary>기록을 시작합니다. enabled가 false면 아무것도 적지 않습니다(파일도 만들지 않음).</summary>
        public static void Begin(string dataDir, bool enabled, DateTime now, string detail)
        {
            lock (gate)
            {
                dir = dataDir;
                on = enabled && dataDir != null;
                pending.Clear();
                peakMb = 0;
                startedAt = now;
                sinceTrim = 200;
                if (!on) return;
                session = LastSession() + 1;
            }
            Add(Start, "-", detail, now);
        }

        /// <summary>끌 때는 파일까지 지웁니다(남겨 둔 기록이 나중에 실려 가지 않게).</summary>
        public static void SetEnabled(bool enabled, DateTime now, string detail)
        {
            bool was;
            lock (gate) { was = on; }
            if (enabled == was) return;
            if (!enabled) { Clear(); lock (gate) { on = false; } return; }
            string d;
            lock (gate) { d = dir; }
            Begin(d, true, now, detail);
        }

        static int LastSession()
        {
            try
            {
                string path = Path.Combine(dir, FileName);
                if (!File.Exists(path)) return 0;
                int last = 0;
                foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
                {
                    UsageEvent e = Parse(raw);
                    if (e != null && e.Session > last) last = e.Session;
                }
                return last;
            }
            catch (IOException) { return 0; }
            catch (UnauthorizedAccessException) { return 0; }
        }

        /// <summary>
        /// 이름 칸과 값 칸에 들어가면 안 되는 모양을 마지막으로 한 번 더 거릅니다(경로, 메일 주소, 줄바꿈, 칸 나눔 글자).
        /// 부르는 쪽에서 이미 프로그램의 문구만 넘기지만, 실수로 다른 글이 섞여도 파일에는 남지 않게 합니다.
        /// </summary>
        public static string Clean(string s)
        {
            if (string.IsNullOrEmpty(s)) return "-";
            if (s.IndexOf('\\') >= 0 || s.IndexOf('@') >= 0 || s.IndexOf("://", StringComparison.Ordinal) >= 0) return Other;
            for (int i = 0; i + 1 < s.Length; i++)
                if (s[i + 1] == ':' && s[i] < 128 && char.IsLetter(s[i]) && i + 2 < s.Length && s[i + 2] == '/') return Other;
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                if (c == '|') sb.Append('/');
                else if (c == '\r' || c == '\n' || c == '\t') sb.Append(' ');
                else sb.Append(c);
            }
            string t = sb.ToString().Trim();
            if (t.Length > 80) t = t.Substring(0, 80) + "…";
            return t.Length == 0 ? "-" : t;
        }

        /// <summary>
        /// 화면에 보이는 글(버튼·화면·안내 문구)을 기록에 적을 이름으로 바꿉니다: 번역 표에 있는 문구면 그 한글 문구, 아니면 null.
        /// "다시 읽어 보기 (2)"처럼 끝에 개수가 붙은 글은 개수를 떼고 찾고, 안내 문구는 표에 있는 문구로 시작하면 그 앞부분을 씁니다.
        /// 표에 없는 글(파일 이름이 섞인 글 등)은 적지 않습니다.
        /// </summary>
        public static string Name(string shown)
        {
            if (string.IsNullOrEmpty(shown)) return null;
            string t = shown.Trim();
            if (t == "English" || t == "한국어") return t;      // 언어 버튼은 어느 언어 화면에서나 이 글자 그대로이고 번역 표에 없습니다
            string key = I18n.KeyOf(t);
            if (key != null) return key;
            // 끝의 " (12)" 떼기
            if (t.Length > 3 && t[t.Length - 1] == ')')
            {
                int open = t.LastIndexOf(" (", StringComparison.Ordinal);
                if (open > 0)
                {
                    bool digits = open + 2 < t.Length - 1;
                    for (int i = open + 2; i < t.Length - 1; i++) if (!char.IsDigit(t[i])) { digits = false; break; }
                    if (digits)
                    {
                        key = I18n.KeyOf(t.Substring(0, open)) ?? I18n.KeyOf(t.Substring(0, open) + " ({0})");
                        if (key != null) return key;
                    }
                }
            }
            return I18n.KeyStarting(t, 10);
        }

        public static void Add(string kind, string name, string detail) { Add(kind, name, detail, DateTime.Now); }

        public static void Add(string kind, string name, string detail, DateTime now)
        {
            lock (gate)
            {
                if (!on) return;
                pending.Add(now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "|" + session.ToString(CultureInfo.InvariantCulture) + "|"
                    + Clean(kind) + "|" + Clean(name) + "|" + Clean(string.IsNullOrEmpty(detail) ? "-" : detail));
                if (pending.Count >= 40) FlushLocked();
            }
        }

        /// <summary>화면에 보이는 글을 이름으로 바꿔 적습니다. 표에 없는 글이면 "(그 밖)".</summary>
        public static void AddShown(string kind, string shown, string detail) { Add(kind, Name(shown) ?? Other, detail); }

        /// <summary>지금 쓰는 메모리(MB)를 알려 주면 가장 높았던 값을 기억하고, 눈에 띄게 올랐을 때만 한 줄 적습니다.</summary>
        public static void NoteMemory(long privateMb)
        {
            bool write = false;
            lock (gate)
            {
                if (!on) return;
                if (privateMb >= peakMb + 50 || (peakMb == 0 && privateMb > 0)) write = true;
                if (privateMb > peakMb) peakMb = privateMb;
            }
            if (write) Add(Memory, "-", "mb=" + privateMb.ToString(CultureInfo.InvariantCulture));
        }

        public static void Flush() { lock (gate) FlushLocked(); }

        static void FlushLocked()
        {
            if (!on || dir == null || pending.Count == 0) return;
            try
            {
                Directory.CreateDirectory(dir);
                string path = Path.Combine(dir, FileName);
                bool fresh = !File.Exists(path);
                StringBuilder sb = new StringBuilder();
                if (fresh) sb.Append("# Shieldillo ").Append(Format).Append(" | time|session|kind|name|values — stays on this PC; names are this program's own screen and button texts\r\n");
                foreach (string line in pending) sb.Append(line).Append("\r\n");
                File.AppendAllText(path, sb.ToString(), new UTF8Encoding(false));
                sinceTrim += pending.Count;
                pending.Clear();
                // 파일 전체를 읽어야 줄 수를 알 수 있으므로 가끔만 봅니다.
                if (sinceTrim >= 200) { sinceTrim = 0; TrimLocked(path); }
            }
            catch (IOException) { if (pending.Count > 500) pending.RemoveRange(0, pending.Count - 500); }
            catch (UnauthorizedAccessException) { pending.Clear(); }
        }

        static void TrimLocked(string path)
        {
            FileInfo fi = new FileInfo(path);
            if (fi.Length < 64 * 1024) return;      // 작을 때는 줄 수를 세지 않습니다
            string[] lines = File.ReadAllLines(path, Encoding.UTF8);
            if (lines.Length <= MaxLines) return;
            StringBuilder sb = new StringBuilder();
            sb.Append(lines[0].StartsWith("#", StringComparison.Ordinal) ? lines[0] : "# Shieldillo " + Format).Append("\r\n");
            for (int i = lines.Length - TrimTo; i < lines.Length; i++) sb.Append(lines[i]).Append("\r\n");
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        /// <summary>프로그램을 끝낼 때: 켜 둔 시간과 메모리 최고치를 적고 파일에 씁니다.</summary>
        public static void End(DateTime now)
        {
            long peak; DateTime began; bool was;
            lock (gate) { peak = peakMb; began = startedAt; was = on; }
            if (!was) return;
            Add(Stop, "-", "sec=" + ((long)Math.Max(0, (now - began).TotalSeconds)).ToString(CultureInfo.InvariantCulture) + ";peak=" + peak.ToString(CultureInfo.InvariantCulture), now);
            Flush();
        }

        /// <summary>기록 파일을 지웁니다.</summary>
        public static void Clear()
        {
            lock (gate)
            {
                pending.Clear();
                if (dir == null) return;
                try { string path = Path.Combine(dir, FileName); if (File.Exists(path)) File.Delete(path); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        public static UsageEvent Parse(string raw)
        {
            if (string.IsNullOrEmpty(raw) || raw[0] == '#') return null;
            string[] p = raw.Split('|');
            if (p.Length < 5) return null;
            UsageEvent e = new UsageEvent();
            if (!DateTime.TryParseExact(p[0], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out e.When)) return null;
            if (!int.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out e.Session)) return null;
            e.Kind = p[2]; e.Name = p[3]; e.Detail = p[4];
            return e;
        }

        /// <summary>파일과 아직 쓰지 않은 것을 합쳐 차례대로 돌려줍니다.</summary>
        public static List<UsageEvent> Read()
        {
            List<UsageEvent> list = new List<UsageEvent>();
            lock (gate)
            {
                if (dir == null) return list;
                try
                {
                    string path = Path.Combine(dir, FileName);
                    if (File.Exists(path))
                        foreach (string raw in File.ReadAllLines(path, Encoding.UTF8)) { UsageEvent e = Parse(raw); if (e != null) list.Add(e); }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                foreach (string raw in pending) { UsageEvent e = Parse(raw); if (e != null) list.Add(e); }
            }
            return list;
        }

        static long Stay(DateTime from, DateTime until)
        {
            return (long)Math.Max(0, Math.Min(4 * 3600, (until - from).TotalSeconds));
        }

        static void Bump(SortedDictionary<string, long[]> d, string key, int at, long by)
        {
            long[] v;
            if (!d.TryGetValue(key, out v)) d[key] = v = new long[2];
            v[at] += by;
        }

        static Dictionary<string, string> byClean;

        /// <summary>
        /// 기록에 적힌 이름(줄바꿈을 바꾸고 앞뒤 빈칸을 떼고 길면 자른 모양)을 표의 온전한 문구로 되돌립니다. 못 찾으면 받은 글 그대로.
        /// </summary>
        static string KeyOfName(string name)
        {
            lock (gate)
            {
                if (byClean == null)
                {
                    Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.Ordinal);
                    foreach (string k in I18n.Keys) { string c = Clean(k); if (!d.ContainsKey(c)) d[c] = k; }
                    byClean = d;
                }
                string key;
                return byClean.TryGetValue(name, out key) ? key : name;
            }
        }

        /// <summary>기록의 이름을 지금 화면 언어로, 한 줄로 보여 줍니다(긴 안내 문구는 첫 줄만).</summary>
        static string Shown(string name)
        {
            if (name == Other) return I18n.T("(그 밖)");
            string t = I18n.T(KeyOfName(name)).Trim();
            int cut = t.IndexOf('\r');
            if (cut < 0) cut = t.IndexOf('\n');
            if (cut > 0) t = t.Substring(0, cut);
            t = t.Replace(" ({0})", "");        // "다시 읽어 보기 ({0})"처럼 개수 자리가 든 버튼 이름은 자리 표시를 떼고 보여 줍니다
            if (t.Length > 90) t = t.Substring(0, 90) + "…";
            return t.Replace('|', '/');
        }

        static string Minutes(long seconds)
        {
            if (seconds < 60) return string.Format(I18n.T("{0}초"), seconds);
            return string.Format(I18n.T("{0}분"), (seconds / 60.0).ToString("0.#", CultureInfo.InvariantCulture));
        }

        /// <summary>
        /// 의견 글에 싣는 부분을 만듭니다: 사람이 읽는 요약과, 최근 기록 그대로.
        /// 이름은 지금 화면 언어로 보여 줍니다(기록 파일에는 한글 문구로 적혀 있습니다).
        /// </summary>
        public static string Report(List<UsageEvent> events, DateTime now)
        {
            StringBuilder sb = new StringBuilder();
            if (events == null || events.Count == 0) { sb.Append(I18n.T("사용 기록: 없음(기록을 꺼 두었거나 아직 쌓이지 않음)")).Append("\r\n"); return sb.ToString(); }

            SortedDictionary<string, long[]> pages = new SortedDictionary<string, long[]>(StringComparer.Ordinal);      // [연 횟수, 머문 초]
            SortedDictionary<string, long[]> clicks = new SortedDictionary<string, long[]>(StringComparer.Ordinal);    // [횟수]
            SortedDictionary<string, long[]> boxes = new SortedDictionary<string, long[]>(StringComparer.Ordinal);     // 경고 문구별 [횟수]
            SortedDictionary<string, long[]> fixes = new SortedDictionary<string, long[]>(StringComparer.Ordinal);     // 설정 이름표별 [성공, 실패]
            SortedDictionary<string, long[]> notices = new SortedDictionary<string, long[]>(StringComparer.Ordinal);
            HashSet<int> sessions = new HashSet<int>();
            long onSeconds = 0, scans = 0, scanSeconds = 0, scanCancelled = 0, quick = 0, full = 0, scanErrors = 0;
            long piiRuns = 0, piiSeconds = 0, notPii = 0, piiRetry = 0, infos = 0, warns = 0, asks = 0, yes = 0;
            long remedies = 0, remedyDone = 0, remedyFailed = 0, undos = 0, undoDone = 0, undoFailed = 0, allows = 0;
            long guardOn = 0, inventorySeconds = -1, peak = 0, readyMs = -1, crashes = 0;
            UsageEvent lastPage = null;
            Dictionary<int, DateTime[]> span = new Dictionary<int, DateTime[]>();
            foreach (UsageEvent e in events)
            {
                sessions.Add(e.Session);
                DateTime[] se;
                if (!span.TryGetValue(e.Session, out se)) span[e.Session] = se = new DateTime[] { e.When, e.When };
                se[1] = e.When;
                // 화면에 머문 시간: 다음 화면으로 옮기거나 그 실행이 끝날 때까지.
                // 끝났다는 줄 없이 다음 실행으로 넘어갔으면(갑자기 꺼짐) 그 실행의 마지막 기록까지로 셉니다.
                if (lastPage != null && (e.Kind == Page || e.Kind == Stop || e.Session != lastPage.Session))
                {
                    DateTime until = e.Session == lastPage.Session ? e.When : span[lastPage.Session][1];
                    Bump(pages, lastPage.Name, 1, Stay(lastPage.When, until));
                    lastPage = null;
                }
                switch (e.Kind)
                {
                    case Page: Bump(pages, e.Name, 0, 1); lastPage = e; break;
                    case Click: Bump(clicks, e.Name, 0, 1); break;
                    case InfoBox: infos++; break;
                    case WarnBox: warns++; Bump(boxes, e.Name, 0, 1); break;
                    case AskBox: asks++; if (e.Num("yes", 0) == 1) yes++; break;
                    case Scan:
                        scans++; scanSeconds += e.Num("sec", 0);
                        if (e.Num("cancel", 0) == 1) scanCancelled++;
                        if (e.Name == "full") full++; else quick++;
                        break;
                    case ScanError: scanErrors++; break;
                    case Pii: piiRuns++; piiSeconds += e.Num("sec", 0); break;
                    case PiiRetry: piiRetry++; break;
                    case NotPii: notPii += e.Num("n", 1); break;
                    case Remedy: remedies++; remedyDone += e.Num("done", 0); remedyFailed += e.Num("failed", 0); break;
                    case Fix: Bump(fixes, e.Name, e.Num("ok", 0) == 1 ? 0 : 1, 1); break;
                    case Undo: undos++; undoDone += e.Num("done", 0); undoFailed += e.Num("failed", 0); break;
                    case Allow: allows += e.Num("n", 1); break;
                    case Guard: if (e.Name == "on") guardOn++; break;
                    case Inventory: inventorySeconds = e.Num("sec", -1); break;
                    case Notice: Bump(notices, e.Name, 0, 1); break;
                    case Memory: peak = Math.Max(peak, e.Num("mb", 0)); break;
                    case Stop: peak = Math.Max(peak, e.Num("peak", 0)); break;
                    case Ready: readyMs = e.Num("ms", -1); break;
                    case Crash: crashes++; break;
                }
            }
            // 마지막 실행은 아직 켜져 있어 끝났다는 줄이 없습니다: 마지막 기록까지를 마지막 화면에 머문 시간으로 셉니다.
            if (lastPage != null) Bump(pages, lastPage.Name, 1, Stay(lastPage.When, span[lastPage.Session][1]));
            foreach (DateTime[] se in span.Values) onSeconds += (long)Math.Max(0, (se[1] - se[0]).TotalSeconds);

            sb.Append(string.Format(I18n.T("기록한 기간 {0} ~ {1} · 켠 횟수 {2}번 · 켜 둔 시간 모두 {3}"), events[0].When.ToString("yyyy-MM-dd HH:mm"), events[events.Count - 1].When.ToString("yyyy-MM-dd HH:mm"), sessions.Count, Minutes(onSeconds))).Append("\r\n");
            if (pages.Count > 0)
            {
                sb.Append(I18n.T("화면(연 횟수 · 머문 시간): "));
                bool first = true;
                foreach (KeyValuePair<string, long[]> kv in pages) { sb.Append(first ? "" : ", ").Append(Shown(kv.Key)).Append(' ').Append(kv.Value[0]).Append(" · ").Append(Minutes(kv.Value[1])); first = false; }
                sb.Append("\r\n");
            }
            if (clicks.Count > 0)
            {
                List<KeyValuePair<string, long[]>> top = new List<KeyValuePair<string, long[]>>(clicks);
                top.Sort(delegate(KeyValuePair<string, long[]> a, KeyValuePair<string, long[]> b) { int c = b.Value[0].CompareTo(a.Value[0]); return c != 0 ? c : string.CompareOrdinal(a.Key, b.Key); });
                sb.Append(I18n.T("누른 버튼(횟수): "));
                for (int i = 0; i < top.Count && i < 30; i++) sb.Append(i == 0 ? "" : ", ").Append(Shown(top[i].Key)).Append(' ').Append(top[i].Value[0]);
                if (top.Count > 30) sb.Append(string.Format(I18n.T(" … 외 {0}가지"), top.Count - 30));
                sb.Append("\r\n");
            }
            if (scans + scanErrors > 0)
                sb.Append(string.Format(I18n.T("점검 {0}번(빠른 {1} · 정밀 {2}) · 중간에 멈춤 {3} · 오류 {4} · 한 번에 평균 {5}초"), scans, quick, full, scanCancelled, scanErrors, scans == 0 ? 0 : scanSeconds / scans)).Append("\r\n");
            if (piiRuns + notPii + piiRetry > 0)
                sb.Append(string.Format(I18n.T("개인정보 검사 {0}번 · 한 번에 평균 {1}초 · 다시 읽기 {2}번 · '개인정보 아님' 표시 {3}개"), piiRuns, piiRuns == 0 ? 0 : piiSeconds / piiRuns, piiRetry, notPii)).Append("\r\n");
            if (remedies + undos + allows > 0)
                sb.Append(string.Format(I18n.T("조치 {0}번(된 것 {1} · 안 된 것 {2}) · 되돌리기 {3}번(된 것 {4} · 안 된 것 {5}) · 허용 {6}개"), remedies, remedyDone, remedyFailed, undos, undoDone, undoFailed, allows)).Append("\r\n");
            if (fixes.Count > 0)
            {
                sb.Append(I18n.T("PC 설정 조치(이름표: 성공/실패): "));
                bool first = true;
                foreach (KeyValuePair<string, long[]> kv in fixes) { sb.Append(first ? "" : ", ").Append(kv.Key).Append(' ').Append(kv.Value[0]).Append('/').Append(kv.Value[1]); first = false; }
                sb.Append("\r\n");
            }
            if (guardOn > 0 || notices.Count > 0)
            {
                long all = 0;
                foreach (long[] v in notices.Values) all += v[0];
                sb.Append(string.Format(I18n.T("실시간 감시를 켠 횟수 {0} · 처음 훑는 데 걸린 시간 {1} · 알림 {2}번"), guardOn, inventorySeconds < 0 ? "-" : Minutes(inventorySeconds), all)).Append("\r\n");
            }
            sb.Append(string.Format(I18n.T("뜬 창: 안내 {0} · 경고 {1} · 물음 {2}(예라고 답한 것 {3}) · 예기치 않은 오류 {4}"), infos, warns, asks, yes, crashes)).Append("\r\n");
            if (boxes.Count > 0)
                foreach (KeyValuePair<string, long[]> kv in boxes)
                    sb.Append("  · ").Append(string.Format(I18n.T("경고 {0}번: {1}"), kv.Value[0], Shown(kv.Key))).Append("\r\n");
            sb.Append(string.Format(I18n.T("메모리 최고 {0}MB · 창이 뜰 때까지 {1}"), peak, readyMs < 0 ? "-" : string.Format(I18n.T("{0}초"), (readyMs / 1000.0).ToString("0.0", CultureInfo.InvariantCulture)))).Append("\r\n");

            // 최근 기록 그대로(만든 사람이 여러 사람의 기록을 모아 볼 때 쓰는 부분)
            int from = Math.Max(0, events.Count - TailLines);
            sb.Append("\r\n").Append(string.Format(I18n.T("최근 기록 {0}줄 — 시각|켠 순번|종류|이름|값 ({1})"), events.Count - from, Format)).Append("\r\n");
            for (int i = from; i < events.Count; i++)
            {
                UsageEvent e = events[i];
                sb.Append(e.When.ToString("MM-dd HH:mm:ss", CultureInfo.InvariantCulture)).Append('|').Append(e.Session).Append('|').Append(e.Kind).Append('|').Append(Shown(e.Name)).Append('|').Append(e.Detail).Append("\r\n");
            }
            return sb.ToString();
        }
    }
}
