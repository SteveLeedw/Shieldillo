// 이벤트 기록 점검의 판단 부분. Windows 이벤트 로그에서 읽어 온 기록을 받아 "무슨 일이 있었고 얼마나 살펴봐야 하는지"를 정합니다.
// 읽는 부분(Windows 전용)은 Windows\EventLogs.cs에 있고, 여기는 Windows 없이도 시험할 수 있습니다.
// 이 점검은 과거에 일어난 일의 흔적을 보여 줍니다. 흔적이 있다고 해서 지금 감염됐다는 뜻은 아니며, 조치는 사용자가 직접 확인한 뒤에 합니다.
using System;
using System.Collections.Generic;
using System.Text;

namespace SecurityCheck.Core
{
    /// <summary>이벤트 기록 한 건에서 판단에 쓰는 값만 뽑은 것.</summary>
    public class EventLite
    {
        public int Id;
        public DateTime When;
        public Dictionary<string, string> Fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public string Get(string name)
        {
            string v;
            return Fields.TryGetValue(name, out v) ? (v ?? "") : "";
        }
    }

    /// <summary>이벤트 로그 하나를 읽은 결과. Denied는 권한이 없어 못 읽은 경우, Missing은 그 로그가 이 PC에 없는 경우.</summary>
    public class EventBatch
    {
        public List<EventLite> Events = new List<EventLite>();
        public bool Denied, Missing, Truncated;
        public string Error;
        public bool Ok { get { return !Denied && !Missing && Error == null; } }
    }

    public static class EventRules
    {
        public const int Days = 30;          // 살펴보는 기간
        public const int LogonDays = 7;      // 로그온 실패를 세는 기간
        const string Open = "eventvwr.msc";

        static HardeningItem Item(string id, string title, CheckStatus status, string detail, string advice, int weight)
        {
            HardeningItem h = new HardeningItem();
            h.Id = id; h.Area = I18n.T("이벤트 기록"); h.Title = title; h.Status = status; h.Detail = detail; h.Advice = advice; h.OpenCommand = Open; h.Weight = weight;
            return h;
        }

        static string Cut(string text, int max)
        {
            text = (text ?? "").Replace('\r', ' ').Replace('\n', ' ').Trim();
            return text.Length > max ? text.Substring(0, max) + "…" : text;
        }

        static string Day(DateTime when) { return when.ToString("MM-dd HH:mm"); }

        static string Unreadable(EventBatch b)
        {
            if (b.Denied) return I18n.T("읽을 권한이 없음(관리자 권한으로 실행하면 읽을 수 있습니다)");
            if (b.Missing) return I18n.T("이 PC에 해당 기록이 없음");
            return I18n.T("읽지 못함: ") + b.Error;
        }

        /// <summary>
        /// 이벤트 로그가 지워진 흔적. 공격자는 흔적을 없애려고 로그를 지우는 일이 많습니다(보안 로그 1102, 그 밖의 로그 104).
        /// 보안 로그는 관리자 권한이 있어야 읽을 수 있습니다.
        /// </summary>
        public static HardeningItem LogCleared(EventBatch system104, EventBatch security1102)
        {
            string title = I18n.T("이벤트 로그 삭제 흔적");
            List<string> parts = new List<string>();
            bool important = false;
            foreach (EventLite e in system104.Events)
            {
                string channel = e.Get("Channel");
                if (channel.Length == 0) channel = I18n.T("이름 모름");
                string who = e.Get("SubjectUserName");
                if (IsImportantLog(channel)) important = true;
                if (parts.Count < 4) parts.Add(Day(e.When) + " " + channel + (who.Length > 0 ? " (" + who + ")" : ""));
            }
            foreach (EventLite e in security1102.Events)
            {
                important = true;
                string who = e.Get("SubjectUserName");
                if (parts.Count < 4) parts.Add(Day(e.When) + " Security" + (who.Length > 0 ? " (" + who + ")" : ""));
            }
            int total = system104.Events.Count + security1102.Events.Count;
            string tail = security1102.Ok ? "" : I18n.T(" · 보안 로그: ") + Unreadable(security1102);
            if (!system104.Ok && !security1102.Ok)
                return Item("evt-clear", title, CheckStatus.Unknown, I18n.T("시스템 로그: ") + Unreadable(system104) + tail, I18n.T("이벤트 뷰어에서 직접 확인하세요."), 6);
            if (total == 0)
                return Item("evt-clear", title, CheckStatus.Good, I18n.T("최근 ") + Days + I18n.T("일 동안 로그를 지운 기록이 없습니다") + tail, null, 6);
            string detail = I18n.T("최근 ") + Days + I18n.T("일 동안 ") + total + I18n.T("번: ") + string.Join(", ", parts.ToArray()) + (total > parts.Count ? I18n.T(" 외") : "") + tail;
            if (important)
                return Item("evt-clear", title, CheckStatus.Caution, detail, I18n.T("보안·백신·PowerShell 기록을 직접 지운 적이 없다면 누가, 왜 지웠는지 확인하세요. 침입 뒤에 흔적을 지울 때 쓰는 방법입니다."), 6);
            return Item("evt-clear", title, CheckStatus.Info, detail, I18n.T("직접 지운 것이 아니라면 이벤트 뷰어에서 확인하세요."), 6);
        }

        static bool IsImportantLog(string channel)
        {
            string c = channel.ToLowerInvariant();
            return c == "security" || c == "system" || c.Contains("defender") || c.Contains("powershell") || c.Contains("sysmon") || c.Contains("taskscheduler");
        }

        /// <summary>새로 설치된 서비스(7045). 사용자 폴더·임시 폴더의 파일이나 명령 해석기를 서비스로 등록한 것은 악성코드가 자주 쓰는 방법입니다.</summary>
        public static HardeningItem NewServices(EventBatch b)
        {
            string title = I18n.T("새로 설치된 서비스");
            if (!b.Ok) return Item("evt-service", title, CheckStatus.Unknown, Unreadable(b), I18n.T("이벤트 뷰어의 시스템 로그에서 이벤트 7045를 확인하세요."), 6);
            if (b.Events.Count == 0) return Item("evt-service", title, CheckStatus.Good, I18n.T("최근 ") + Days + I18n.T("일 동안 새로 설치된 서비스가 없습니다"), null, 6);
            List<string> odd = new List<string>(), normal = new List<string>(), order = new List<string>();
            Dictionary<string, int> seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (EventLite e in b.Events)
            {
                string name = e.Get("ServiceName"), path = e.Get("ImagePath");
                string why = SuspiciousServicePath(path);
                if (why != null) { if (odd.Count < 3) odd.Add(Day(e.When) + " " + name + " → " + Cut(path, 90) + " [" + why + "]"); else odd.Add(""); }
                else if (seen.ContainsKey(name)) seen[name]++;
                else { seen[name] = 1; order.Add(name); }
            }
            // 같은 프로그램이 업데이트될 때마다 같은 이름의 서비스가 다시 등록되므로, 이름별로 묶어 "이름 ×횟수"로 보여 준다.
            for (int i = 0; i < order.Count && i < 5; i++) normal.Add(seen[order[i]] > 1 ? order[i] + " ×" + seen[order[i]] : order[i]);
            int oddCount = odd.Count;
            odd.RemoveAll(delegate(string s) { return s.Length == 0; });
            string count = I18n.T("최근 ") + Days + I18n.T("일 동안 ") + b.Events.Count + I18n.T("개") + (b.Truncated ? I18n.T(" 이상") : "");
            if (oddCount > 0)
                return Item("evt-service", title, CheckStatus.Caution, count + I18n.T(" · 살펴볼 것 ") + oddCount + I18n.T("개: ") + string.Join(" / ", odd.ToArray()),
                    I18n.T("직접 설치한 프로그램의 서비스가 아니라면 '자동 실행' 화면에서 그 서비스와 파일을 확인하세요."), 6);
            return Item("evt-service", title, CheckStatus.Info, count + ": " + string.Join(", ", normal.ToArray()) + (order.Count > normal.Count ? I18n.T(" 외") : ""),
                I18n.T("최근에 설치하거나 업데이트한 프로그램의 서비스인지 확인하세요."), 6);
        }

        /// <summary>서비스 실행 경로가 수상한 이유. 평범하면 null.</summary>
        /// <summary>읽은 이벤트를 사건 묶기에 쓸 신호로 바꿉니다(시각 포함).</summary>
        public static List<Signal> Signals(EventBatch av, EventBatch logon, EventBatch svc, EventBatch clearedSystem, EventBatch clearedSecurity, EventBatch ps, Func<string, int> score, int cautionAt)
        {
            List<Signal> list = new List<Signal>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>();
            foreach (EventLite e in av.Events)
            {
                string name = e.Get("Threat Name") ?? "", key = name + "|" + e.When.ToString("yyyyMMddHH");
                if (IsTestDetection(name)) continue;                 // 무해한 시험 문자열(EICAR, AMSI 시험)은 사건 신호가 아님
                if (seen.ContainsKey(key)) continue;
                seen[key] = true;
                list.Add(new Signal(SignalKind.AvDetection, e.When, name, name + " " + (e.Get("Path") ?? "")));
            }
            foreach (EventLite e in svc.Events)
            {
                string name = e.Get("ServiceName") ?? "", path = e.Get("ImagePath") ?? "";
                string why = SuspiciousServicePath(path);
                list.Add(new Signal(why != null ? SignalKind.SuspiciousService : SignalKind.NewService, e.When, name, name + " — " + path + (why == null ? "" : " (" + why + ")")));
            }
            foreach (EventLite e in clearedSystem.Events)
            {
                string channel = e.Get("Channel").Length > 0 ? e.Get("Channel") : "System";
                list.Add(new Signal(SignalKind.LogCleared, e.When, channel, (channel + " " + e.Get("SubjectUserName")).Trim()));
            }
            foreach (EventLite e in clearedSecurity.Events) list.Add(new Signal(SignalKind.LogCleared, e.When, "Security", ("Security " + e.Get("SubjectUserName")).Trim()));
            // 네트워크·원격 로그온 실패가 한 시간에 10번 이상이면 신호 하나
            Dictionary<string, int> perHour = new Dictionary<string, int>();
            Dictionary<string, DateTime> firstAt = new Dictionary<string, DateTime>();
            foreach (EventLite e in logon.Events)
            {
                string type = e.Get("LogonType");
                if (type != "3" && type != "10") continue;
                string hour = e.When.ToString("yyyyMMddHH");
                int n;
                perHour.TryGetValue(hour, out n);
                perHour[hour] = n + 1;
                if (!firstAt.ContainsKey(hour) || e.When < firstAt[hour]) firstAt[hour] = e.When;
            }
            foreach (KeyValuePair<string, int> h in perHour)
                if (h.Value >= 10) list.Add(new Signal(SignalKind.LogonBurst, firstAt[h.Key], "logon", I18n.T("한 시간에 ") + h.Value + I18n.T("번")));
            if (score != null)
                foreach (EventLite e in ps.Events)
                {
                    string text = e.Get("ScriptBlockText") ?? "";
                    if (score(text) < cautionAt) continue;
                    list.Add(new Signal(SignalKind.SuspiciousScript, e.When, "PowerShell", text.Length > 80 ? text.Substring(0, 80) + "…" : text));
                }
            return list;
        }

        public static string SuspiciousServicePath(string imagePath)
        {
            string p = (imagePath ?? "").Trim().Trim('"').ToLowerInvariant();
            if (p.Length == 0) return null;
            string[] shells = { "cmd.exe", "cmd ", "%comspec%", "powershell", "pwsh", "mshta", "rundll32", "regsvr32", "wscript", "cscript" };
            foreach (string s in shells)
                if (p.StartsWith(s, StringComparison.Ordinal) || p.Contains("\\" + s)) return I18n.T("명령 해석기를 서비스로 등록");
            if (p.Contains("\\appdata\\") || p.Contains("\\temp\\") || p.Contains("\\tmp\\") || p.Contains("\\downloads\\") || p.Contains("\\users\\public\\")) return I18n.T("사용자·임시 폴더의 파일");
            if (p.StartsWith("\\\\", StringComparison.Ordinal) && !p.StartsWith("\\\\?\\", StringComparison.Ordinal)) return I18n.T("네트워크 경로의 파일");
            return null;
        }

        /// <summary>로그온 실패(4625). 네트워크·원격 데스크톱으로 들어온 실패가 많으면 암호를 맞혀 보려는 시도일 수 있습니다.</summary>
        public static HardeningItem LogonFailures(EventBatch b)
        {
            string title = I18n.T("로그온 실패 기록");
            if (!b.Ok) return Item("evt-logon", title, CheckStatus.Unknown, Unreadable(b), I18n.T("관리자 권한으로 다시 실행하면 보안 로그를 읽습니다."), 8);
            int remote = 0, local = 0;
            Dictionary<string, int> sources = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (EventLite e in b.Events)
            {
                string type = e.Get("LogonType");
                if (type == "3" || type == "10")
                {
                    remote++;
                    string ip = e.Get("IpAddress");
                    if (ip.Length == 0 || ip == "-") ip = e.Get("WorkstationName");
                    if (ip.Length == 0 || ip == "-") ip = I18n.T("출처 모름");
                    int n; sources.TryGetValue(ip, out n); sources[ip] = n + 1;
                }
                else local++;
            }
            string more = b.Truncated ? I18n.T(" 이상") : "";
            if (b.Events.Count == 0) return Item("evt-logon", title, CheckStatus.Good, I18n.T("최근 ") + LogonDays + I18n.T("일 동안 로그온 실패가 없습니다"), null, 8);
            string detail = I18n.T("최근 ") + LogonDays + I18n.T("일 동안 ") + b.Events.Count + I18n.T("번") + more + I18n.T(" (네트워크·원격 ") + remote + I18n.T(", 이 PC에서 직접 ") + local + ")";
            if (remote > 0)
            {
                List<KeyValuePair<string, int>> top = new List<KeyValuePair<string, int>>(sources);
                top.Sort(delegate(KeyValuePair<string, int> x, KeyValuePair<string, int> y) { return y.Value.CompareTo(x.Value); });
                List<string> names = new List<string>();
                for (int i = 0; i < top.Count && i < 3; i++) names.Add(top[i].Key + " " + top[i].Value + I18n.T("번"));
                detail += I18n.T(" · 출처: ") + string.Join(", ", names.ToArray());
            }
            string advice = I18n.T("모르는 주소에서 온 실패가 많다면 원격 데스크톱·파일 공유를 끄거나 방화벽으로 막고, 계정 암호를 바꾸세요.");
            if (remote >= 100) return Item("evt-logon", title, CheckStatus.Bad, detail, advice, 8);
            if (remote >= 10) return Item("evt-logon", title, CheckStatus.Caution, detail, advice, 8);
            return Item("evt-logon", title, CheckStatus.Info, detail, I18n.T("암호를 잘못 입력한 기록일 수 있습니다. 본인이 아닌 시각의 기록이 있으면 확인하세요."), 8);
        }

        /// <summary>
        /// 백신이 동작하는지 보려고 쓰는 무해한 시험 문자열의 탐지 이름인가(EICAR 시험 파일, AMSI 시험 문자열).
        /// 이 프로그램의 탐지 시험이나 사용자가 직접 한 시험에서 나오며, 실제 위협이 아닙니다.
        /// </summary>
        public static bool IsTestDetection(string threatName)
        {
            if (string.IsNullOrEmpty(threatName)) return false;
            return threatName.IndexOf("EICAR", StringComparison.OrdinalIgnoreCase) >= 0 || threatName.IndexOf("MpTest", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>
        /// Microsoft Defender가 남긴 탐지 기록(1116 탐지, 1117 조치). 다른 백신의 탐지 기록은 그 백신의 화면에서 봐야 합니다.
        /// </summary>
        /// <summary>백신 기록의 경로 앞머리("file:_", "amsi:_" …)를 떼고 첫 경로만 남깁니다.</summary>
        public static string PlainPath(string path)
        {
            string p = (path ?? "").Trim();
            int semi = p.IndexOf("; ", StringComparison.Ordinal);
            if (semi > 0) p = p.Substring(0, semi);
            int mark = p.IndexOf(":_", StringComparison.Ordinal);
            if (mark > 0 && mark <= 20)
            {
                bool letters = true;
                for (int i = 0; i < mark; i++) if (!char.IsLetter(p[i])) letters = false;
                if (letters) p = p.Substring(mark + 2);
            }
            return p;
        }

        /// <summary>
        /// 백신 기록의 경로 앞머리가 말하는 '어디서 걸렸나': file(파일), amsi(프로그램이 백신에 검사를 맡긴 내용), process, behavior …. 없으면 "".
        /// amsi일 때 뒤의 경로는 걸린 파일이 아니라 검사를 맡긴 프로그램입니다. 이것을 가리지 않으면 "그 프로그램이 탐지됐다"로 잘못 읽게 됩니다.
        /// </summary>
        public static string PathKind(string path)
        {
            string p = (path ?? "").Trim();
            int mark = p.IndexOf(":_", StringComparison.Ordinal);
            if (mark <= 0 || mark > 20) return "";
            for (int i = 0; i < mark; i++) if (!char.IsLetter(p[i])) return "";
            return p.Substring(0, mark).ToLowerInvariant();
        }

        public static HardeningItem AvDetections(EventBatch b)
        {
            string title = I18n.T("백신 탐지 기록 (Microsoft Defender)");
            string other = I18n.T("다른 백신을 쓰는 PC라면 그 백신의 탐지 기록 화면을 확인하세요.");
            if (b.Missing) return Item("evt-av", title, CheckStatus.Info, I18n.T("Defender 기록이 이 PC에 없음"), other, 8);
            if (!b.Ok) return Item("evt-av", title, CheckStatus.Unknown, Unreadable(b), other, 8);
            if (b.Events.Count == 0)
                return Item("evt-av", title, CheckStatus.Good, I18n.T("최근 ") + Days + I18n.T("일 동안 Defender의 탐지 기록이 없습니다(Defender가 꺼져 있었다면 기록도 없습니다)"), null, 8);
            List<string> seen = new List<string>();
            Dictionary<string, bool> names = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            // 이름별로 백신의 가장 최근 처리(1117 조치함 — 격리·제거·허용 등, 1118·1119 조치 실패)
            Dictionary<string, AvOutcome> acted = new Dictionary<string, AvOutcome>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> actionName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, DateTime> actedAt = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            foreach (EventLite e in b.Events)
            {
                if (e.Id != 1117 && e.Id != 1118 && e.Id != 1119) continue;
                string n = e.Get("Threat Name");
                DateTime at;
                if (actedAt.TryGetValue(n, out at) && at >= e.When) continue;
                actedAt[n] = e.When;
                acted[n] = ThreatNames.OutcomeOf(e.Id, e.Get("Action ID"));
                actionName[n] = e.Get("Action Name");
            }
            List<string> order = new List<string>();
            Dictionary<string, string> target = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> source = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int tests = 0;
            DateTime lastTest = DateTime.MinValue;
            foreach (EventLite e in b.Events)
            {
                string name = e.Get("Threat Name");
                if (IsTestDetection(name)) { tests++; if (e.When > lastTest) lastTest = e.When; continue; }
                if (name.Length == 0) name = I18n.T("이름 모름");
                if (names.ContainsKey(name)) continue;
                names[name] = true;
                order.Add(name);
                target[name] = PlainPath(e.Get("Path"));
                source[name] = PathKind(e.Get("Path"));
                if (seen.Count < 3) seen.Add(Day(e.When) + " " + name + (e.Get("Path").Length > 0 ? " — " + (source[name] == "amsi" ? I18n.T("검사를 맡긴 프로그램: ") : "") + Cut(PlainPath(e.Get("Path")), 80) : ""));
            }
            // 쉬운 말 풀이(이름마다): 무슨 뜻인지, 얼마나 확실한지, 백신이 처리했는지, 지금 할 일
            StringBuilder plain = new StringBuilder();
            for (int i = 0; i < order.Count && i < 5; i++)
            {
                if (plain.Length > 0) plain.Append("\r\n\r\n");
                plain.Append(ThreatNames.Explain(order[i], acted.ContainsKey(order[i]) ? acted[order[i]] : AvOutcome.None,
                    actionName.ContainsKey(order[i]) ? actionName[order[i]] : null, Cut(target[order[i]], 120), source[order[i]]));
            }
            string testNote = tests > 0 ? I18n.T("시험용 탐지 ") + tests + I18n.T("건(EICAR·AMSI 시험 문자열 — 백신이 동작하는지 보는 무해한 시험, 가장 최근 ") + Day(lastTest) + ")" : "";
            string cut = b.Truncated ? I18n.T(" · 기록이 많아 최근 것만 확인했습니다") : "";
            if (names.Count == 0)
                return Item("evt-av", title, b.Truncated ? CheckStatus.Info : CheckStatus.Good, I18n.T("최근 ") + Days + I18n.T("일 동안 실제 위협 탐지는 없고 ") + testNote + I18n.T("만 있습니다") + cut, null, 8);
            HardeningItem found = Item("evt-av", title, CheckStatus.Caution, I18n.T("최근 ") + Days + I18n.T("일 동안 탐지 ") + names.Count + I18n.T("종: ") + string.Join(" / ", seen.ToArray()) + (names.Count > seen.Count ? I18n.T(" 외") : "") + (tests > 0 ? I18n.T(" · 그 밖에 ") + testNote : "") + cut,
                I18n.T("Windows 보안의 '보호 기록'에서 그 항목이 격리·제거됐는지 확인하세요. 같은 파일이 다시 나타나면 받은 경로를 의심하세요.")
, 8);
            found.Plain = plain.ToString();       // 쉬운 말 풀이(상세 창과 '하나씩 살펴보기'에서 보여 줌)
            return found;
        }

        /// <summary>
        /// PowerShell이 스스로 "의심스러운 스크립트"로 표시한 기록(4104, 경고 수준).
        /// score는 스크립트 글에 이 프로그램의 명령줄 규칙을 적용한 점수입니다(규칙에 걸리면 주의로 올립니다).
        /// </summary>
        public static HardeningItem PowerShellWarnings(EventBatch b, Func<string, int> score, int cautionAt)
        {
            string title = I18n.T("의심 PowerShell 실행 기록");
            if (b.Missing) return Item("evt-ps", title, CheckStatus.Info, I18n.T("PowerShell 기록이 이 PC에 없음"), null, 4);
            if (!b.Ok) return Item("evt-ps", title, CheckStatus.Unknown, Unreadable(b), I18n.T("이벤트 뷰어의 PowerShell 운영 로그에서 이벤트 4104를 확인하세요."), 4);
            if (b.Events.Count == 0) return Item("evt-ps", title, CheckStatus.Good, I18n.T("최근 ") + Days + I18n.T("일 동안 PowerShell이 의심스럽다고 표시한 스크립트가 없습니다"), null, 4);
            int hits = 0;
            string sample = null;
            foreach (EventLite e in b.Events)
            {
                string text = e.Get("ScriptBlockText");
                int s = score == null ? 0 : score(text);
                if (s >= cautionAt) { hits++; if (sample == null) sample = Day(e.When) + " " + Cut(text, 110); }
            }
            string count = I18n.T("최근 ") + Days + I18n.T("일 동안 ") + b.Events.Count + I18n.T("건") + (b.Truncated ? I18n.T(" 이상") : "");
            if (hits > 0)
                return Item("evt-ps", title, CheckStatus.Caution, count + I18n.T(" · 이 프로그램의 규칙에도 걸린 것 ") + hits + I18n.T("건: ") + sample,
                    I18n.T("직접 실행한 스크립트가 아니라면 어떤 프로그램이 실행했는지 확인하세요. 관리 도구나 설치 프로그램도 이런 기록을 남깁니다."), 4);
            return Item("evt-ps", title, CheckStatus.Info, count + I18n.T(" — 관리 도구나 설치 프로그램도 이런 기록을 남깁니다"),
                I18n.T("모르는 시각에 실행된 것이 있으면 이벤트 뷰어에서 내용을 확인하세요."), 4);
        }
    }
}
