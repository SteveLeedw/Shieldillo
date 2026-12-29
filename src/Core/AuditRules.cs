// 점검 판단 로직: 자동 실행 항목, PC 설정(취약점), hosts 파일, 브라우저 확장, 성능, 종합 점수.
// 값을 읽어 오는 일은 Windows 폴더의 코드가 하고, 여기서는 읽은 값을 받아 판단만 합니다.
// Windows API를 쓰지 않으므로 어디서든 시험할 수 있습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Xml;

namespace SecurityCheck.Core
{
    // ====================================================================
    // 자동 실행 항목
    // ====================================================================

    public class TaskAction
    {
        public string Command;
        public string Arguments;
    }

    public class TaskInfo
    {
        public string Author = "";
        public bool Enabled = true;
        public bool Hidden;
        public bool HighestPrivileges;
        public string Triggers = "";
        public List<TaskAction> Actions = new List<TaskAction>();
    }

    public static class AutorunRules
    {
        /// <summary>다른 파일이나 명령을 대신 실행해 주는 Windows 기본 프로그램. 이 경우 실제로 실행되는 것은 인수 쪽입니다.</summary>
        static readonly string[] Hosts = {
            "rundll32", "regsvr32", "wscript", "cscript", "mshta", "powershell", "pwsh", "cmd", "msiexec", "conhost", "forfiles", "explorer"
        };

        public static bool IsHostProgram(string file)
        {
            string n = PathRules.FileName(file).ToLowerInvariant();
            if (n.EndsWith(".exe", StringComparison.Ordinal)) n = n.Substring(0, n.Length - 4);
            return Array.IndexOf(Hosts, n) >= 0;
        }

        /// <summary>명령줄의 인수를 따옴표를 지켜 나눕니다.</summary>
        public static List<string> SplitArgs(string args)
        {
            List<string> list = new List<string>();
            if (string.IsNullOrEmpty(args)) return list;
            StringBuilder cur = new StringBuilder();
            bool quoted = false;
            foreach (char ch in args)
            {
                if (ch == '"') { quoted = !quoted; continue; }
                if (!quoted && (ch == ' ' || ch == '\t'))
                {
                    if (cur.Length > 0) { list.Add(cur.ToString()); cur.Length = 0; }
                    continue;
                }
                cur.Append(ch);
            }
            if (cur.Length > 0) list.Add(cur.ToString());
            return list;
        }

        /// <summary>
        /// 실행 파일 이름을 전체 경로로 바꿉니다. 폴더가 없는 이름(예: "powershell.exe")은 searchDirs에서 찾습니다.
        /// 찾지 못하면 넘겨받은 값을 그대로 돌려줍니다.
        /// </summary>
        public static string ResolvePath(string file, IList<string> searchDirs, Func<string, bool> exists)
        {
            string f = Environment.ExpandEnvironmentVariables((file ?? "").Trim().Trim('"'));
            if (f.Length == 0) return "";
            bool hasDir = f.IndexOf('\\') >= 0 || f.IndexOf('/') >= 0;
            if (hasDir)
            {
                if (exists(f)) return f;
                if (PathRules.Extension(f).Length == 0 && exists(f + ".exe")) return f + ".exe";
                return f;
            }
            string[] names = PathRules.Extension(f).Length == 0 ? new string[] { f + ".exe", f + ".com", f + ".bat", f + ".cmd" } : new string[] { f };
            if (searchDirs != null)
                foreach (string d in searchDirs)
                {
                    if (string.IsNullOrEmpty(d)) continue;
                    foreach (string n in names)
                    {
                        string p = d.TrimEnd('\\', '/') + "\\" + n;
                        if (exists(p)) return p;
                    }
                }
            return f;
        }

        /// <summary>
        /// 대신 실행해 주는 프로그램(rundll32, wscript 등)의 인수에서 실제로 실행되는 파일을 찾습니다. 없으면 null.
        /// 예: rundll32.exe "C:\a\b.dll",Start  →  C:\a\b.dll
        /// </summary>
        public static string FindPayload(string arguments, Func<string, bool> exists)
        {
            foreach (string raw in SplitArgs(arguments))
            {
                string t = Environment.ExpandEnvironmentVariables(raw.Trim());
                if (t.Length < 4 || t[0] == '-' ) continue;
                if (t[0] == '/' && t.IndexOf('\\') < 0) continue;      // /c, /s 같은 옵션
                int comma = t.LastIndexOf(',');
                string noEntry = comma > 2 ? t.Substring(0, comma) : t;   // rundll32의 ",함수이름" 제거
                foreach (string c in new string[] { t, noEntry })
                {
                    if (c.IndexOf('\\') < 0 && c.IndexOf(':') < 0) continue;
                    if (c.IndexOf("://", StringComparison.Ordinal) >= 0) continue;
                    try { if (exists(c)) return c; } catch { }
                }
            }
            return null;
        }

        // ----- 작업 관리자의 "시작 앱" 켜기·끄기와 같은 방식(StartupApproved) -----

        /// <summary>StartupApproved 값이 "사용 안 함"인지. 값이 없으면 사용 중입니다.</summary>
        public static bool IsDisabledValue(byte[] v)
        {
            return v != null && v.Length > 0 && (v[0] & 1) == 1;
        }

        /// <summary>StartupApproved에 쓸 값(12바이트). 끌 때는 끈 시각을 함께 적습니다.</summary>
        public static byte[] MakeApprovedValue(bool enabled, DateTime nowUtc)
        {
            byte[] v = new byte[12];
            v[0] = (byte)(enabled ? 2 : 3);
            if (!enabled)
            {
                byte[] t = BitConverter.GetBytes(nowUtc.ToFileTimeUtc());
                Array.Copy(t, 0, v, 4, 8);
            }
            return v;
        }

        // ----- 예약 작업 XML -----

        /// <summary>작업 스케줄러의 작업 정의(XML)에서 실행 명령과 주요 설정을 읽습니다. 해석하지 못하면 null.</summary>
        public static TaskInfo ParseTaskXml(string xml)
        {
            if (string.IsNullOrEmpty(xml)) return null;
            try
            {
                XmlReaderSettings rs = new XmlReaderSettings();
                rs.DtdProcessing = DtdProcessing.Prohibit;
                rs.XmlResolver = null;
                XmlDocument doc = new XmlDocument();
                doc.XmlResolver = null;
                using (XmlReader r = XmlReader.Create(new StringReader(xml.TrimStart('\uFEFF')), rs)) doc.Load(r);
                TaskInfo t = new TaskInfo();
                t.Author = Text(doc, "//*[local-name()='RegistrationInfo']/*[local-name()='Author']");
                string en = Text(doc, "//*[local-name()='Settings']/*[local-name()='Enabled']");
                t.Enabled = !string.Equals(en, "false", StringComparison.OrdinalIgnoreCase);
                t.Hidden = string.Equals(Text(doc, "//*[local-name()='Settings']/*[local-name()='Hidden']"), "true", StringComparison.OrdinalIgnoreCase);
                t.HighestPrivileges = string.Equals(Text(doc, "//*[local-name()='Principal']/*[local-name()='RunLevel']"), "HighestAvailable", StringComparison.OrdinalIgnoreCase);
                XmlNode trig = doc.SelectSingleNode("//*[local-name()='Triggers']");
                if (trig != null)
                {
                    List<string> names = new List<string>();
                    foreach (XmlNode n in trig.ChildNodes)
                    {
                        if (n.NodeType != XmlNodeType.Element) continue;
                        string label = TriggerLabel(n.LocalName);
                        if (!names.Contains(label)) names.Add(label);
                    }
                    t.Triggers = string.Join(", ", names.ToArray());
                }
                XmlNodeList execs = doc.SelectNodes("//*[local-name()='Actions']/*[local-name()='Exec']");
                if (execs != null)
                    foreach (XmlNode e in execs)
                    {
                        TaskAction a = new TaskAction();
                        a.Command = Child(e, "Command");
                        a.Arguments = Child(e, "Arguments");
                        if (a.Command.Length > 0) t.Actions.Add(a);
                    }
                return t;
            }
            catch (XmlException) { return null; }
        }

        static string TriggerLabel(string name)
        {
            switch (name)
            {
                case "LogonTrigger": return I18n.T("로그온할 때");
                case "BootTrigger": return I18n.T("부팅할 때");
                case "CalendarTrigger": return I18n.T("정해진 시각");
                case "TimeTrigger": return I18n.T("정해진 시각");
                case "IdleTrigger": return I18n.T("쉬는 동안");
                case "EventTrigger": return I18n.T("이벤트 발생 시");
                case "RegistrationTrigger": return I18n.T("등록될 때");
                case "SessionStateChangeTrigger": return I18n.T("세션 상태 변경 시");
                default: return name;
            }
        }

        static string Text(XmlDocument doc, string xpath)
        {
            XmlNode n = doc.SelectSingleNode(xpath);
            return n == null ? "" : (n.InnerText ?? "").Trim();
        }

        static string Child(XmlNode parent, string localName)
        {
            foreach (XmlNode n in parent.ChildNodes)
                if (n.NodeType == XmlNodeType.Element && n.LocalName == localName) return (n.InnerText ?? "").Trim();
            return "";
        }

        // ----- 판정 -----

        /// <summary>
        /// 항목 하나를 판정합니다: 대상 파일의 점검 점수 + 명령줄 규칙 + 수집 단계에서 붙인 신호(e.Hits).
        /// e.Hits에는 수집 단계의 신호만 들어 있어야 하며, 명령줄 신호는 여기서 계산해 근거에만 적습니다.
        /// </summary>
        public static void Evaluate(AutorunEntry e, IList<DetectRule> rules)
        {
            int score = 0;
            List<string> why = new List<string>();
            if (!string.IsNullOrEmpty(e.Info)) why.Add(e.Info);
            foreach (HeuristicHit h in e.Hits) { score += h.Points; why.Add(h.ToString()); }
            foreach (HeuristicHit h in Heuristics.AnalyzeCommandLine(e.Command, rules)) { score += h.Points; why.Add(I18n.T("명령줄: ") + h.ToString()); }
            if (e.File != null)
            {
                score += e.File.Score;
                foreach (string r in e.File.Reasons)
                    if (!r.StartsWith(I18n.T("백신 검사를 하지 못함"), StringComparison.Ordinal)) why.Add(I18n.T("대상 파일: ") + r);
            }
            else if (e.TargetMissing) why.Add(I18n.T("대상 파일이 없음(프로그램을 지운 뒤 남은 흔적일 수 있음)"));
            else if (string.IsNullOrEmpty(e.TargetPath)) why.Add(I18n.T("실행 파일을 특정할 수 없는 명령"));
            if (score > 100) score = 100;
            e.Score = score;
            e.Verdict = score >= Scoring.DangerAt ? Verdict.Danger : score >= Scoring.CautionAt ? Verdict.Caution : Verdict.Safe;
            e.Reasons = why;
        }

        /// <summary>기준 목록에 없던 항목에 IsNew를 표시하고 그 수를 돌려줍니다. 기준이 없으면(null) 표시하지 않습니다.</summary>
        public static int MarkNew(IList<AutorunEntry> entries, IDictionary<string, bool> baseline)
        {
            int n = 0;
            foreach (AutorunEntry e in entries)
            {
                e.IsNew = baseline != null && !baseline.ContainsKey(e.Id);
                if (e.IsNew) n++;
            }
            return n;
        }

        public static Dictionary<string, bool> LoadBaseline(string path)
        {
            if (!File.Exists(path)) return null;
            Dictionary<string, bool> d = new Dictionary<string, bool>(StringComparer.Ordinal);
            foreach (string line in File.ReadAllLines(path, Encoding.UTF8))
                if (line.Length > 0) d[line] = true;
            return d;
        }

        public static void SaveBaseline(string path, IList<AutorunEntry> entries)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            List<string> lines = new List<string>();
            foreach (AutorunEntry e in entries) lines.Add(e.Id.Replace("\r", " ").Replace("\n", " "));
            File.WriteAllLines(path, lines.ToArray(), new UTF8Encoding(false));
        }
    }

    // ====================================================================
    // hosts 파일
    // ====================================================================

    public class HostsEntry
    {
        public string Ip;
        public string Host;
        public CheckStatus Status;   // Good = 문제 없음
        public string Why;
    }

    public static class HostsAnalyzer
    {
        // 보안 업데이트를 막으려고 악성코드가 hosts에 자주 넣는 주소
        static readonly string[] SecurityDomains = {
            "windowsupdate.com", "update.microsoft.com", "download.microsoft.com", "wdcp.microsoft.com", "definitionupdates.microsoft.com",
            "ahnlab.com", "v3.co.kr", "estsecurity.com", "alyac.com", "kaspersky.com", "symantec.com", "norton.com", "mcafee.com",
            "avast.com", "avg.com", "bitdefender.com", "eset.com", "malwarebytes.com", "trendmicro.com", "sophos.com", "virustotal.com"
        };
        // 가짜 사이트로 돌리면 피해가 큰 주소(파밍)
        static readonly string[] SensitiveDomains = {
            "microsoft.com", "live.com", "google.com", "naver.com", "daum.net", "kakao.com", "apple.com", "icloud.com", "paypal.com",
            "kbstar.com", "shinhan.com", "wooribank.com", "hanabank.com", "kebhana.com", "nonghyup.com", "ibk.co.kr", "kdb.co.kr",
            "kakaobank.com", "tossbank.com", "toss.im", "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com",
            "facebook.com", "instagram.com", "amazon.com", "coupang.com", "github.com", "binance.com", "upbit.com", "coinbase.com", "robinhood.com"
        };

        static bool Matches(string host, string[] domains)
        {
            foreach (string d in domains)
                if (host == d || host.EndsWith("." + d, StringComparison.Ordinal)) return true;
            return false;
        }

        public static bool IsLoopbackOrNull(string ip)
        {
            return ip == "0.0.0.0" || ip == "::" || ip == "::1" || ip.StartsWith("127.", StringComparison.Ordinal);
        }

        public static bool IsPrivate(string ip)
        {
            if (ip.StartsWith("10.", StringComparison.Ordinal) || ip.StartsWith("192.168.", StringComparison.Ordinal) || ip.StartsWith("169.254.", StringComparison.Ordinal)) return true;
            if (ip.StartsWith("172.", StringComparison.Ordinal))
            {
                string[] p = ip.Split('.');
                int second;
                if (p.Length > 1 && int.TryParse(p[1], out second) && second >= 16 && second <= 31) return true;
            }
            string l = ip.ToLowerInvariant();
            return l.StartsWith("fe80:", StringComparison.Ordinal) || l.StartsWith("fc", StringComparison.Ordinal) || l.StartsWith("fd", StringComparison.Ordinal);
        }

        /// <summary>hosts 파일 내용에서 주석을 뺀 항목을 뽑고, 항목마다 문제가 있는지 판단합니다.</summary>
        public static List<HostsEntry> Analyze(string text)
        {
            List<HostsEntry> list = new List<HostsEntry>();
            if (text == null) return list;
            foreach (string raw in text.Replace("\r", "").Split('\n'))
            {
                string line = raw;
                int hash = line.IndexOf('#');
                if (hash >= 0) line = line.Substring(0, hash);
                string[] parts = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                string ip = parts[0];
                for (int i = 1; i < parts.Length; i++)
                {
                    string host = parts[i].ToLowerInvariant().TrimEnd('.');
                    HostsEntry e = new HostsEntry();
                    e.Ip = ip;
                    e.Host = host;
                    bool sink = IsLoopbackOrNull(ip);
                    if (host == "localhost" || host.EndsWith(".localhost", StringComparison.Ordinal) || host.EndsWith(".local", StringComparison.Ordinal) || host.EndsWith(".internal", StringComparison.Ordinal))
                    {
                        e.Status = CheckStatus.Good;
                    }
                    else if (Matches(host, SecurityDomains))
                    {
                        e.Status = CheckStatus.Bad;
                        e.Why = sink ? I18n.T("보안 업데이트·백신 사이트 접속을 막는 항목") : I18n.T("보안 업데이트·백신 사이트를 다른 주소로 돌리는 항목");
                    }
                    else if (!sink && Matches(host, SensitiveDomains))
                    {
                        e.Status = CheckStatus.Bad;
                        e.Why = I18n.T("주요 사이트를 다른 주소로 돌리는 항목(가짜 사이트 유도 의심)");
                    }
                    else if (sink)
                    {
                        e.Status = CheckStatus.Good;   // 광고 차단용으로 흔히 쓰는 방식
                    }
                    else if (IsPrivate(ip))
                    {
                        e.Status = CheckStatus.Info;
                        e.Why = I18n.T("내부 주소로 연결하는 항목");
                    }
                    else
                    {
                        e.Status = CheckStatus.Caution;
                        e.Why = I18n.T("사이트를 지정한 외부 주소로 돌리는 항목");
                    }
                    list.Add(e);
                }
            }
            return list;
        }
    }

    // ====================================================================
    // PC 설정(취약점) 판단
    // ====================================================================

    public class AvProductInfo
    {
        public string Name;
        public bool RealTimeOn;
        public bool UpToDate;
        public uint State;
    }

    public static class HardeningRules
    {
        static HardeningItem Item(string id, string area, string title, CheckStatus status, string detail, string advice, string open, int weight)
        {
            HardeningItem h = new HardeningItem();
            h.Id = id; h.Area = area; h.Title = title; h.Status = status; h.Detail = detail; h.Advice = advice; h.OpenCommand = open; h.Weight = weight;
            return h;
        }

        static string V(int? v) { return v.HasValue ? v.Value.ToString() : I18n.T("값 없음"); }

        public static HardeningItem Antivirus(IList<AvProductInfo> products, string queryError)
        {
            string title = I18n.T("백신 실시간 보호");
            if (queryError != null) return Item("av", I18n.T("악성코드 방어"), title, CheckStatus.Unknown, I18n.T("보안 센터 조회 불가: ") + queryError, I18n.T("Windows 보안 앱에서 바이러스 및 위협 방지 상태를 확인하세요."), "ms-settings:windowsdefender", 25);
            List<string> on = new List<string>(), stale = new List<string>(), all = new List<string>();
            foreach (AvProductInfo p in products)
            {
                all.Add(p.Name + (p.RealTimeOn ? I18n.T(" 켜짐") : I18n.T(" 꺼짐")));
                if (p.RealTimeOn) { on.Add(p.Name); if (!p.UpToDate) stale.Add(p.Name); }
            }
            string detail = all.Count == 0 ? I18n.T("등록된 백신 없음") : string.Join(", ", all.ToArray());
            if (on.Count == 0)
                return Item("av", I18n.T("악성코드 방어"), title, CheckStatus.Bad, detail, I18n.T("실시간 보호가 켜진 백신이 없습니다. Windows 보안에서 실시간 보호를 켜거나 백신을 설치하세요."), "ms-settings:windowsdefender", 25);
            if (stale.Count == on.Count)
                return Item("av", I18n.T("악성코드 방어"), title, CheckStatus.Caution, detail + I18n.T(" — 진단 데이터가 오래됨"), I18n.T("백신의 엔진·진단 데이터를 업데이트하세요."), "ms-settings:windowsdefender", 25);
            return Item("av", I18n.T("악성코드 방어"), title, CheckStatus.Good, detail, null, "ms-settings:windowsdefender", 25);
        }

        public static HardeningItem Firewall(int? domain, int? priv, int? pub, bool otherFirewallOn)
        {
            string title = I18n.T("Windows 방화벽");
            string detail = I18n.T("도메인 ") + OnOff(domain) + I18n.T(", 개인 ") + OnOff(priv) + I18n.T(", 공용 ") + OnOff(pub) + (otherFirewallOn ? I18n.T(" · 다른 방화벽 제품 사용 중") : "");
            if (!domain.HasValue && !priv.HasValue && !pub.HasValue)
                return Item("fw", I18n.T("네트워크"), title, CheckStatus.Unknown, I18n.T("설정을 읽지 못함"), I18n.T("Windows 보안의 방화벽 및 네트워크 보호에서 확인하세요."), "firewall.cpl", 15);
            bool pubOff = pub == 0, privOff = priv == 0;
            if ((pubOff || privOff) && !otherFirewallOn)
                return Item("fw", I18n.T("네트워크"), title, pubOff ? CheckStatus.Bad : CheckStatus.Caution, detail, I18n.T("꺼져 있는 네트워크 종류의 방화벽을 켜세요. 공용 네트워크(카페·공항 와이파이)에서 특히 위험합니다."), "firewall.cpl", 15);
            return Item("fw", I18n.T("네트워크"), title, CheckStatus.Good, detail, null, "firewall.cpl", 15);
        }

        static string OnOff(int? v) { return !v.HasValue ? I18n.T("확인 불가") : v.Value != 0 ? I18n.T("켜짐") : I18n.T("꺼짐"); }

        public static HardeningItem Uac(int? enableLua, int? consentAdmin)
        {
            string title = I18n.T("사용자 계정 컨트롤(UAC)");
            string detail = "EnableLUA=" + V(enableLua) + ", ConsentPromptBehaviorAdmin=" + V(consentAdmin);
            const string open = "useraccountcontrolsettings.exe";
            if (enableLua == 0)
                return Item("uac", I18n.T("계정"), title, CheckStatus.Bad, detail + I18n.T(" — 꺼져 있음"), I18n.T("UAC가 꺼져 있으면 프로그램이 확인 없이 관리자 권한을 얻습니다. 기본 수준으로 켜세요."), open, 15);
            if (consentAdmin == 0)
                return Item("uac", I18n.T("계정"), title, CheckStatus.Caution, detail + I18n.T(" — 확인 창 없이 승격"), I18n.T("알림 수준이 '알리지 않음'입니다. 기본 수준(앱이 변경하려 할 때 알림)으로 올리세요."), open, 15);
            if (!enableLua.HasValue)
                return Item("uac", I18n.T("계정"), title, CheckStatus.Unknown, detail, null, open, 15);
            return Item("uac", I18n.T("계정"), title, CheckStatus.Good, detail, null, open, 15);
        }

        public static HardeningItem Updates(DateTime? latestInstalled, DateTime today, bool autoUpdateDisabled, bool rebootPending)
        {
            string title = I18n.T("Windows 업데이트");
            const string open = "ms-settings:windowsupdate";
            string extra = (autoUpdateDisabled ? I18n.T(" · 자동 업데이트가 정책으로 꺼져 있음") : "") + (rebootPending ? I18n.T(" · 설치를 마치려면 재시작 필요") : "");
            if (!latestInstalled.HasValue)
                return Item("wu", I18n.T("업데이트"), title, autoUpdateDisabled ? CheckStatus.Caution : CheckStatus.Unknown, I18n.T("마지막 업데이트 날짜를 확인하지 못함") + extra, I18n.T("설정 > Windows 업데이트에서 최신 상태인지 확인하세요."), open, 15);
            int days = (int)(today.Date - latestInstalled.Value.Date).TotalDays;
            string detail = I18n.T("마지막 업데이트 설치: ") + latestInstalled.Value.ToString("yyyy-MM-dd") + " (" + days + I18n.T("일 전)") + extra;
            if (days > 90) return Item("wu", I18n.T("업데이트"), title, CheckStatus.Bad, detail, I18n.T("석 달 넘게 보안 업데이트가 설치되지 않았습니다. 지금 업데이트를 확인하세요."), open, 15);
            if (days > 45 || autoUpdateDisabled) return Item("wu", I18n.T("업데이트"), title, CheckStatus.Caution, detail, I18n.T("보안 업데이트는 매달 나옵니다. 업데이트를 확인하세요."), open, 15);
            if (rebootPending) return Item("wu", I18n.T("업데이트"), title, CheckStatus.Info, detail, I18n.T("PC를 재시작하면 업데이트 설치가 끝납니다."), open, 15);
            return Item("wu", I18n.T("업데이트"), title, CheckStatus.Good, detail, null, open, 15);
        }

        /// <summary>Windows 11 버전별 지원 종료일(Home·Pro 기준, Microsoft 수명 주기 문서). 빌드 번호, 버전, 종료일.</summary>
        static readonly object[] Win11Lifecycle = {
            22000, "21H2", new DateTime(2023, 10, 10),
            22621, "22H2", new DateTime(2024, 10, 8),
            22631, "23H2", new DateTime(2025, 11, 11),
            26100, "24H2", new DateTime(2026, 10, 13),
            26200, "25H2", new DateTime(2027, 10, 12),
            28000, "26H1", new DateTime(2028, 3, 14)
        };

        public static HardeningItem OsSupport(int build, DateTime today)
        {
            string title = I18n.T("Windows 버전 지원 상태");
            const string open = "ms-settings:about";
            if (build <= 0) return Item("os", I18n.T("업데이트"), title, CheckStatus.Unknown, I18n.T("빌드 번호를 읽지 못함"), null, open, 10);
            if (build < 10240) return Item("os", I18n.T("업데이트"), title, CheckStatus.Bad, I18n.T("빌드 ") + build + I18n.T(" — 지원이 끝난 Windows"), I18n.T("보안 업데이트가 나오지 않는 Windows입니다. 지원 중인 Windows로 올리세요."), open, 10);
            if (build < 22000)
                return Item("os", I18n.T("업데이트"), title, CheckStatus.Caution, I18n.T("빌드 ") + build + I18n.T(" — Windows 10(2025-10-14 지원 종료)"),
                    I18n.T("확장 보안 업데이트(ESU)에 등록하지 않았다면 보안 업데이트가 나오지 않습니다. ESU 등록 또는 Windows 11 업그레이드를 검토하세요."), open, 10);
            for (int i = 0; i + 2 < Win11Lifecycle.Length; i += 3)
            {
                if ((int)Win11Lifecycle[i] != build) continue;
                string ver = (string)Win11Lifecycle[i + 1];
                DateTime end = (DateTime)Win11Lifecycle[i + 2];
                string detail = "Windows 11 " + ver + I18n.T(" (빌드 ") + build + I18n.T(") — Home·Pro 지원 종료일 ") + end.ToString("yyyy-MM-dd") + I18n.T(" (Enterprise·Education은 약 1년 더 김)");
                if (today.Date > end) return Item("os", I18n.T("업데이트"), title, CheckStatus.Caution, detail, I18n.T("Home·Pro라면 이 버전의 보안 업데이트가 끝났습니다. Windows 업데이트에서 최신 버전으로 올리세요."), "ms-settings:windowsupdate", 10);
                if ((end - today.Date).TotalDays <= 60) return Item("os", I18n.T("업데이트"), title, CheckStatus.Info, detail, I18n.T("지원 종료가 가깝습니다. 최신 버전으로 올릴 준비를 하세요."), "ms-settings:windowsupdate", 10);
                return Item("os", I18n.T("업데이트"), title, CheckStatus.Good, detail, null, open, 10);
            }
            return Item("os", I18n.T("업데이트"), title, CheckStatus.Unknown, I18n.T("빌드 ") + build + I18n.T(" — 이 프로그램의 지원 종료일 목록에 없는 빌드(Insider Preview이거나 이 프로그램보다 새 버전)"), I18n.T("설정 > 시스템 > 정보에서 버전을 확인하세요."), open, 10);
        }

        public static HardeningItem Smb1(int? serverSmb1, int? clientDriverStart)
        {
            string title = I18n.T("오래된 파일 공유 방식(SMBv1)");
            string detail = I18n.T("서버 SMB1=") + V(serverSmb1) + I18n.T(", 클라이언트 드라이버 시작 유형=") + (clientDriverStart.HasValue ? clientDriverStart.Value.ToString() : I18n.T("설치 안 됨"));
            bool client = clientDriverStart.HasValue && clientDriverStart.Value != 4;
            if (serverSmb1 == 1 || client)
                return Item("smb1", I18n.T("네트워크"), title, CheckStatus.Bad, detail + I18n.T(" — 사용 중"), I18n.T("SMBv1은 워너크라이 같은 랜섬웨어가 퍼지는 통로였습니다. Windows 기능 켜기/끄기에서 'SMB 1.0/CIFS 파일 공유 지원'을 끄세요."), "optionalfeatures.exe", 10);
            return Item("smb1", I18n.T("네트워크"), title, CheckStatus.Good, detail + I18n.T(" — 사용 안 함"), null, "optionalfeatures.exe", 10);
        }

        public static HardeningItem RemoteDesktop(int? denyConnections, int? nla)
        {
            string title = I18n.T("원격 데스크톱");
            const string open = "ms-settings:remotedesktop";
            if (!denyConnections.HasValue) return Item("rdp", I18n.T("네트워크"), title, CheckStatus.Unknown, I18n.T("설정을 읽지 못함"), null, open, 8);
            if (denyConnections.Value != 0) return Item("rdp", I18n.T("네트워크"), title, CheckStatus.Good, I18n.T("꺼져 있음"), null, open, 8);
            if (nla == 0) return Item("rdp", I18n.T("네트워크"), title, CheckStatus.Bad, I18n.T("켜져 있음 · 네트워크 수준 인증(NLA) 꺼짐"), I18n.T("원격 데스크톱을 쓰지 않으면 끄고, 쓴다면 네트워크 수준 인증을 켜세요."), open, 12);
            return Item("rdp", I18n.T("네트워크"), title, CheckStatus.Caution, I18n.T("켜져 있음 · 네트워크 수준 인증 ") + (nla.HasValue ? I18n.T("켜짐") : I18n.T("확인 불가")), I18n.T("원격 데스크톱은 무차별 암호 대입 공격의 주요 대상입니다. 쓰지 않으면 끄세요."), open, 8);
        }

        public static HardeningItem RemoteAssistance(int? allow)
        {
            string title = I18n.T("원격 지원");
            if (allow == 1) return Item("ra", I18n.T("네트워크"), title, CheckStatus.Info, I18n.T("허용됨"), I18n.T("원격 지원을 쓰지 않으면 시스템 속성 > 원격 탭에서 끄세요."), "SystemPropertiesRemote.exe", 2);
            return Item("ra", I18n.T("네트워크"), title, allow.HasValue ? CheckStatus.Good : CheckStatus.Unknown, allow.HasValue ? I18n.T("꺼져 있음") : I18n.T("설정을 읽지 못함"), null, "SystemPropertiesRemote.exe", 2);
        }

        /// <summary>공유 폴더: 이 PC의 폴더를 네트워크의 다른 PC가 열 수 있는 상태인지. C$ 같은 관리 공유는 세지 않습니다.</summary>
        public static HardeningItem Shares(IList<ShareInfo> shares, string queryError)
        {
            string title = I18n.T("공유 폴더");
            const string open = "fsmgmt.msc";
            if (queryError != null || shares == null) return Item("shares", I18n.T("네트워크"), title, CheckStatus.Unknown, I18n.T("공유 목록 조회 불가") + (queryError == null ? "" : ": " + queryError), null, open, 6);
            if (shares.Count == 0) return Item("shares", I18n.T("네트워크"), title, CheckStatus.Good, I18n.T("공유 폴더 없음"), null, open, 6);
            List<string> names = new List<string>();
            foreach (ShareInfo x in shares) names.Add(x.Name + " (" + x.Path + ")");
            return Item("shares", I18n.T("네트워크"), title, CheckStatus.Caution, I18n.T("공유 중 ") + shares.Count + I18n.T("개: ") + string.Join(", ", names.ToArray()),
                I18n.T("같은 네트워크의 다른 PC가 이 폴더를 열 수 있습니다. 랜섬웨어가 퍼지는 통로가 되기도 합니다. 쓰지 않는 공유는 해제하세요."), open, 6);
        }

        public static HardeningItem Accounts(bool? guestEnabled, IList<string> noPasswordRequired, string queryError)
        {
            string title = I18n.T("로컬 계정");
            const string open = "ms-settings:otherusers";
            if (queryError != null) return Item("acct", I18n.T("계정"), title, CheckStatus.Unknown, I18n.T("계정 목록 조회 불가: ") + queryError, null, open, 10);
            if (guestEnabled == true)
                return Item("acct", I18n.T("계정"), title, CheckStatus.Bad, I18n.T("Guest 계정이 켜져 있음"), I18n.T("Guest 계정은 암호 없이 로그온할 수 있습니다. 쓰지 않으면 끄세요."), open, 10);
            if (noPasswordRequired != null && noPasswordRequired.Count > 0)
                return Item("acct", I18n.T("계정"), title, CheckStatus.Caution, I18n.T("암호 없이도 쓸 수 있게 설정된 계정: ") + string.Join(", ", new List<string>(noPasswordRequired).ToArray()),
                    I18n.T("이 계정에 암호가 걸려 있는지 확인하세요(암호가 실제로 비어 있는지는 이 점검으로 알 수 없습니다)."), open, 6);
            return Item("acct", I18n.T("계정"), title, CheckStatus.Good, I18n.T("Guest 꺼짐, 모든 사용 중 계정에 암호 필요"), null, open, 10);
        }

        public static HardeningItem Autoplay(int? noDriveTypeAutoRun, int? disableAutoplay)
        {
            string title = I18n.T("USB·디스크 자동 실행");
            const string open = "ms-settings:autoplay";
            bool off = disableAutoplay == 1 || (noDriveTypeAutoRun.HasValue && (noDriveTypeAutoRun.Value & 0xFF) == 0xFF);
            string detail = "NoDriveTypeAutoRun=" + (noDriveTypeAutoRun.HasValue ? "0x" + noDriveTypeAutoRun.Value.ToString("X") : I18n.T("값 없음")) + ", DisableAutoplay=" + V(disableAutoplay);
            if (off) return Item("autoplay", I18n.T("장치"), title, CheckStatus.Good, detail + I18n.T(" — 자동 실행 꺼짐"), null, open, 3);
            return Item("autoplay", I18n.T("장치"), title, CheckStatus.Info, detail + I18n.T(" — 자동 실행 켜짐(기본값)"), I18n.T("모르는 USB를 꽂았을 때 자동으로 열리지 않게 하려면 설정 > Bluetooth 및 장치 > 자동 실행에서 끄세요."), open, 3);
        }

        public static HardeningItem SecureBoot(int? enabled)
        {
            string title = I18n.T("보안 부팅(Secure Boot)");
            if (!enabled.HasValue) return Item("sboot", I18n.T("장치"), title, CheckStatus.Unknown, I18n.T("값 없음(구형 BIOS 방식이거나 확인 불가)"), null, "msinfo32.exe", 5);
            if (enabled.Value == 1) return Item("sboot", I18n.T("장치"), title, CheckStatus.Good, I18n.T("켜져 있음"), null, "msinfo32.exe", 5);
            return Item("sboot", I18n.T("장치"), title, CheckStatus.Caution, I18n.T("꺼져 있음"), I18n.T("보안 부팅은 부팅 단계에 숨는 악성코드(부트킷)를 막습니다. 메인보드(UEFI) 설정에서 켤 수 있습니다."), "msinfo32.exe", 5);
        }

        public static HardeningItem BitLocker(int? protection, string error)
        {
            string title = I18n.T("시스템 드라이브 암호화(BitLocker)");
            const string open = "control.exe /name Microsoft.BitLockerDriveEncryption";
            if (!protection.HasValue) return Item("bitlocker", I18n.T("장치"), title, CheckStatus.Unknown, I18n.T("확인 불가") + (error == null ? "" : " (" + error + ")"), null, open, 3);
            switch (protection.Value)
            {
                case 1: case 3: case 6: return Item("bitlocker", I18n.T("장치"), title, CheckStatus.Good, I18n.T("암호화 켜짐(상태값 ") + protection.Value + ")", null, open, 3);
                case 5: return Item("bitlocker", I18n.T("장치"), title, CheckStatus.Caution, I18n.T("암호화 보호가 일시 중단됨(상태값 5)"), I18n.T("BitLocker 보호를 다시 시작하세요."), open, 3);
                default: return Item("bitlocker", I18n.T("장치"), title, CheckStatus.Info, I18n.T("암호화 꺼짐(상태값 ") + protection.Value + ")", I18n.T("노트북처럼 잃어버릴 수 있는 PC라면 드라이브 암호화를 켜 두는 것이 좋습니다."), open, 3);
            }
        }

        public static HardeningItem SmartScreen(string explorerValue, int? policyValue)
        {
            string title = I18n.T("SmartScreen(내려받은 파일 평판 검사)");
            const string open = "ms-settings:windowsdefender";
            string detail = "SmartScreenEnabled=" + (string.IsNullOrEmpty(explorerValue) ? I18n.T("값 없음(기본값)") : explorerValue) + I18n.T(", 정책=") + V(policyValue);
            if (policyValue == 0 || string.Equals(explorerValue, "Off", StringComparison.OrdinalIgnoreCase))
                return Item("smartscreen", I18n.T("악성코드 방어"), title, CheckStatus.Bad, detail + I18n.T(" — 꺼져 있음"), I18n.T("SmartScreen은 처음 보는 실행 파일을 열 때 경고합니다. Windows 보안 > 앱 및 브라우저 컨트롤에서 켜세요."), open, 8);
            return Item("smartscreen", I18n.T("악성코드 방어"), title, CheckStatus.Good, detail, null, open, 8);
        }

        public static HardeningItem PowerShellPolicy(string machine, string user)
        {
            string title = I18n.T("PowerShell 스크립트 실행 정책");
            string detail = I18n.T("컴퓨터=") + (string.IsNullOrEmpty(machine) ? I18n.T("값 없음(기본값)") : machine) + I18n.T(", 사용자=") + (string.IsNullOrEmpty(user) ? I18n.T("값 없음") : user);
            foreach (string v in new string[] { machine, user })
                if (string.Equals(v, "Unrestricted", StringComparison.OrdinalIgnoreCase) || string.Equals(v, "Bypass", StringComparison.OrdinalIgnoreCase))
                    return Item("pspolicy", I18n.T("악성코드 방어"), title, CheckStatus.Caution, detail, I18n.T("모든 스크립트가 확인 없이 실행됩니다. 개발 용도가 아니면 RemoteSigned로 바꾸세요: Set-ExecutionPolicy RemoteSigned"), null, 4);
            return Item("pspolicy", I18n.T("악성코드 방어"), title, CheckStatus.Good, detail, null, null, 4);
        }

        public static HardeningItem WDigest(int? useLogonCredential)
        {
            string title = I18n.T("메모리에 암호 평문 보관(WDigest)");
            if (useLogonCredential == 1)
                return Item("wdigest", I18n.T("계정"), title, CheckStatus.Bad, I18n.T("UseLogonCredential=1 — 켜져 있음"), I18n.T("로그온 암호가 메모리에 평문으로 남습니다. 공격자가 암호를 빼내려고 켜는 설정입니다. 직접 켠 것이 아니라면 PC 전체를 정밀 검사하세요."), null, 10);
            return Item("wdigest", I18n.T("계정"), title, CheckStatus.Good, "UseLogonCredential=" + V(useLogonCredential) + I18n.T(" — 꺼져 있음"), null, null, 10);
        }

        public static HardeningItem LsaProtection(int? runAsPpl)
        {
            string title = I18n.T("로그온 정보 보호(LSA 보호)");
            if (runAsPpl.HasValue && runAsPpl.Value != 0) return Item("lsa", I18n.T("계정"), title, CheckStatus.Good, "RunAsPPL=" + runAsPpl.Value + I18n.T(" — 켜져 있음"), null, "ms-settings:windowsdefender", 2);
            return Item("lsa", I18n.T("계정"), title, CheckStatus.Info, "RunAsPPL=" + V(runAsPpl) + I18n.T(" — 꺼져 있음"), I18n.T("Windows 보안 > 장치 보안 > 코어 격리에서 '로컬 보안 기관 보호'를 켜면 암호 탈취 도구를 막는 데 도움이 됩니다."), "ms-settings:windowsdefender", 2);
        }

        public static HardeningItem Hosts(IList<HostsEntry> entries, string readError)
        {
            string title = I18n.T("hosts 파일(사이트 주소 바꿔치기)");
            const string open = "explorer.exe /select,%WINDIR%\\System32\\drivers\\etc\\hosts";
            if (readError != null) return Item("hosts", I18n.T("네트워크"), title, CheckStatus.Unknown, I18n.T("읽지 못함: ") + readError, null, open, 15);
            List<string> bad = new List<string>(), caution = new List<string>();
            int info = 0;
            foreach (HostsEntry e in entries)
            {
                if (e.Status == CheckStatus.Bad) bad.Add(e.Host + " → " + e.Ip + " (" + e.Why + ")");
                else if (e.Status == CheckStatus.Caution) caution.Add(e.Host + " → " + e.Ip);
                else if (e.Status == CheckStatus.Info) info++;
            }
            string count = I18n.T("항목 ") + entries.Count + I18n.T("개");
            if (bad.Count > 0)
                return Item("hosts", I18n.T("네트워크"), title, CheckStatus.Bad, count + I18n.T(" · 문제 항목: ") + Join(bad, 5), I18n.T("직접 넣은 것이 아니라면 hosts 파일에서 해당 줄을 지우고 PC를 정밀 검사하세요."), open, 15);
            if (caution.Count > 0)
                return Item("hosts", I18n.T("네트워크"), title, CheckStatus.Caution, count + I18n.T(" · 외부 주소로 돌리는 항목: ") + Join(caution, 5), I18n.T("직접 넣은 항목인지 확인하세요."), open, 6);
            return Item("hosts", I18n.T("네트워크"), title, CheckStatus.Good, count + (info > 0 ? I18n.T(" · 내부 주소 항목 ") + info + I18n.T("개") : "") + I18n.T(" · 의심 항목 없음"), null, open, 15);
        }

        static string Join(List<string> items, int max)
        {
            if (items.Count <= max) return string.Join("; ", items.ToArray());
            return string.Join("; ", items.GetRange(0, max).ToArray()) + I18n.T(" 외 ") + (items.Count - max) + I18n.Pick("개", " more");
        }

        public static HardeningItem Proxy(int? enable, string server, string autoConfigUrl)
        {
            string title = I18n.T("프록시 설정(통신 가로채기)");
            const string open = "ms-settings:network-proxy";
            bool manual = enable == 1 && !string.IsNullOrEmpty(server);
            bool auto = !string.IsNullOrEmpty(autoConfigUrl);
            if (!manual && !auto) return Item("proxy", I18n.T("네트워크"), title, CheckStatus.Good, I18n.T("프록시 사용 안 함"), null, open, 8);
            string detail = (manual ? I18n.T("프록시 서버 ") + server : "") + (manual && auto ? " · " : "") + (auto ? I18n.T("자동 구성 스크립트 ") + autoConfigUrl : "");
            return Item("proxy", I18n.T("네트워크"), title, CheckStatus.Caution, detail, I18n.T("프록시를 거치면 인터넷 통신 내용을 그 서버가 볼 수 있습니다. 회사·VPN 프로그램이 넣은 것이 아니고 모르는 주소라면 끄세요."), open, 8);
        }

        // 외부에서 접근할 수 있게 열려 있으면 위험이 큰 포트
        static readonly int[] RiskyPorts = { 21, 23, 1433, 3306, 3389, 5432, 5900, 5901, 5985, 5986, 6379, 27017 };
        static readonly string[] RiskyPortNames = { "FTP", "Telnet", "SQL Server", "MySQL", I18n.T("원격 데스크톱"), "PostgreSQL", "VNC", "VNC", "WinRM", "WinRM", "Redis", "MongoDB" };

        public static HardeningItem ListeningPorts(IList<int> nonLoopbackPorts, string error)
        {
            string title = I18n.T("외부에서 접속할 수 있게 열린 포트");
            if (error != null || nonLoopbackPorts == null) return Item("ports", I18n.T("네트워크"), title, CheckStatus.Unknown, I18n.T("확인 불가") + (error == null ? "" : " (" + error + ")"), null, null, 6);
            List<string> risky = new List<string>();
            foreach (int p in nonLoopbackPorts)
            {
                int i = Array.IndexOf(RiskyPorts, p);
                if (i >= 0)
                {
                    string label = p + "(" + RiskyPortNames[i] + ")";
                    if (!risky.Contains(label)) risky.Add(label);
                }
            }
            string count = I18n.T("대기 중인 포트 ") + nonLoopbackPorts.Count + I18n.T("개");
            if (risky.Count > 0)
                return Item("ports", I18n.T("네트워크"), title, CheckStatus.Caution, count + I18n.T(" · 주의할 포트: ") + string.Join(", ", risky.ToArray()), I18n.T("쓰지 않는 서비스라면 끄세요. 방화벽이 켜져 있으면 외부 접속은 막히지만, 같은 네트워크의 다른 기기에서는 접근될 수 있습니다."), null, 6);
            return Item("ports", I18n.T("네트워크"), title, CheckStatus.Good, count + I18n.T(" · 주의할 포트 없음"), null, null, 6);
        }

        // 제작사가 보안 업데이트를 끝낸 프로그램(이름에 포함되면 일치)
        static readonly string[] EolKeywords = {
            "Adobe Flash Player", "Adobe Shockwave", "QuickTime", "Microsoft Silverlight", "Java(TM) 6", "Java(TM) 7", "Java 6 Update", "Java 7 Update",
            "Windows Live Essentials", "Adobe Reader X", "Adobe Reader 9", "Python 2.", "WinRAR 4.", "WinRAR 5."
        };

        public static HardeningItem EndOfLifePrograms(IList<string> installedNames)
        {
            string title = I18n.T("지원이 끝난 프로그램");
            const string open = "ms-settings:appsfeatures";
            if (installedNames == null) return Item("eol", I18n.T("업데이트"), title, CheckStatus.Unknown, I18n.T("프로그램 목록을 읽지 못함"), null, open, 8);
            List<string> found = new List<string>();
            foreach (string n in installedNames)
                foreach (string k in EolKeywords)
                    if (n.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0) { if (!found.Contains(n)) found.Add(n); break; }
            if (found.Count > 0)
                return Item("eol", I18n.T("업데이트"), title, CheckStatus.Caution, string.Join(", ", found.ToArray()), I18n.T("보안 업데이트가 끊겼거나 오래된 버전일 가능성이 높은 프로그램입니다. 쓰지 않으면 제거하고, 쓴다면 최신 버전으로 바꾸세요."), open, 8);
            return Item("eol", I18n.T("업데이트"), title, CheckStatus.Good, I18n.T("설치된 프로그램 ") + installedNames.Count + I18n.T("개 중 해당 없음(이 프로그램의 목록 기준)"), null, open, 8);
        }
    }

    // ====================================================================
    // 브라우저 확장
    // ====================================================================

    public static class ExtensionRisk
    {
        static readonly string[] StoreHosts = { "google.com", "googleapis.com", "microsoft.com", "naver.com", "brave.com", "opera.com", "mozilla.org" };
        static readonly string[] AllSitePatterns = { "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "file:///*" };
        static readonly string[] HighPerms = { "debugger", "nativeMessaging", "proxy", "management", "webRequestBlocking", "privacy" };
        static readonly string[] MidPerms = { "tabs", "history", "downloads", "clipboardRead", "cookies", "webRequest", "bookmarks", "scripting", "webNavigation", "topSites" };

        public static string LocationText(int location)
        {
            switch (location)
            {
                case 1: return I18n.T("스토어에서 설치");
                case 2: case 6: return I18n.T("브라우저 기본 구성·다른 프로그램이 설치");
                case 3: return I18n.T("다른 프로그램이 설치(레지스트리)");
                case 4: return I18n.T("개발자 모드로 직접 불러옴");
                case 5: case 10: return I18n.T("브라우저 기본 구성 요소");
                case 7: case 9: return I18n.T("정책으로 강제 설치");
                case 8: return I18n.T("실행 옵션으로 불러옴");
                default: return I18n.T("확인 불가");
            }
        }

        public static bool IsAllSites(string pattern)
        {
            return Array.IndexOf(AllSitePatterns, (pattern ?? "").Trim()) >= 0;
        }

        public static bool IsStoreUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return false;
            string host = url;
            int scheme = host.IndexOf("://", StringComparison.Ordinal);
            if (scheme >= 0) host = host.Substring(scheme + 3);
            int slash = host.IndexOf('/');
            if (slash >= 0) host = host.Substring(0, slash);
            host = host.ToLowerInvariant();
            foreach (string s in StoreHosts)
                if (host == s || host.EndsWith("." + s, StringComparison.Ordinal)) return true;
            return false;
        }

        /// <summary>
        /// 확장 하나를 판정합니다. 권한이 넓은 것만으로는 문제 삼지 않고(광고 차단·암호 관리 확장도 넓은 권한을 씁니다),
        /// 설치 경로가 정상적이지 않을 때 점수를 주고 권한이 넓으면 더합니다.
        /// managedPc: 회사가 관리하는 PC(도메인 가입)면 정책 설치를 정상으로 봅니다.
        /// </summary>
        public static void Evaluate(BrowserExtension x, bool managedPc)
        {
            List<string> why = new List<string>();
            bool high = false, mid = false;
            x.AllSites = false;
            List<string> highNames = new List<string>();
            foreach (string p in x.Permissions)
            {
                if (IsAllSites(p)) x.AllSites = true;
                else if (Array.IndexOf(HighPerms, p) >= 0) { high = true; highNames.Add(p); }
                else if (Array.IndexOf(MidPerms, p) >= 0 || p.IndexOf("://", StringComparison.Ordinal) >= 0) mid = true;
            }
            x.PermissionLevel = (x.AllSites || high) ? I18n.T("높음") : mid ? I18n.T("보통") : I18n.T("낮음");

            int score = 0;
            int loc = x.Location;
            if (loc == 4) { score += 30; why.Add(I18n.T("개발자 모드로 직접 불러온 확장(스토어 검수를 거치지 않음) (+30)")); }
            else if (loc == 2 || loc == 3 || loc == 6)
            {
                // 브라우저가 기본으로 넣는 확장(Google Docs 오프라인 등)과 설치 프로그램이 함께 넣는 확장도 이 경로를 씁니다.
                // 스토어에서 받은 것이면 검수를 거친 확장이므로 점수를 주지 않습니다.
                bool viaStore = x.FromStore == true || IsStoreUrl(x.UpdateUrl);
                if (viaStore) why.Add(I18n.T("브라우저 기본 구성 또는 다른 프로그램이 스토어를 통해 설치한 확장(점수 없음)"));
                else { score += 30; why.Add(I18n.T("브라우저가 아닌 다른 프로그램이 스토어를 거치지 않고 설치한 확장 (+30)")); }
            }
            else if (loc == 8) { score += 30; why.Add(I18n.T("브라우저 실행 옵션으로 불러온 확장 (+30)")); }
            else if (loc == 7 || loc == 9)
            {
                if (managedPc) why.Add(I18n.T("정책으로 설치된 확장(회사 관리 PC)"));
                else { score += 30; why.Add(I18n.T("정책으로 강제 설치된 확장 — 회사 관리 PC가 아닌데 정책이 걸려 있음 (+30)")); }
            }
            if (x.FromStore == false && loc == 1) { score += 20; why.Add(I18n.T("스토어에서 받은 것이 아님 (+20)")); }
            if (!string.IsNullOrEmpty(x.UpdateUrl) && !IsStoreUrl(x.UpdateUrl)) { score += 20; why.Add(I18n.T("스토어가 아닌 곳에서 업데이트를 받음: ") + x.UpdateUrl + " (+20)"); }

            if (score > 0)
            {
                if (x.AllSites) { score += 25; why.Add(I18n.T("모든 사이트의 내용을 읽고 바꿀 수 있는 권한 (+25)")); }
                if (highNames.Count > 0) { int add = Math.Min(20, highNames.Count * 10); score += add; why.Add(I18n.T("강한 권한: ") + string.Join(", ", highNames.ToArray()) + " (+" + add + ")"); }
            }
            else if (x.AllSites) why.Add(I18n.T("모든 사이트의 내용을 읽고 바꿀 수 있는 권한(스토어 확장이라 점수 없음)"));

            if (x.Enabled == false && score > 0) { score /= 2; why.Add(I18n.T("현재 꺼져 있어 점수를 절반으로 낮춤")); }
            if (score > 100) score = 100;
            x.Score = score;
            x.Verdict = score >= Scoring.DangerAt ? Verdict.Danger : score >= Scoring.CautionAt ? Verdict.Caution : Verdict.Safe;
            x.Reasons = why;
        }
    }

    // ====================================================================
    // 성능
    // ====================================================================

    public static class PerfRules
    {
        /// <summary>같은 실행 파일(경로를 모르면 이름)의 프로세스를 묶고, 부담이 큰 순서로 정렬합니다.</summary>
        public static List<ProcGroup> Group(IList<ProcSample> samples, long memTotal)
        {
            Dictionary<string, ProcGroup> map = new Dictionary<string, ProcGroup>(StringComparer.OrdinalIgnoreCase);
            foreach (ProcSample s in samples)
            {
                string key = !string.IsNullOrEmpty(s.Path) ? s.Path : "name:" + (s.Name ?? "");
                ProcGroup g;
                if (!map.TryGetValue(key, out g))
                {
                    g = new ProcGroup();
                    g.Name = s.Name;
                    g.Path = s.Path ?? "";
                    map[key] = g;
                }
                g.Count++;
                g.Pids.Add(s.Pid);
                if (s.CpuPercent >= 0) { g.CpuPercent += s.CpuPercent; g.CpuKnown = true; }
                if (s.MemBytes > 0) g.MemBytes += s.MemBytes;
                if (s.GpuPercent >= 0) { g.GpuPercent += s.GpuPercent; g.GpuKnown = true; }
                if (s.GpuMemBytes > 0) g.GpuMemBytes += s.GpuMemBytes;
                if (s.IoBytesPerSec > 0) g.IoBytesPerSec += s.IoBytesPerSec;
            }
            List<ProcGroup> list = new List<ProcGroup>(map.Values);
            foreach (ProcGroup g in list)
            {
                if (g.GpuPercent > 100) g.GpuPercent = 100;
                double memPct = memTotal > 0 ? g.MemBytes * 100.0 / memTotal : 0;
                g.Impact = g.CpuPercent + g.GpuPercent * 0.5 + memPct;
            }
            list.Sort(delegate(ProcGroup a, ProcGroup b) { return b.Impact.CompareTo(a.Impact); });
            return list;
        }

        /// <summary>
        /// 묶음 하나에 판단을 붙입니다. 서명 없는 프로그램이 임시·AppData 위치에서 CPU나 GPU를 크게 쓰면 채굴형 악성코드를 의심합니다.
        /// g.File(실행 파일 점검 결과)이 있으면 함께 봅니다.
        /// </summary>
        public static void Judge(ProcGroup g, long memTotal)
        {
            List<string> notes = new List<string>();
            g.Verdict = Verdict.Safe;
            bool heavyCpu = g.CpuPercent >= 40, heavyGpu = g.GpuPercent >= 60;
            if (g.File != null)
            {
                FileCheckResult f = g.File;
                bool validSig = f.Signature == SignatureStatus.Valid || f.Signature == SignatureStatus.ValidCatalog;
                if (f.Verdict == Verdict.Danger) { g.Verdict = Verdict.Danger; notes.Add(I18n.T("실행 파일이 위험 판정(점수 ") + f.Score + ")"); }
                else if (!validSig && f.SuspiciousLocation && (heavyCpu || heavyGpu))
                {
                    g.Verdict = f.Verdict == Verdict.Caution ? Verdict.Danger : Verdict.Caution;
                    notes.Add(I18n.T("서명 없는 프로그램이 임시·AppData 위치에서 ") + (heavyGpu ? "GPU" : "CPU") + I18n.T("를 크게 사용 — 채굴형 악성코드 의심"));
                }
                else if (f.Verdict == Verdict.Caution) { g.Verdict = Verdict.Caution; notes.Add(I18n.T("실행 파일이 주의 판정(점수 ") + f.Score + ")"); }
            }
            if (g.CpuPercent >= 25) notes.Add(I18n.T("CPU 사용 높음"));
            if (memTotal > 0 && (g.MemBytes >= memTotal * 0.15 || g.MemBytes >= 3L * 1024 * 1024 * 1024)) notes.Add(I18n.T("메모리 사용 많음"));
            if (g.GpuPercent >= 50) notes.Add(I18n.T("GPU 사용 높음"));
            if (g.IoBytesPerSec >= 50L * 1024 * 1024) notes.Add(I18n.T("디스크 읽기·쓰기 많음"));
            g.Note = string.Join(" · ", notes.ToArray());
        }

        public static string Size(long bytes)
        {
            if (bytes < 0) return "-";
            if (bytes >= 1024L * 1024 * 1024) return (bytes / (1024.0 * 1024 * 1024)).ToString("0.0") + " GB";
            if (bytes >= 1024 * 1024) return (bytes / (1024.0 * 1024)).ToString("0") + " MB";
            return (bytes / 1024.0).ToString("0") + " KB";
        }

        /// <summary>성능을 올리기 위한 권장 조치. 근거가 되는 수치를 함께 적습니다.</summary>
        public static List<string> Recommend(SystemPerf sys, IList<ProcGroup> groups, int startupEnabled, int startupThirdParty)
        {
            List<string> rec = new List<string>();
            if (sys.MemTotal > 0)
            {
                double used = sys.MemUsed * 100.0 / sys.MemTotal;
                if (used >= 85)
                {
                    List<string> top = new List<string>();
                    List<ProcGroup> byMem = new List<ProcGroup>(groups);
                    byMem.Sort(delegate(ProcGroup a, ProcGroup b) { return b.MemBytes.CompareTo(a.MemBytes); });
                    for (int i = 0; i < byMem.Count && i < 3; i++) top.Add(byMem[i].Name + " " + Size(byMem[i].MemBytes));
                    rec.Add(I18n.T("메모리가 ") + used.ToString("0") + I18n.T("% 사용 중입니다. 많이 쓰는 프로그램: ") + string.Join(", ", top.ToArray()) + I18n.T(". 쓰지 않는 것을 닫거나, 자주 이 상태라면 메모리 증설이 가장 확실합니다."));
                }
            }
            if (sys.CpuPercent >= 80)
            {
                List<string> top = new List<string>();
                List<ProcGroup> byCpu = new List<ProcGroup>(groups);
                byCpu.Sort(delegate(ProcGroup a, ProcGroup b) { return b.CpuPercent.CompareTo(a.CpuPercent); });
                for (int i = 0; i < byCpu.Count && i < 3; i++) if (byCpu[i].CpuPercent >= 5) top.Add(byCpu[i].Name + " " + byCpu[i].CpuPercent.ToString("0") + "%");
                rec.Add(I18n.T("CPU가 ") + sys.CpuPercent.ToString("0") + I18n.T("% 사용 중입니다.") + (top.Count > 0 ? I18n.T(" 많이 쓰는 프로그램: ") + string.Join(", ", top.ToArray()) + "." : ""));
            }
            foreach (ProcGroup g in groups)
                if (g.Verdict != Verdict.Safe) rec.Add(g.Name + ": " + g.Note + I18n.T(". 실행 파일을 점검하세요") + (string.IsNullOrEmpty(g.Path) ? "." : " (" + g.Path + ")."));
            if (startupThirdParty >= 8)
                rec.Add(I18n.T("Windows와 함께 시작하는 프로그램이 ") + startupEnabled + I18n.T("개(Microsoft 외 ") + startupThirdParty + I18n.T("개)입니다. '자동 실행' 화면에서 매번 쓸 필요가 없는 것을 끄면 부팅과 평소 속도가 빨라집니다."));
            if (sys.LowestFreePercent >= 0 && sys.LowestFreePercent < 10)
                rec.Add(sys.LowestFreeDrive + I18n.T(" 드라이브의 남은 공간이 ") + sys.LowestFreePercent.ToString("0") + I18n.T("%입니다. 15% 아래로 내려가면 업데이트와 가상 메모리 때문에 느려집니다. 설정 > 시스템 > 저장소에서 정리하세요."));
            if (sys.UptimeHours >= 24 * 7)
                rec.Add(I18n.T("PC를 켠 지 ") + (sys.UptimeHours / 24).ToString("0") + I18n.T("일이 지났습니다('종료'는 빠른 시작 때문에 완전히 꺼지지 않습니다). '다시 시작'을 하면 쌓인 메모리 누수와 대기 중인 업데이트가 정리됩니다."));
            if (rec.Count == 0) rec.Add(I18n.T("지금은 성능을 떨어뜨리는 뚜렷한 원인이 보이지 않습니다."));
            return rec;
        }
    }

    // ====================================================================
    // 종합 점수
    // ====================================================================

    public static class HealthScore
    {
        /// <summary>100점에서 발견한 문제만큼 깎습니다. 확인하지 못한 항목은 깎지 않습니다.</summary>
        public static int Compute(IList<HardeningItem> hardening, IList<AutorunEntry> autoruns, IList<BrowserExtension> extensions,
            IList<BrowserFinding> findings, int dangerFiles, int cautionFiles)
        {
            int minus = 0;
            if (hardening != null)
                foreach (HardeningItem h in hardening)
                {
                    if (h.Status == CheckStatus.Bad) minus += h.Weight;
                    else if (h.Status == CheckStatus.Caution) minus += h.Weight / 2;
                }
            int a = 0;
            if (autoruns != null)
                foreach (AutorunEntry e in autoruns)
                {
                    if (!e.Enabled) continue;
                    if (e.Verdict == Verdict.Danger) a += 15; else if (e.Verdict == Verdict.Caution) a += 3;
                }
            minus += Math.Min(a, 30);
            int b = 0;
            if (extensions != null)
                foreach (BrowserExtension x in extensions)
                {
                    if (x.Verdict == Verdict.Danger) b += 10; else if (x.Verdict == Verdict.Caution) b += 3;
                }
            if (findings != null)
                foreach (BrowserFinding f in findings)
                {
                    if (f.Status == CheckStatus.Bad) b += 8; else if (f.Status == CheckStatus.Caution) b += 3;
                }
            minus += Math.Min(b, 25);
            minus += Math.Min(Math.Min(dangerFiles * 20, 40) + Math.Min(cautionFiles * 2, 16), 40);
            int score = 100 - minus;
            return score < 0 ? 0 : score;
        }

        public static string Grade(int score)
        {
            return score >= 85 ? I18n.T("양호") : score >= 65 ? I18n.T("주의") : I18n.T("위험");
        }
    }
}
