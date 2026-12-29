// 사건 묶기: 따로 보면 사소한 신호(백신 탐지, 로그 삭제, 새 서비스, 개인정보 이동 …)를 시간과 종류로 엮어
// "무슨 일이 있었는가"를 한 건의 사건으로 만들고, 미조치 → 조치함 → 해결됨 / 무시로 끝까지 따라갑니다.
// 판정은 백신과 Windows가 남긴 기록에서 나오고, 여기서는 엮는 일만 합니다. 아무것도 바꾸지 않습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public enum SignalKind { AvDetection, DangerFile, LogCleared, NewService, SuspiciousService, LogonBurst, SuspiciousScript, PiiOut, ProtectionOff, RemoteOpen }

    public class Signal
    {
        public SignalKind Kind;
        public DateTime When;
        public string Subject = "", Text = "";
        /// <summary>시각이 없는 '지금 상태' 신호(원격 데스크톱 켜짐, 백신 꺼짐).</summary>
        public bool State;

        public Signal() { }
        public Signal(SignalKind kind, DateTime when, string subject, string text) { Kind = kind; When = when; Subject = subject ?? ""; Text = text ?? ""; }
    }

    public class Incident
    {
        public string Id, Rule, Title, Why;
        public int Severity;                     // 1 주의, 2 위험
        public DateTime First, Last;
        public readonly List<Signal> Signals = new List<Signal>();
        public readonly List<string> Steps = new List<string>();
        /// <summary>권장 순서의 주제(Steps와 같은 순서). 사건을 합칠 때 같은 주제의 안내가 겹치지 않게 합니다.</summary>
        public readonly List<string> StepTopics = new List<string>();
        /// <summary>같은 신호를 나눠 가진 조합이 여럿이면 한 사건으로 합칩니다. 그때 나머지 조합의 이름과 까닭.</summary>
        public readonly List<string> MoreTitles = new List<string>(), MoreWhy = new List<string>();
        public string Status = "open";           // open 미조치 · acted 조치함 · resolved 해결됨 · ignored 무시
        public DateTime StatusAt;
    }

    public static class IncidentRules
    {
        public const int BulkCount = 5, BulkMinutes = 10;

        public static string StatusLabel(string status)
        {
            switch (status)
            {
                case "acted": return I18n.T("조치함");
                case "resolved": return I18n.T("해결됨");
                case "ignored": return I18n.T("무시");
                default: return I18n.T("미조치");
            }
        }

        public static string KindLabel(SignalKind k)
        {
            switch (k)
            {
                case SignalKind.AvDetection: return I18n.T("백신 탐지");
                case SignalKind.DangerFile: return I18n.T("위험 판정 파일");
                case SignalKind.LogCleared: return I18n.T("이벤트 로그 삭제");
                case SignalKind.NewService: return I18n.T("새 서비스");
                case SignalKind.SuspiciousService: return I18n.T("수상한 서비스");
                case SignalKind.LogonBurst: return I18n.T("로그온 실패 다수");
                case SignalKind.SuspiciousScript: return I18n.T("의심 스크립트");
                case SignalKind.PiiOut: return I18n.T("개인정보 이동");
                case SignalKind.ProtectionOff: return I18n.T("보호 꺼짐");
                default: return I18n.T("원격 접속 열림");
            }
        }

        static List<Signal> Of(IList<Signal> all, params SignalKind[] kinds)
        {
            List<Signal> list = new List<Signal>();
            foreach (Signal s in all) if (Array.IndexOf(kinds, s.Kind) >= 0) list.Add(s);
            list.Sort(delegate(Signal a, Signal b) { return a.When.CompareTo(b.When); });
            return list;
        }

        /// <summary>a 뒤(또는 앞뒤) 정해진 시간 안에 일어난 b들.</summary>
        static List<Signal> Near(Signal a, IList<Signal> others, double hoursBefore, double hoursAfter)
        {
            List<Signal> list = new List<Signal>();
            foreach (Signal b in others)
            {
                if (b.State) { list.Add(b); continue; }
                double h = (b.When - a.When).TotalHours;
                if (h >= -hoursBefore && h <= hoursAfter) list.Add(b);
            }
            return list;
        }

        public static List<Incident> Correlate(IList<Signal> signals)
        {
            List<Incident> list = new List<Incident>();
            List<Signal> malware = Of(signals, SignalKind.AvDetection, SignalKind.DangerFile);
            List<Signal> cleared = Of(signals, SignalKind.LogCleared);
            List<Signal> services = Of(signals, SignalKind.NewService, SignalKind.SuspiciousService);
            List<Signal> oddServices = Of(signals, SignalKind.SuspiciousService);
            List<Signal> scripts = Of(signals, SignalKind.SuspiciousScript);
            List<Signal> pii = Of(signals, SignalKind.PiiOut);
            List<Signal> logons = Of(signals, SignalKind.LogonBurst);
            List<Signal> remote = Of(signals, SignalKind.RemoteOpen);
            List<Signal> off = Of(signals, SignalKind.ProtectionOff);

            // 1. 악성코드가 잡힌 뒤 하루 안에 이벤트 로그가 지워짐
            foreach (Signal m in malware)
            {
                List<Signal> after = Near(m, cleared, 1, 24);
                if (after.Count == 0) continue;
                Incident i = New("hide", m, I18n.T("악성코드 탐지 뒤 흔적 지우기"), I18n.T("악성코드가 잡힌 시각 가까이에 이벤트 로그가 지워졌습니다. 침입한 쪽이 한 일을 감추려 할 때 나오는 조합입니다."), 2);
                i.Signals.AddRange(after);
                Steps(i, "net,scan,autoruns,pw", I18n.T("네트워크 선을 뽑거나 Wi-Fi를 끕니다."), I18n.T("백신으로 전체 검사를 돌립니다."), I18n.T("'자동 실행' 화면에서 이 무렵 새로 생긴 항목을 확인합니다."), I18n.T("다른 PC에서 중요한 계정(메일, 은행)의 암호를 바꿉니다."));
                list.Add(i);
                break;
            }
            // 2. 악성코드가 잡힌 시각 앞뒤 한 시간 안에 새 서비스가 설치됨
            foreach (Signal m in malware)
            {
                List<Signal> near = Near(m, services, 1, 1);
                if (near.Count == 0) continue;
                Incident i = New("persist", m, I18n.T("악성코드 탐지와 새 서비스 설치"), I18n.T("악성코드가 잡힌 무렵에 새 서비스가 설치됐습니다. 백신이 파일은 막았어도, PC가 켜질 때마다 다시 실행되는 장치가 남았을 수 있습니다."), 2);
                i.Signals.AddRange(near);
                Steps(i, "service,service-off,scan", I18n.T("'자동 실행' 화면에서 아래 서비스가 내가 설치한 프로그램의 것인지 확인합니다."), I18n.T("모르는 서비스면 '끄기'로 조치합니다(되돌릴 수 있음)."), I18n.T("백신으로 전체 검사를 돌립니다."));
                list.Add(i);
                break;
            }
            // 3. 수상한 위치의 서비스 + 로그 삭제
            foreach (Signal s in oddServices)
            {
                List<Signal> near = Near(s, cleared, 24, 24);
                if (near.Count == 0) continue;
                Incident i = New("svc-hide", s, I18n.T("수상한 서비스 설치와 로그 삭제"), I18n.T("사용자·임시 폴더에서 실행되는 서비스가 설치됐고, 하루 안에 이벤트 로그가 지워졌습니다."), 2);
                i.Signals.AddRange(near);
                Steps(i, "service,file,scan", I18n.T("'자동 실행' 화면에서 이 서비스를 확인하고 모르는 것이면 끕니다."), I18n.T("서비스가 가리키는 파일을 '파일 직접 점검'으로 검사합니다."), I18n.T("백신으로 전체 검사를 돌립니다."));
                list.Add(i);
                break;
            }
            // 4. 원격 접속이 열려 있는데 로그온 실패가 몰림
            if (logons.Count > 0 && remote.Count > 0)
            {
                Incident i = New("guess", logons[0], I18n.T("원격 접속 암호 맞히기 시도"), I18n.T("원격 데스크톱이 켜져 있고, 네트워크로 들어온 로그온 실패가 많습니다. 밖에서 암호를 맞혀 보고 있을 수 있습니다."), 2);
                i.Signals.AddRange(remote);
                Steps(i, "rdp,pw-local,router", I18n.T("원격 데스크톱을 쓰지 않으면 'PC 설정'에서 끕니다(되돌릴 수 있음)."), I18n.T("이 PC 계정의 암호를 길고 다른 곳에서 쓰지 않는 것으로 바꿉니다."), I18n.T("공유기에서 3389번 포트를 밖으로 열어 두었는지 확인합니다."));
                list.Add(i);
            }
            // 5. 개인정보가 PC 밖으로 나가는 길목에 놓였고, 하루 안에 악성 신호가 있음
            if (pii.Count > 0)
            {
                List<Signal> bad = new List<Signal>();
                bad.AddRange(malware); bad.AddRange(oddServices); bad.AddRange(scripts);
                foreach (Signal p in pii)
                {
                    List<Signal> near = Near(p, bad, 24, 24);
                    if (near.Count == 0) continue;
                    Incident i = New("pii-risk", p, I18n.T("개인정보 이동과 악성 신호가 겹침"), I18n.T("개인정보가 든 파일이 PC 밖으로 나가는 곳에 놓였고, 하루 안에 악성코드·수상한 서비스·의심 스크립트 기록이 있습니다. 내가 옮긴 것이 아니면 반출을 의심해야 합니다."), 2);
                    foreach (Signal q in pii) if (q != p && Math.Abs((q.When - p.When).TotalHours) <= 24 && i.Signals.Count < 12) i.Signals.Add(q);
                    i.Signals.AddRange(near);
                    Steps(i, "pii-log,scan,pii-notify", I18n.T("'개인정보' 화면의 이동 기록에서 내가 옮긴 파일인지 확인합니다."), I18n.T("내가 한 일이 아니면 네트워크를 끊고 백신으로 전체 검사를 돌립니다."), I18n.T("옮겨진 파일에 든 번호(카드, 계좌)는 해당 기관에 알려 재발급·모니터링을 요청합니다."));
                    list.Add(i);
                    break;
                }
                // 6. 짧은 시간에 여러 개가 한꺼번에 나감
                for (int a = 0; a < pii.Count; a++)
                {
                    int b = a;
                    while (b + 1 < pii.Count && (pii[b + 1].When - pii[a].When).TotalMinutes <= BulkMinutes) b++;
                    if (b - a + 1 < BulkCount) continue;
                    Incident i = New("pii-bulk", pii[a], I18n.T("개인정보 파일의 대량 이동"), I18n.T("개인정보가 든 파일 여러 개가 짧은 시간에 PC 밖으로 나가는 곳으로 옮겨졌습니다."), 1);
                    for (int k = a + 1; k <= b && i.Signals.Count < 20; k++) i.Signals.Add(pii[k]);
                    Steps(i, "pii-log,ignore,drive", I18n.T("'개인정보' 화면의 이동 기록에서 어떤 파일이 어디로 갔는지 확인합니다."), I18n.T("내가 한 백업·정리 작업이면 '무시'로 표시합니다."), I18n.T("모르는 이동이면 그 드라이브·폴더를 확인하고 백신으로 검사합니다."));
                    list.Add(i);
                    break;
                }
            }
            // 7. 보호가 꺼진 상태에서 의심 활동
            if (off.Count > 0)
            {
                List<Signal> act = new List<Signal>();
                act.AddRange(oddServices); act.AddRange(scripts); act.AddRange(Of(signals, SignalKind.DangerFile));
                if (act.Count > 0)
                {
                    Incident i = New("unprotected", act[0], I18n.T("백신이 꺼진 상태에서 의심 활동"), I18n.T("실시간 보호가 켜진 백신이 없는데, 수상한 서비스·스크립트·파일 기록이 있습니다."), 2);
                    i.Signals.AddRange(off);
                    for (int k = 1; k < act.Count && i.Signals.Count < 12; k++) i.Signals.Add(act[k]);
                    Steps(i, "av-on,scan,records", I18n.T("Windows 보안에서 실시간 보호를 켭니다."), I18n.T("백신으로 전체 검사를 돌립니다."), I18n.T("아래 기록의 파일·서비스를 하나씩 확인합니다."));
                    list.Add(i);
                }
            }
            list = Merge(list);
            foreach (Incident i in list)
            {
                i.First = DateTime.MaxValue; i.Last = DateTime.MinValue;
                foreach (Signal s in i.Signals)
                {
                    if (s.State) continue;
                    if (s.When < i.First) i.First = s.When;
                    if (s.When > i.Last) i.Last = s.When;
                }
                if (i.First == DateTime.MaxValue) i.First = i.Last = DateTime.Now;
            }
            list.Sort(delegate(Incident a, Incident b) { int c = b.Severity.CompareTo(a.Severity); return c != 0 ? c : b.Last.CompareTo(a.Last); });
            return list;
        }

        /// <summary>
        /// 같은 신호(시각이 있는 것)를 나눠 가진 사건은 한 건으로 합칩니다. 한 번의 침입이 여러 조합에 걸려 여러 건으로 보이지 않게.
        /// 앞선(더 무거운) 조합이 대표가 되고, 번호도 대표의 것을 씁니다. 나중에 더 무거운 조합이 생기면 번호가 바뀌어 다시 '미조치'가 됩니다.
        /// </summary>
        static List<Incident> Merge(List<Incident> list)
        {
            List<Incident> merged = new List<Incident>();
            foreach (Incident i in list)
            {
                Incident into = null;
                foreach (Incident m in merged)
                {
                    foreach (Signal s in i.Signals)
                        if (!s.State && m.Signals.Contains(s)) { into = m; break; }
                    if (into != null) break;
                }
                if (into == null) { merged.Add(i); continue; }
                into.MoreTitles.Add(i.Title);
                into.MoreWhy.Add(i.Why);
                if (i.Severity > into.Severity) into.Severity = i.Severity;
                foreach (Signal s in i.Signals) if (!into.Signals.Contains(s)) into.Signals.Add(s);
                // 같은 주제의 안내(예: 백신 전체 검사)는 한 번만 넣습니다.
                for (int k = 0; k < i.Steps.Count; k++)
                {
                    string topic = k < i.StepTopics.Count ? i.StepTopics[k] : "";
                    if (into.StepTopics.Contains(topic) || into.Steps.Contains(i.Steps[k])) continue;
                    into.Steps.Add(i.Steps[k]); into.StepTopics.Add(topic);
                }
            }
            return merged;
        }

        static Incident New(string rule, Signal anchor, string title, string why, int severity)
        {
            Incident i = new Incident();
            i.Rule = rule; i.Title = title; i.Why = why; i.Severity = severity;
            // 같은 사건은 다시 묶어도 같은 번호가 되게: 규칙 + 날짜 + 대상
            i.Id = rule + "-" + anchor.When.ToString("yyyyMMdd") + "-" + Short(anchor.Subject);
            i.Signals.Add(anchor);
            return i;
        }

        static void Steps(Incident i, string topics, params string[] steps)
        {
            string[] t = topics.Split(',');
            for (int k = 0; k < steps.Length; k++) { i.Steps.Add(steps[k]); i.StepTopics.Add(k < t.Length ? t[k] : "step" + k); }
        }

        static string Short(string s)
        {
            uint h = 2166136261;
            foreach (char c in (s ?? "").ToLowerInvariant()) { h ^= c; h *= 16777619; }
            return h.ToString("x8");
        }
    }

    /// <summary>사건의 처리 상태를 기억합니다(사건 번호 → 상태). 다시 묶어도 상태가 이어집니다.</summary>
    public class IncidentStore
    {
        readonly string path;
        readonly Dictionary<string, KeyValuePair<string, DateTime>> states = new Dictionary<string, KeyValuePair<string, DateTime>>();

        public IncidentStore(string dataDir)
        {
            path = dataDir == null ? null : Path.Combine(dataDir, "incidents.tsv");
            try
            {
                if (path != null && File.Exists(path))
                    foreach (string line in File.ReadAllLines(path, Encoding.UTF8))
                    {
                        string[] f = line.Split('\t');
                        DateTime at;
                        if (f.Length >= 3 && DateTime.TryParse(f[2], out at)) states[f[0]] = new KeyValuePair<string, DateTime>(f[1], at);
                    }
            }
            catch (IOException) { }
        }

        public void Apply(IList<Incident> list)
        {
            foreach (Incident i in list)
            {
                KeyValuePair<string, DateTime> s;
                if (states.TryGetValue(i.Id, out s)) { i.Status = s.Key; i.StatusAt = s.Value; }
            }
        }

        public void Set(Incident i, string status)
        {
            i.Status = status; i.StatusAt = DateTime.Now;
            states[i.Id] = new KeyValuePair<string, DateTime>(status, i.StatusAt);
            if (path == null) return;
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (KeyValuePair<string, KeyValuePair<string, DateTime>> s in states)
                    sb.Append(s.Key).Append('\t').Append(s.Value.Key).Append('\t').Append(s.Value.Value.ToString("yyyy-MM-dd HH:mm:ss")).Append("\r\n");
                File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
