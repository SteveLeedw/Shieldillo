// 자가 진단(0.11.0): 개인정보 이동 추적, 사건 묶기, 백신 감독 규칙.
// 여기 나오는 번호·경로·지문은 모두 꾸며 낸 값입니다.
using System;
using System.Collections.Generic;
using System.IO;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class SelfTest
    {
        void TestPiiTracker()
        {
            PiiSummary found = PiiRules.Scan("주민등록번호 " + FakeRrn("900101", 1, "23456") + " 카드 " + FakeCard("453201511283036"));
            Dictionary<string, bool> disk = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Func<string, bool> exists = delegate(string p) { return disk.ContainsKey(p); };
            string doc = @"C:\Users\u\Documents\계약서.docx", usb = @"E:\백업\계약서.docx", renamed = @"C:\Users\u\Documents\계약서_최종.docx", moved = @"C:\Users\u\Desktop\계약서_최종.docx";

            PiiTracker t = new PiiTracker(null);
            disk[doc] = true;
            PiiMove m = t.Observe(doc, "aaa", 100, found, "", exists);
            Check("이동 추적: 처음 본 개인정보 파일은 '새로 생김'", m != null && m.Kind == "new" && !m.Outbound && t.KnownCount == 1, m == null ? "null" : m.Kind);
            Check("이동 추적: 같은 파일을 다시 보면 기록하지 않음", t.Observe(doc, "aaa", 100, found, "", exists) == null, "");
            disk[usb] = true;
            m = t.Observe(usb, "aaa", 100, found, "E: (USB)", exists);
            Check("이동 추적: 원본이 남아 있고 같은 내용이 USB에 생기면 '복사됨' + 원본 경로", m != null && m.Kind == "copy" && m.From == doc && m.Outbound && m.Place == "E: (USB)", m == null ? "null" : m.Kind + " " + m.From);
            Check("이동 추적: 기록에는 번호가 없고 가린 요약만 있음", m != null && m.Summary.Length > 0 && !m.Summary.Contains("900101") && !m.Summary.Contains("4532"), m == null ? "" : m.Summary);

            // 이름 바꾸기: 지워짐 → 같은 폴더에 같은 내용
            disk.Remove(doc); t.Deleted(doc); disk[renamed] = true;
            m = t.Observe(renamed, "aaa", 100, found, "", exists);
            Check("이동 추적: 같은 폴더에서 이름만 바뀌면 '이름 바뀜'", m != null && m.Kind == "rename" && m.From == doc, m == null ? "null" : m.Kind + " " + m.From);
            Check("이동 추적: 옮겨진 파일은 '지워짐'으로 다시 기록되지 않음", t.Flush(DateTime.UtcNow.AddMinutes(1)).Count == 0, "");
            // 다른 폴더로 이동(원본 없어짐, 지워짐 알림은 못 받은 경우)
            disk.Remove(renamed); disk[moved] = true;
            m = t.Observe(moved, "aaa", 100, found, "", exists);
            Check("이동 추적: 원본이 없어지고 다른 폴더에 생기면 '옮겨짐'", m != null && m.Kind == "move" && m.From == renamed, m == null ? "null" : m.Kind + " " + m.From);

            // Office 저장: 같은 자리에서 사라졌다가 다시 생김(내용 바뀜) → 지워짐도 새로 생김도 아님
            t.Deleted(moved);
            m = t.Observe(moved, "bbb", 120, found, "", exists);
            Check("이동 추적: PC 안에서 고쳐 저장한 것은 기록하지 않음", m == null && t.Flush(DateTime.UtcNow.AddMinutes(1)).Count == 0, m == null ? "" : m.Kind);
            m = t.Observe(usb, "ccc", 130, found, "E: (USB)", exists);
            Check("이동 추적: 나가는 길목의 파일이 바뀌면 '내용 바뀜'", m != null && m.Kind == "change", m == null ? "null" : m.Kind);

            // 진짜 삭제는 기다렸다가 기록
            disk.Remove(usb); t.Deleted(usb);
            Check("이동 추적: 지워진 직후에는 아직 기록하지 않음(옮기는 중일 수 있음)", t.Flush(DateTime.UtcNow).Count == 0, "");
            List<PiiMove> done = t.Flush(DateTime.UtcNow.AddSeconds(PiiTracker.DeleteGraceSeconds + 1));
            Check("이동 추적: 다른 곳에 나타나지 않으면 '지워짐'", done.Count == 1 && done[0].Kind == "delete" && done[0].Path == usb, done.Count.ToString());
            t.Drive(true, "E: (USB)");
            List<PiiMove> recent = t.Recent(100);
            Check("이동 추적: 기록은 최근 것부터, 드라이브 연결도 남음", recent.Count == 7 && recent[0].Kind == "drive+" && recent[recent.Count - 1].Kind == "new", recent.Count + " " + recent[0].Kind);

            // 저장하고 다시 읽기
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-track-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                PiiTracker a = new PiiTracker(dir);
                a.Observe(doc, "aaa", 100, found, "", null);
                a.Observe(usb, "aaa", 100, found, "E: (USB)", null);
                a.Save();
                PiiTracker b = new PiiTracker(dir);
                List<PiiMove> again = b.Recent(10);
                Check("이동 추적: 기록과 알아 둔 목록을 저장하고 다시 읽음", b.KnownCount == 2 && again.Count == 2 && again[0].Kind == "copy" && again[0].From == doc && again[0].Place == "E: (USB)", b.KnownCount + " " + again.Count);
                string raw = File.ReadAllText(Path.Combine(dir, "pii-moves.tsv")) + File.ReadAllText(Path.Combine(dir, "pii-index.tsv"));
                Check("이동 추적: 저장 파일에 번호가 없음", !raw.Contains("900101") && !raw.Contains("453201"), "");
                List<PiiKnown> inv = new List<PiiKnown>();
                PiiKnown k = new PiiKnown(); k.Path = @"C:\Users\u\Documents\새문서.docx"; k.Sha = "ddd"; k.Summary = "x"; inv.Add(k);
                b.Inventory(new string[] { @"C:\Users\u\Documents" }, inv, delegate(string p) { return false; });
                Check("이동 추적: 검사 결과로 목록을 갱신하고 없어진 파일은 뺌(검사한 폴더 안에서만)", b.KnownCount == 2 && b.Recent(10).Count == 2, b.KnownCount.ToString());
                b.Clear();
                Check("이동 추적: 기록을 지워도 알아 둔 목록은 남음", b.Recent(10).Count == 0 && b.KnownCount == 2, "");
            }
            finally { try { Directory.Delete(dir, true); } catch { } }

            // 길목 찾기: 문서 폴더가 OneDrive 안에 있으면 OneDrive로 봄
            List<Place> places = new List<Place>();
            Place local = new Place(); local.Kind = "local"; local.Name = "Documents"; local.Path = @"C:\Users\u\OneDrive\Documents";
            Place cloud = new Place(); cloud.Kind = "cloud"; cloud.Name = "OneDrive"; cloud.Path = @"C:\Users\u\OneDrive";
            Place desk = new Place(); desk.Kind = "local"; desk.Name = "Desktop"; desk.Path = @"C:\Users\u\Desktop";
            places.Add(local); places.Add(cloud); places.Add(desk);
            Check("이동 추적: PC 안 폴더와 나가는 길목이 겹치면 길목으로 봄", Places.Find(@"C:\Users\u\OneDrive\Documents\a.docx", places) == cloud && Places.Find(@"C:\Users\u\Desktop\a.docx", places) == desk && Places.Label(desk) == "", "");
        }

        void TestIncidents()
        {
            DateTime t = new DateTime(2026, 12, 18, 14, 0, 0);
            List<Signal> s = new List<Signal>();
            Check("사건: 신호가 없으면 사건도 없음", IncidentRules.Correlate(s).Count == 0, "");
            s.Add(new Signal(SignalKind.NewService, t, "Updater", "Updater"));
            s.Add(new Signal(SignalKind.LogCleared, t.AddDays(-5), "System", "System"));
            s.Add(new Signal(SignalKind.PiiOut, t, @"E:\a.docx", "a"));
            Check("사건: 서로 이어지지 않는 낱개 신호는 사건이 아님", IncidentRules.Correlate(s).Count == 0, IncidentRules.Correlate(s).Count.ToString());

            // 탐지 → 서비스 → 로그 삭제 → 개인정보 반출: 한 번의 침입은 한 건으로
            s.Clear();
            Signal av = new Signal(SignalKind.AvDetection, t, "Trojan.Test", "Trojan.Test C:\\x.exe");
            s.Add(av);
            s.Add(new Signal(SignalKind.SuspiciousService, t.AddMinutes(5), "Svc", "Svc — temp"));
            s.Add(new Signal(SignalKind.LogCleared, t.AddMinutes(20), "Security", "Security"));
            s.Add(new Signal(SignalKind.PiiOut, t.AddHours(2), @"E:\a.docx", "a"));
            List<Incident> list = IncidentRules.Correlate(s);
            Check("사건: 같은 신호를 나눠 가진 조합은 한 사건으로 합침", list.Count == 1 && list[0].Rule == "hide" && list[0].MoreTitles.Count == 3 && list[0].Signals.Count == 4 && list[0].Severity == 2,
                list.Count + " " + (list.Count > 0 ? list[0].Rule + " " + list[0].MoreTitles.Count + " " + list[0].Signals.Count : ""));
            Check("사건: 처음·마지막 시각과 권장 순서가 있음", list.Count == 1 && list[0].First == t && list[0].Last == t.AddHours(2) && list[0].Steps.Count >= 4, "");
            string id = list.Count > 0 ? list[0].Id : "";
            Check("사건: 다시 엮어도 같은 번호", id.Length > 0 && IncidentRules.Correlate(s)[0].Id == id, id);

            // 시간이 멀면 엮지 않음
            s.Clear();
            s.Add(new Signal(SignalKind.AvDetection, t, "Trojan.Test", "x"));
            s.Add(new Signal(SignalKind.LogCleared, t.AddDays(3), "System", "System"));
            s.Add(new Signal(SignalKind.NewService, t.AddHours(5), "Svc", "Svc"));
            Check("사건: 탐지와 멀리 떨어진 로그 삭제·서비스 설치는 엮지 않음", IncidentRules.Correlate(s).Count == 0, "");

            // 원격 접속 + 로그온 실패
            s.Clear();
            Signal rdp = new Signal(SignalKind.RemoteOpen, t, "rdp", "on"); rdp.State = true;
            s.Add(new Signal(SignalKind.LogonBurst, t.AddDays(-2), "logon", "46"));
            Check("사건: 원격 데스크톱이 꺼져 있으면 로그온 실패만으로는 사건이 아님", IncidentRules.Correlate(s).Count == 0, "");
            s.Add(rdp);
            list = IncidentRules.Correlate(s);
            Check("사건: 원격 데스크톱이 켜진 채 로그온 실패가 몰리면 '암호 맞히기 시도'", list.Count == 1 && list[0].Rule == "guess" && list[0].First == t.AddDays(-2), list.Count.ToString());

            // 개인정보 대량 이동
            s.Clear();
            for (int i = 0; i < 4; i++) s.Add(new Signal(SignalKind.PiiOut, t.AddMinutes(i), @"E:\f" + i + ".docx", "f" + i));
            Check("사건: 개인정보 파일 4개 이동은 사건이 아님", IncidentRules.Correlate(s).Count == 0, "");
            s.Add(new Signal(SignalKind.PiiOut, t.AddMinutes(9), @"E:\f9.docx", "f9"));
            list = IncidentRules.Correlate(s);
            Check("사건: 10분 안에 5개가 나가면 '대량 이동'(주의)", list.Count == 1 && list[0].Rule == "pii-bulk" && list[0].Severity == 1 && list[0].Signals.Count == 5, list.Count.ToString());
            s.Clear();
            for (int i = 0; i < 5; i++) s.Add(new Signal(SignalKind.PiiOut, t.AddMinutes(i * 6), @"E:\f" + i + ".docx", "f"));
            Check("사건: 띄엄띄엄 나간 것은 대량 이동이 아님", IncidentRules.Correlate(s).Count == 0, "");

            // 보호 꺼짐 + 의심 활동
            s.Clear();
            Signal off = new Signal(SignalKind.ProtectionOff, t, "av", "off"); off.State = true;
            s.Add(off);
            Check("사건: 백신이 꺼진 것만으로는 사건이 아님(PC 설정 항목으로 따로 보임)", IncidentRules.Correlate(s).Count == 0, "");
            s.Add(new Signal(SignalKind.SuspiciousScript, t, "PowerShell", "x"));
            list = IncidentRules.Correlate(s);
            Check("사건: 백신이 꺼진 상태에서 의심 스크립트가 있으면 사건", list.Count == 1 && list[0].Rule == "unprotected", list.Count.ToString());

            // 상태 기억
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-inc-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                IncidentStore store = new IncidentStore(dir);
                store.Set(list[0], "acted");
                List<Incident> again = IncidentRules.Correlate(s);
                Check("사건: 새로 엮으면 처음에는 미조치", again[0].Status == "open", again[0].Status);
                new IncidentStore(dir).Apply(again);
                Check("사건: 표시한 상태는 저장되고 다시 엮어도 이어짐", again[0].Status == "acted" && again[0].StatusAt > DateTime.MinValue, again[0].Status);
                Check("사건: 상태 이름", IncidentRules.StatusLabel("open") == "미조치" && IncidentRules.StatusLabel("acted") == "조치함" && IncidentRules.StatusLabel("resolved") == "해결됨" && IncidentRules.StatusLabel("ignored") == "무시", "");
            }
            finally { try { Directory.Delete(dir, true); } catch { } }

            // 이벤트 → 신호
            EventBatch none = Batch();
            EventBatch avb = Batch(Ev(1116, t, "Threat Name", "Trojan.Test", "Path", "file:_C:\\x.exe"), Ev(1117, t.AddSeconds(5), "Threat Name", "Trojan.Test", "Path", "file:_C:\\x.exe"));
            EventBatch svc = Batch(Ev(7045, t, "ServiceName", "Good", "ImagePath", "\"C:\\Program Files\\Good\\good.exe\""), Ev(7045, t, "ServiceName", "Odd", "ImagePath", "C:\\Users\\u\\AppData\\Local\\Temp\\odd.exe"));
            List<EventLite> fails = new List<EventLite>();
            for (int i = 0; i < 12; i++) fails.Add(Ev(4625, t.AddMinutes(i), "LogonType", "3", "IpAddress", "203.0.113.9"));
            for (int i = 0; i < 30; i++) fails.Add(Ev(4625, t.AddHours(-3).AddMinutes(i), "LogonType", "2"));
            EventBatch ps = Batch(Ev(4104, t, "ScriptBlockText", "bad"), Ev(4104, t, "ScriptBlockText", "fine"));
            List<Signal> sig = EventRules.Signals(avb, Batch(fails.ToArray()), svc, Batch(Ev(104, t, "Channel", "Application")), Batch(Ev(1102, t, "SubjectUserName", "u")), ps, delegate(string text) { return text == "bad" ? 50 : 0; }, 30);
            int nAv = 0, nSvc = 0, nOdd = 0, nClr = 0, nLogon = 0, nPs = 0;
            foreach (Signal x in sig)
            {
                if (x.Kind == SignalKind.AvDetection) nAv++; else if (x.Kind == SignalKind.NewService) nSvc++; else if (x.Kind == SignalKind.SuspiciousService) nOdd++;
                else if (x.Kind == SignalKind.LogCleared) nClr++; else if (x.Kind == SignalKind.LogonBurst) nLogon++; else if (x.Kind == SignalKind.SuspiciousScript) nPs++;
            }
            Check("사건: 이벤트 기록을 신호로 바꿈(같은 탐지의 탐지·조치 기록은 하나로, 직접 로그온 실패는 빼고, 점수 낮은 스크립트는 뺌)",
                nAv == 1 && nSvc == 1 && nOdd == 1 && nClr == 2 && nLogon == 1 && nPs == 1, nAv + " " + nSvc + " " + nOdd + " " + nClr + " " + nLogon + " " + nPs);
            Check("사건: 기록이 없으면 신호도 없음", EventRules.Signals(none, none, none, none, none, none, null, 30).Count == 0, "");
        }

        /// <summary>Windows에서만: 실제 백신 상태와 이벤트 신호를 읽어 봅니다(읽기만 함).</summary>
        void TestAvAndIncidentsLive()
        {
            DefenderStatus d = AvHealth.Read();
            string other = AvProducts.ActiveOther();
            List<HardeningItem> items = AvRules.Check(d, other);
            Check("백신 감독: 실제 상태 읽기", items.Count >= 1, "Defender 조회 " + (d.Error ?? "성공") + " · 모드 " + (d.RunningMode ?? "-") + " · 다른 백신 " + (other ?? "없음"));
            foreach (HardeningItem h in items) Line("  [" + HardeningItem.StatusText(h.Status) + "] " + h.Title + " — " + h.Detail);
            DateTime t0 = DateTime.Now;
            List<Signal> signals = Hardening.IncidentSignals(AppConfig.Load(Program.ConfigDir).DetectRules);
            int[] n = new int[10];
            foreach (Signal s in signals) n[(int)s.Kind]++;
            List<Incident> found = IncidentRules.Correlate(signals);
            Check("사건: 실제 이벤트 기록을 신호로 읽고 엮기", true, "신호 " + signals.Count + "개(백신 탐지 " + n[0] + ", 로그 삭제 " + n[2] + ", 새 서비스 " + n[3] + ", 수상한 서비스 " + n[4] + ", 로그온 실패 몰림 " + n[5]
                + ", 의심 스크립트 " + n[6] + ", 보호 꺼짐 " + n[8] + ", 원격 열림 " + n[9] + ") → 사건 " + found.Count + "건, " + (DateTime.Now - t0).TotalSeconds.ToString("0.0") + "초");
            foreach (Incident i in found) Line("  [" + (i.Severity >= 2 ? "위험" : "주의") + "] " + i.Title + " — 신호 " + i.Signals.Count + "개");
        }

        static HardeningItem ById(List<HardeningItem> items, string id)
        {
            foreach (HardeningItem h in items) if (h.Id == id) return h;
            return null;
        }

        void TestAvRules()
        {
            List<HardeningItem> r = AvRules.Check(null, null);
            Check("백신 감독: 상태를 못 읽으면 확인 불가 한 줄", r.Count == 1 && r[0].Status == CheckStatus.Unknown, r.Count.ToString());
            DefenderStatus d = new DefenderStatus();
            d.Error = "ManagementException";
            Check("백신 감독: 조회 오류도 확인 불가", AvRules.Check(d, null)[0].Status == CheckStatus.Unknown, "");
            r = AvRules.Check(d, "AhnLab V3");
            Check("백신 감독: 다른 백신이 보호 중이라 Defender 조회가 안 되는 것은 오류가 아님(참고)", r.Count == 1 && r[0].Status == CheckStatus.Info && r[0].Detail.Contains("AhnLab V3"), r[0].Status.ToString());

            d = new DefenderStatus();
            d.AntivirusEnabled = false; d.RunningMode = "Not running";
            r = AvRules.Check(d, "AhnLab V3 Internet Security 9.0");
            Check("백신 감독: 다른 백신이 보호 중이면 Defender 세부 항목은 만들지 않고 참고 한 줄", r.Count == 1 && r[0].Status == CheckStatus.Info && r[0].Detail.Contains("AhnLab") && r[0].Weight == 0, r.Count + " " + r[0].Status);
            d.AntivirusEnabled = true; d.RunningMode = "Passive Mode";
            Check("백신 감독: 수동 모드의 Defender도 해당 없음", AvRules.Check(d, "X").Count == 1 && !AvRules.DefenderActive(d), "");

            d = new DefenderStatus();
            d.AntivirusEnabled = true; d.RealTimeEnabled = true; d.RunningMode = "Normal"; d.TamperProtected = true; d.SignatureAgeDays = 0; d.QuickScanAgeDays = 2; d.ControlledFolderAccess = 0;
            d.Exclusions = new List<string>();
            r = AvRules.Check(d, null);
            Check("백신 감독: 정상 상태는 모두 양호(랜섬웨어 방지는 선택이라 참고)", ById(r, "av-sig").Status == CheckStatus.Good && ById(r, "av-excl").Status == CheckStatus.Good && ById(r, "av-tamper").Status == CheckStatus.Good
                && ById(r, "av-cfa").Status == CheckStatus.Info && ById(r, "av-scan") == null, r.Count.ToString());
            d.SignatureAgeDays = 5;
            Check("백신 감독: 진단 데이터 5일이면 주의", ById(AvRules.Check(d, null), "av-sig").Status == CheckStatus.Caution, "");
            d.SignatureAgeDays = 20;
            Check("백신 감독: 진단 데이터 20일이면 취약", ById(AvRules.Check(d, null), "av-sig").Status == CheckStatus.Bad, "");
            d.TamperProtected = false; d.ControlledFolderAccess = 1; d.QuickScanAgeDays = 45;
            r = AvRules.Check(d, null);
            Check("백신 감독: 변조 보호 꺼짐은 주의, 제어된 폴더 액세스 켜짐은 양호, 오래된 검사는 참고", ById(r, "av-tamper").Status == CheckStatus.Caution && ById(r, "av-cfa").Status == CheckStatus.Good && ById(r, "av-scan").Status == CheckStatus.Info, "");

            d.Exclusions = new List<string>(new string[] { @"D:\Projects\build", "C:\\", @"C:\Users\u\AppData\Local\Temp", ".exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" });
            HardeningItem ex = ById(AvRules.Check(d, null), "av-excl");
            Check("백신 감독: 드라이브 전체·임시 폴더·실행 파일 확장자·명령 해석기 제외는 주의", ex.Status == CheckStatus.Caution && ex.Detail.Contains("4"), ex.Detail);
            d.Exclusions = new List<string>(new string[] { @"D:\Projects\build" });
            Check("백신 감독: 평범한 제외는 참고(직접 넣은 것인지 확인)", ById(AvRules.Check(d, null), "av-excl").Status == CheckStatus.Info, "");
            d.Exclusions = null; d.ExclusionsHidden = true;
            Check("백신 감독: 제외 목록을 볼 권한이 없으면 확인 불가", ById(AvRules.Check(d, null), "av-excl").Status == CheckStatus.Unknown, "");
            Check("백신 감독: 위험한 제외 판별", AvRules.RiskyExclusion("C:\\") != null && AvRules.RiskyExclusion(@"C:\Users\u\Downloads") != null && AvRules.RiskyExclusion(@"C:\Users\u") != null
                && AvRules.RiskyExclusion(@"C:\ProgramData\x") != null && AvRules.RiskyExclusion(@"D:\Work\repo") == null && AvRules.RiskyExclusion("log") == null && AvRules.RiskyExclusion("") == null, "");
        }
    }
}
