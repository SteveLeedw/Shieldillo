// 자가 진단(0.12.0): 보내기 흔적 규칙(파일 선택 창·클립보드), 감시 시작 때 알아 두기, 사건 권장 순서 정리.
// 여기 나오는 번호·경로·프로그램 상태는 모두 꾸며 낸 값입니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.App
{
    public partial class SelfTest
    {
        void TestSendRules()
        {
            Check("보내기: 프로그램 종류 가리기", SendRules.Classify(@"C:\Program Files\Google\Chrome\Application\chrome.exe") == AppKind.Browser && SendRules.Classify("MSEDGE.EXE") == AppKind.Browser
                && SendRules.Classify("KakaoTalk.exe") == AppKind.Messenger && SendRules.Classify("OUTLOOK.EXE") == AppKind.Mail && SendRules.Classify("mstsc.exe") == AppKind.Transfer
                && SendRules.Classify("notepad.exe") == AppKind.Other && SendRules.Classify("WINWORD.EXE") == AppKind.Other && SendRules.Classify("") == AppKind.Other, "");
            Check("보내기: 프로그램 이름표", SendRules.Label("Chrome.exe") == "chrome (브라우저)" && SendRules.Label("KakaoTalk") == "kakaotalk (메신저)" && SendRules.Label("notepad.exe") == "notepad (그 밖의 프로그램)", SendRules.Label("Chrome.exe"));
            DateTime now = new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
            Check("보내기: 방금 만들었거나 고친 파일은 '저장'으로 보고 뺌", SendRules.LooksSaved(now, now.AddSeconds(-3), now.AddSeconds(-3)) && SendRules.LooksSaved(now, now.AddDays(-30), now.AddSeconds(-5))
                && !SendRules.LooksSaved(now, now.AddDays(-30), now.AddMinutes(-5)), "");
            List<string> a = new List<string>(new string[] { @"C:\d\a.docx", @"C:\d\b.docx", @"C:\d\c.docx" });
            List<string> b = new List<string>(new string[] { @"C:\d\x.docx", @"C:\d\y.docx", @"C:\d\a.docx", @"C:\d\b.docx" });
            List<string> picks = SendRules.NewPicks(a, b, true, 5);
            Check("보내기: 최근 목록 앞에 새로 온 파일만 고른 것으로 봄", picks.Count == 2 && picks[0] == @"C:\d\x.docx" && picks[1] == @"C:\d\y.docx", picks.Count.ToString());
            Check("보내기: 목록이 그대로면 고른 것 없음", SendRules.NewPicks(a, a, false, 5).Count == 0, "");
            picks = SendRules.NewPicks(a, a, true, 5);
            Check("보내기: 맨 앞 파일을 다시 고르면 그 파일 하나", picks.Count == 1 && picks[0] == @"C:\d\a.docx", picks.Count.ToString());
            picks = SendRules.NewPicks(a, new List<string>(new string[] { @"C:\d\b.docx", @"C:\d\a.docx", @"C:\d\c.docx" }), true, 5);
            Check("보내기: 예전에 골랐던 파일을 다시 고르면 맨 앞으로 온 그 파일", picks.Count == 1 && picks[0] == @"C:\d\b.docx", picks.Count.ToString());
            Check("보내기: 목록이 비면 고른 것 없음", SendRules.NewPicks(a, new List<string>(), true, 5).Count == 0, "");
        }

        void TestSendWatch()
        {
            PiiSummary pii = PiiRules.Scan("주민등록번호 " + FakeRrn("900101", 1, "23456") + " 카드 " + FakeCard("453201511283036"));
            DateTime now = new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
            long stamp = 1;
            List<string> recent = new List<string>(new string[] { @"C:\old\old.docx" });
            List<KeyValuePair<string, string>> visited = new List<KeyValuePair<string, string>>();
            string front = "explorer";
            Dictionary<string, bool> hasPii = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, DateTime> written = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

            PiiTracker t = new PiiTracker(null);
            SendWatch w = new SendWatch();
            w.Tracker = t;
            w.Stamp = delegate { return stamp; };
            w.Recent = delegate(int max) { return new List<string>(recent); };
            w.LastVisited = delegate(int max) { return new List<KeyValuePair<string, string>>(visited); };
            w.ForegroundApp = delegate { return front; };
            string frontTitle = "";
            w.ForegroundTitle = delegate { return frontTitle; };
            w.CheckFile = delegate(string p) { return hasPii.ContainsKey(p) ? pii : null; };
            w.Times = delegate(string p) { DateTime d; return written.TryGetValue(p, out d) ? new DateTime[] { d.AddDays(-1), d } : null; };
            List<string> alerts = new List<string>();
            w.Alert = delegate(PiiMove m, string msg) { alerts.Add(msg); };

            string doc = @"C:\Users\u\Documents\계약서.docx", note = @"C:\Users\u\Documents\메모.docx", fresh = @"C:\Users\u\Documents\새로저장.docx";
            hasPii[doc] = true; hasPii[fresh] = true;
            written[doc] = now.AddDays(-3); written[note] = now.AddDays(-3); written[fresh] = now.AddSeconds(-2); written[@"C:\old\old.docx"] = now.AddDays(-9);
            hasPii[@"C:\old\old.docx"] = true;

            w.Poll(now);
            Check("보내기: 감시를 켜기 전에 고른 파일은 알리지 않음", t.Recent(10).Count == 0 && alerts.Count == 0, "");

            // 브라우저가 선택 창에서 개인정보 파일을 고름
            recent.Insert(0, doc); stamp++;
            visited.Insert(0, new KeyValuePair<string, string>("chrome.exe", @"C:\Users\u\Documents"));
            w.Poll(now);
            List<PiiMove> r = t.Recent(10);
            Check("보내기: 브라우저가 선택 창에서 개인정보 파일을 고르면 기록 + 알림", r.Count == 1 && r[0].Kind == "pick" && r[0].Path == doc && r[0].Place == "chrome (브라우저)" && r[0].Outbound && alerts.Count == 1,
                r.Count + " " + (r.Count > 0 ? r[0].Place : ""));
            Check("보내기: 기록과 알림에 번호가 그대로 없음", r.Count == 1 && !r[0].Summary.Contains("900101") && !alerts[0].Contains(FakeRrn("900101", 1, "23456")), "");
            w.Poll(now);
            Check("보내기: 바뀐 것이 없으면 다시 알리지 않음", t.Recent(10).Count == 1, "");

            // 개인정보 없는 파일, 방금 저장한 파일, 편집 프로그램
            recent.Insert(0, note); stamp++; w.Poll(now);
            Check("보내기: 개인정보 없는 파일은 기록하지 않음", t.Recent(10).Count == 1, "");
            recent.Insert(0, fresh); stamp++; w.Poll(now);
            Check("보내기: 방금 저장한 파일(저장 창)은 기록하지 않음", t.Recent(10).Count == 1, "");
            visited.Insert(0, new KeyValuePair<string, string>("WINWORD.EXE", @"C:\Users\u\Documents"));
            stamp++; recent.Remove(doc); recent.Insert(0, doc); w.Poll(now);
            Check("보내기: 편집 프로그램에서 연 것은 기록하지 않음", t.Recent(10).Count == 1, t.Recent(10).Count.ToString());
            w.AllApps = true;
            stamp++; w.Poll(now);
            r = t.Recent(10);
            Check("보내기: '모든 프로그램' 설정이면 편집 프로그램도 기록(같은 파일을 다시 고른 것도 잡음)", r.Count == 2 && r[0].Place == "winword (그 밖의 프로그램)", r.Count + " " + r[0].Place);
            w.AllApps = false;

            // 어느 프로그램인지 폴더가 맞지 않으면 앞에 있는 창으로 짐작
            string other = @"D:\자료\명단.xlsx";
            hasPii[other] = true; written[other] = now.AddDays(-2);
            front = "KakaoTalk";
            recent.Insert(0, other); stamp++; w.Poll(now);
            r = t.Recent(10);
            Check("보내기: 선택 창 기록의 폴더가 맞지 않으면 앞에 있던 창으로 짐작하고 '?'를 붙임", r.Count == 3 && r[0].Place == "kakaotalk (메신저) ?" && alerts[alerts.Count - 1].Contains("짐작"), r[0].Place);

            // 스토어 앱은 선택 창을 대행 프로그램(PickerHost)으로 띄움 → 앞에 있는 창으로 짐작
            string viaHost = @"C:\Users\u\Desktop\스토어앱.docx";
            hasPii[viaHost] = true; written[viaHost] = now.AddDays(-2);
            visited.Insert(0, new KeyValuePair<string, string>("PickerHost.exe", @"C:\Users\u\Desktop"));
            front = "olk";
            recent.Insert(0, viaHost); stamp++; w.Poll(now);
            Check("보내기: 스토어 앱의 선택 창(PickerHost)은 앞에 있던 창으로 짐작", t.Recent(1)[0].Path == viaHost && t.Recent(1)[0].Place == "olk (메일) ?", t.Recent(1)[0].Place);
            List<string> trace = new List<string>();
            w.Trace = delegate(string line) { trace.Add(line); };
            recent.Insert(0, note); stamp++; w.Poll(now);
            Check("보내기: 진단 기록에는 판단만 남고 경로·번호는 없음", trace.Count >= 2 && !string.Join(" ", trace.ToArray()).Contains("메모") && !string.Join(" ", trace.ToArray()).Contains("900101"), trace.Count.ToString());
            w.Trace = null;

            // 클립보드: 파일
            front = "explorer";
            int n = t.Recent(50).Count;
            w.OnClipboard(new string[] { doc, note }, null, now);
            r = t.Recent(50);
            Check("보내기: 개인정보 파일을 복사하면 '클립보드에 복사' 기록(나간 곳은 아직 없음)", r.Count == n + 1 && r[0].Kind == "clip" && r[0].Path == doc && !r[0].Outbound, (r.Count - n).ToString());
            w.OnClipboard(new string[] { doc, note }, null, now.AddSeconds(1));
            Check("보내기: 같은 복사 알림이 연달아 와도 한 번만 기록", t.Recent(50).Count == n + 1, "");
            w.Poll(now.AddSeconds(5));
            Check("보내기: 복사한 프로그램 창에 그대로 있으면 알리지 않음", t.Recent(50).Count == n + 1, "");
            front = "notepad"; w.Poll(now.AddSeconds(8));
            Check("보내기: 편집 프로그램 창으로 가도 알리지 않음", t.Recent(50).Count == n + 1, "");
            front = "KakaoTalk"; int alertsBefore = alerts.Count; w.Poll(now.AddSeconds(12));
            r = t.Recent(50);
            Check("보내기: 복사한 채로 메신저 창을 쓰면 기록 + 알림('붙여 넣었는지는 알 수 없음')", r.Count == n + 2 && r[0].Kind == "clipuse" && r[0].Path == doc && r[0].Place == "kakaotalk (메신저)" && alerts.Count == alertsBefore + 1
                && alerts[alerts.Count - 1].Contains("알 수 없습니다"), r[0].Kind + " " + r[0].Place);
            w.Poll(now.AddSeconds(20));
            Check("보내기: 같은 프로그램은 한 번만 알림", t.Recent(50).Count == n + 2, "");
            front = "chrome"; w.Poll(now.AddSeconds(30));
            Check("보내기: 다른 종류의 창(브라우저)으로 가면 따로 기록", t.Recent(50).Count == n + 3 && t.Recent(1)[0].Place == "chrome (브라우저)", "");

            // 창 제목: 고른 프로그램이 앞에 있으면 제목을 함께 적음
            string titled = @"C:\Users\u\Documents\제목시험.docx";
            hasPii[titled] = true; written[titled] = now.AddDays(-2);
            visited.Insert(0, new KeyValuePair<string, string>("chrome.exe", @"C:\Users\u\Documents"));
            front = "chrome"; frontTitle = "받은편지함 - Gmail - Chrome";
            recent.Insert(0, titled); stamp++; w.Poll(now.AddMinutes(1));
            Check("보내기: 고른 프로그램이 앞에 있으면 그 창 제목도 기록(어디에 올렸는지 짐작할 단서)", t.Recent(1)[0].Path == titled && t.Recent(1)[0].Place == "chrome (브라우저) · 받은편지함 - Gmail - Chrome", t.Recent(1)[0].Place);
            frontTitle = "";

            // 클립보드: 글자
            front = "notepad";
            n = t.Recent(50).Count;
            w.OnClipboard(null, "연락처 010-1234-5678 메일 a@example.com", now.AddMinutes(1));
            Check("보내기: 전화번호·메일 주소만 든 글자는 기록하지 않음", t.Recent(50).Count == n, "");
            front = "chrome"; w.Poll(now.AddMinutes(1).AddSeconds(5));
            Check("보내기: 개인정보가 아닌 것을 복사하면 붙들던 것을 놓음", t.Recent(50).Count == n, "");
            front = "notepad";
            w.OnClipboard(null, "주민등록번호 " + FakeRrn("900101", 1, "23456"), now.AddMinutes(2));
            r = t.Recent(50);
            Check("보내기: 신분 번호가 든 글자를 복사하면 기록(글자는 남기지 않음)", r.Count == n + 1 && r[0].Kind == "clip" && r[0].Path == SendWatch.TextMark && !r[0].Summary.Contains("900101"), r.Count - n + "");
            front = "OUTLOOK"; w.Poll(now.AddMinutes(2 + SendRules.ClipHoldMinutes + 1));
            Check("보내기: 복사한 지 10분이 넘으면 더 따라가지 않음", t.Recent(50).Count == n + 1, "");
            front = "shieldillo";
            w.OnClipboard(null, "주민등록번호 " + FakeRrn("900101", 1, "23456") + " ", now.AddMinutes(20));
            front = "OUTLOOK"; w.Poll(now.AddMinutes(20).AddSeconds(5));
            Check("보내기: 메일 프로그램도 같은 방식으로 기록", t.Recent(1)[0].Kind == "clipuse" && t.Recent(1)[0].Place == "outlook (메일)", t.Recent(1)[0].Place);
        }

        void TestInventoryAndSteps()
        {
            // 사건을 합칠 때 같은 주제의 안내가 겹치지 않음
            DateTime at = new DateTime(2026, 12, 18, 14, 0, 0);
            List<Signal> s = new List<Signal>();
            s.Add(new Signal(SignalKind.AvDetection, at, "Trojan.Test", "x"));
            s.Add(new Signal(SignalKind.SuspiciousService, at.AddMinutes(5), "Svc", "Svc"));
            s.Add(new Signal(SignalKind.LogCleared, at.AddMinutes(20), "Security", "Security"));
            s.Add(new Signal(SignalKind.PiiOut, at.AddHours(2), @"E:\a.docx", "a"));
            List<Incident> list = IncidentRules.Correlate(s);
            int scans = 0;
            if (list.Count == 1) foreach (string topic in list[0].StepTopics) if (topic == "scan") scans++;
            Check("사건: 합친 사건의 권장 순서에 같은 주제(백신 전체 검사 등)가 한 번만 나옴", list.Count == 1 && scans == 1 && list[0].Steps.Count == list[0].StepTopics.Count && list[0].Steps.Count == 9,
                list.Count + " " + scans + " " + (list.Count > 0 ? list[0].Steps.Count.ToString() : ""));

            // 감시를 켜면 지정한 폴더를 훑어 개인정보 파일을 알아 둠
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-inv-" + Guid.NewGuid().ToString("N"));
            string docs = Path.Combine(dir, "docs"), data = Path.Combine(dir, "data");
            Directory.CreateDirectory(docs); Directory.CreateDirectory(data);
            Guard g = null;
            try
            {
                File.WriteAllText(Path.Combine(docs, "명단.txt"), "주민등록번호 " + FakeRrn("900101", 1, "23456") + "\r\n카드 " + FakeCard("453201511283036"));
                File.WriteAllText(Path.Combine(docs, "메모.txt"), "개인정보 없음");
                PiiTracker t = new PiiTracker(data);
                Check("알아 두기: 처음에는 훑은 적 없음", t.LastInventory() == DateTime.MinValue && t.KnownCount == 0, "");
                AppConfig config = AppConfig.Load(Program.ConfigDir);
                g = new Guard(new Scanner(config, EnvironmentInfo.Detect()), config, new QuarantineStore(Path.Combine(data, "q")));
                g.WatchFiles = false; g.WatchProcesses = false; g.WatchAutoruns = false; g.WatchPiiUsb = false; g.WatchPiiCloud = false;
                g.TrackPiiLocal = true; g.LocalRoots = new List<string>(new string[] { docs }); g.Tracker = t;
                string done = null;
                g.Event += delegate(GuardEvent ev) { if (ev.Message != null && ev.Message.Contains("알아 두기")) done = ev.Message; };
                g.Start();
                for (int i = 0; i < 100 && done == null; i++) Thread.Sleep(100);
                g.Stop(); g = null;
                Check("알아 두기: 감시를 켜면 폴더를 훑어 개인정보 파일의 지문을 알아 둠", done != null && t.KnownCount == 1 && (DateTime.Now - t.LastInventory()).TotalMinutes < 5, (done ?? "알림 없음") + " / " + t.KnownCount);
                PiiTracker again = new PiiTracker(data);
                Check("알아 두기: 훑은 시각을 기억해 12시간 안에는 다시 훑지 않음", (DateTime.Now - again.LastInventory()).TotalHours < SecurityCheck.Engine.Guard.InventoryEveryHours && again.KnownCount == 1, again.LastInventory().ToString("o"));
                PiiSummary found = PiiRules.Scan("주민등록번호 " + FakeRrn("900101", 1, "23456") + "\r\n카드 " + FakeCard("453201511283036"));
                PiiMove m = again.Observe(@"E:\사본.txt", QuarantineStore.Sha256Of(Path.Combine(docs, "명단.txt")), 10, found, "E: (USB)", delegate(string p) { return true; });
                Check("알아 두기: 그 뒤에 생긴 복사본은 원본을 알려 줌", m != null && m.Kind == "copy" && m.From == Path.Combine(docs, "명단.txt"), m == null ? "null" : m.Kind);
                PiiMove logged = again.Log("pick", @"C:\x.docx", "chrome (브라우저)", "요약", 1);
                Check("이동 추적: 흔적 기록(선택 창·클립보드)도 같은 기록에 남고 이름표가 있음", logged.Outbound && again.Recent(1)[0].Kind == "pick" && PiiTracker.KindLabel("pick") == "선택 창에서 고름"
                    && PiiTracker.KindLabel("clip") == "클립보드에 복사" && PiiTracker.KindLabel("clipuse") == "복사한 채로 창 사용", "");
            }
            finally
            {
                if (g != null) try { g.Stop(); } catch { }
                try { Directory.Delete(dir, true); } catch { }
            }
        }
    }
}
