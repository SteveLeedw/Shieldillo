// 자가 진단(0.13.0): 파일 읽기 감사 기록 가리기, 클라우드 폴더가 실제로 동기화 중인지.
// 여기 나오는 경로·프로그램·시각은 모두 꾸며 낸 값입니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class SelfTest
    {
        static ReadEvent Rd(DateTime when, string path, string process)
        {
            ReadEvent e = new ReadEvent();
            e.When = when; e.Path = path; e.Process = process; e.Pid = 100;
            return e;
        }

        void TestReadAudit()
        {
            Check("읽기 감사: 백신·색인·탐색기·이 프로그램은 조용한 프로그램", ReadRules.IsQuiet(@"C:\Windows\explorer.exe", "shieldillo") && ReadRules.IsQuiet(@"C:\Program Files\AhnLab\V3IS90\V3Svc.exe", "shieldillo")
                && ReadRules.IsQuiet("SearchProtocolHost.exe", "shieldillo") && ReadRules.IsQuiet("MsMpEng.exe", "shieldillo") && ReadRules.IsQuiet(@"D:\x\Shieldillo.exe", "shieldillo") && ReadRules.IsQuiet("", "shieldillo")
                && !ReadRules.IsQuiet("chrome.exe", "shieldillo") && !ReadRules.IsQuiet("notepad.exe", "shieldillo"), "");
            Check("읽기 감사: 브라우저·메신저·메일·전송 프로그램의 읽기만 기록(모두 보기 설정이면 조용한 것만 뺌)", ReadRules.Worth("chrome.exe", false, "shieldillo") && ReadRules.Worth("KakaoTalk.exe", false, "shieldillo")
                && ReadRules.Worth("OUTLOOK.EXE", false, "shieldillo") && !ReadRules.Worth("WINWORD.EXE", false, "shieldillo") && ReadRules.Worth("WINWORD.EXE", true, "shieldillo")
                && !ReadRules.Worth("explorer.exe", true, "shieldillo"), "");
            Check("보내기: 창 제목은 60자까지, 줄바꿈 없이", SendRules.ShortTitle("a\tb\r\nc") == "a b  c" && SendRules.ShortTitle(new string('x', 80)).Length == 61 && SendRules.ShortTitle(null) == "", "");

            PiiSummary pii = PiiRules.Scan("주민등록번호 " + FakeRrn("900101", 1, "23456"));
            string doc = @"C:\Users\u\Documents\계약서.docx", other = @"C:\Users\u\Documents\메모.docx";
            PiiTracker t = new PiiTracker(null);
            t.Observe(doc, "aaa", 10, pii, "", null);
            Check("읽기 감사: 알아 둔 파일을 경로로 찾음", t.Find(doc) != null && t.Find(other) == null && t.KnownPaths().Count == 1, "");
            int n0 = t.Recent(100).Count;

            DateTime now = new DateTime(2026, 12, 18, 15, 0, 0);
            List<ReadEvent> log = new List<ReadEvent>();
            bool denied = false;
            string front = "chrome", title = "받은편지함 - Gmail - Chrome";
            ReadWatch w = new ReadWatch(null, now, 7);
            w.Tracker = t;
            w.Events = delegate(DateTime since)
            {
                List<ReadEvent> list = new List<ReadEvent>();
                foreach (ReadEvent e in log) if (e.When > since) list.Add(e);
                return new KeyValuePair<List<ReadEvent>, bool>(list, denied);
            };
            w.FrontApp = delegate { return front; };
            w.FrontTitle = delegate { return title; };
            List<string> alerts = new List<string>();
            w.Alert = delegate(PiiMove m, string msg) { alerts.Add(msg); };

            log.Add(Rd(now.AddSeconds(-5), doc, @"C:\Program Files\AhnLab\V3IS90\V3Svc.exe"));
            log.Add(Rd(now.AddSeconds(-4), doc, @"C:\Windows\explorer.exe"));
            log.Add(Rd(now.AddSeconds(-4), other, @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
            log.Add(Rd(now.AddSeconds(-3), doc, @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"));
            w.Poll(now);
            Check("읽기 감사: 백신·탐색기의 읽기, 개인정보 파일이 아닌 것, 편집 프로그램의 읽기는 기록하지 않음", t.Recent(100).Count == n0 && alerts.Count == 0, (t.Recent(100).Count - n0).ToString());

            log.Add(Rd(now.AddSeconds(1), doc, @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
            log.Add(Rd(now.AddSeconds(1).AddMilliseconds(300), doc, @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
            w.Poll(now.AddSeconds(3));
            List<PiiMove> r = t.Recent(100);
            Check("읽기 감사: 브라우저가 개인정보 파일을 읽으면 기록 + 알림(여러 번 나눠 읽어도 한 건, 그때 창 제목 포함)", r.Count == n0 + 1 && r[0].Kind == "read" && r[0].Path == doc
                && r[0].Place == "chrome (브라우저) · 받은편지함 - Gmail - Chrome" && r[0].Outbound && r[0].When == now.AddSeconds(1) && alerts.Count == 1 && alerts[0].Contains("읽었습니다"), r.Count - n0 + " " + r[0].Place);
            Check("읽기 감사: 기록과 알림에 번호가 없음", !r[0].Summary.Contains("900101") && !alerts[0].Contains("900101"), "");
            w.Poll(now.AddSeconds(8));
            Check("읽기 감사: 이미 읽어 온 기록은 다시 읽어 오지 않음", t.Recent(100).Count == n0 + 1, "");

            front = "explorer";
            log.Add(Rd(now.AddSeconds(30), doc, @"C:\Program Files (x86)\Kakao\KakaoTalk\KakaoTalk.exe"));
            log.Add(Rd(now.AddMinutes(3), doc, @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
            w.Poll(now.AddMinutes(10));
            r = t.Recent(100);
            Check("읽기 감사: 메신저의 읽기도 기록, 1분 넘게 지나 다시 읽으면 새 기록, 지난 기록에는 창 제목을 붙이지 않음", r.Count == n0 + 3 && r[1].Place == "kakaotalk (메신저)" && r[0].Place == "chrome (브라우저)", r.Count - n0 + " " + r[0].Place);

            denied = true;
            log.Add(Rd(now.AddMinutes(20), doc, "chrome.exe"));
            w.Poll(now.AddMinutes(21));
            Check("읽기 감사: 관리자 권한이 없어 로그를 못 읽으면 표시만 하고 넘어감", w.Denied && t.Recent(100).Count == n0 + 3, "");
            denied = false;
            w.Poll(now.AddMinutes(22));
            Check("읽기 감사: 못 읽은 동안의 기록은 권한이 생기면 이어서 읽음", !w.Denied && t.Recent(100).Count == n0 + 4, (t.Recent(100).Count - n0).ToString());

            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-read-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                ReadWatch a = new ReadWatch(dir, now, 7);
                a.Tracker = t; a.Events = w.Events; a.FrontApp = w.FrontApp; a.FrontTitle = w.FrontTitle;
                a.Poll(now.AddMinutes(30));
                int after = t.Recent(100).Count;
                ReadWatch b = new ReadWatch(dir, now.AddMinutes(31), 7);
                b.Tracker = t; b.Events = w.Events; b.FrontApp = w.FrontApp; b.FrontTitle = w.FrontTitle;
                b.Poll(now.AddMinutes(31));
                Check("읽기 감사: 마지막으로 읽은 시각을 기억해 다시 실행해도 같은 기록을 또 남기지 않음", t.Recent(100).Count == after && File.Exists(Path.Combine(dir, "read-audit-last.txt")), (t.Recent(100).Count - after).ToString());
                Check("읽기 감사: 켠 적이 없으면 꺼진 상태", !ReadAuditSetup.IsEnabled(dir), "");
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
            Check("읽기 감사: 장치 경로가 아니면 그대로 둠", ReadAudit.DosPath(@"C:\a\b.txt") == @"C:\a\b.txt" && ReadAudit.DosPath("") == "", "");
            Check("이동 추적: '프로그램이 읽음' 이름표", PiiTracker.KindLabel("read") == "프로그램이 읽음", PiiTracker.KindLabel("read"));
        }

        void TestScanCache()
        {
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-cache-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string docs = Path.Combine(dir, "docs"), data = Path.Combine(dir, "data");
            Directory.CreateDirectory(docs); Directory.CreateDirectory(data);
            try
            {
                string rrn = FakeRrn("850315", 2, "34567");
                string pii = Path.Combine(docs, "명단.txt"), memo = Path.Combine(docs, "메모.txt"), memo2 = Path.Combine(docs, "메모2.txt");
                File.WriteAllText(pii, "홍길동 " + rrn, new System.Text.UTF8Encoding(false));
                File.WriteAllText(memo, "회의 2024-01-15", new System.Text.UTF8Encoding(false));
                File.WriteAllText(memo2, "점심 메뉴", new System.Text.UTF8Encoding(false));
                List<string> roots = new List<string>();
                roots.Add(docs);
                string cacheFile = Path.Combine(data, "pii-scan-cache.tsv");
                PiiTracker tracker = new PiiTracker(data);

                ScanCache cache = new ScanCache(cacheFile, "t1");
                PiiScanner sc = new PiiScanner();
                sc.Cache = cache; sc.KnownLookup = tracker.Find;
                PiiScanResult r1 = sc.Run(roots, null, null, null);
                cache.Save();
                tracker.Inventory(roots, PiiScanner.Known(r1), delegate(string p) { return File.Exists(p); });
                Check("알아 두기: 처음에는 모두 읽음(3개 읽고 개인정보 파일 1개, 건너뜀 0)", r1.Scanned == 3 && r1.Files.Count == 1 && r1.Skipped == 0 && cache.Count == 2, "읽음 " + r1.Scanned + ", 건너뜀 " + r1.Skipped + ", 기억 " + cache.Count);
                Check("알아 두기: 확장자별 개수·시간을 셈", r1.ByExt.ContainsKey(".txt") && r1.ByExt[".txt"][0] == 3, "");
                string saved = File.ReadAllText(cacheFile);
                Check("알아 두기: 기억 파일에는 경로·크기·시각만(내용·번호 없음)", saved.Contains("메모.txt") && !saved.Contains(rrn) && !saved.Contains("명단.txt") && !saved.Contains("회의"), "");

                cache = new ScanCache(cacheFile, "t1");
                sc = new PiiScanner();
                sc.Cache = cache; sc.KnownLookup = tracker.Find;
                PiiScanResult r2 = sc.Run(roots, null, null, null);
                List<PiiKnown> k2 = PiiScanner.Known(r2);
                Check("알아 두기: 두 번째에는 바뀐 것이 없어 하나도 다시 읽지 않음(개인정보 파일은 그대로 1개)", r2.Scanned == 0 && r2.Skipped == 3 && r2.Reused.Count == 1 && k2.Count == 1 && k2[0].Path == pii, "읽음 " + r2.Scanned + ", 건너뜀 " + r2.Skipped + ", 그대로 씀 " + r2.Reused.Count);

                // 개인정보가 없던 파일에 번호가 들어감(크기·시각이 바뀜) → 그 파일만 다시 읽어 찾아냄
                File.WriteAllText(memo, "회의 2024-01-15 참석자 " + rrn, new System.Text.UTF8Encoding(false));
                File.SetLastWriteTime(memo, DateTime.Now.AddSeconds(5));
                // 개인정보 파일을 고침 → 다시 읽음
                File.WriteAllText(pii, "홍길동 " + rrn + " 김철수 " + FakeRrn("900101", 1, "23456"), new System.Text.UTF8Encoding(false));
                File.SetLastWriteTime(pii, DateTime.Now.AddSeconds(5));
                cache = new ScanCache(cacheFile, "t1");
                sc = new PiiScanner();
                sc.Cache = cache; sc.KnownLookup = tracker.Find;
                PiiScanResult r3 = sc.Run(roots, null, null, null);
                Check("알아 두기: 고친 파일 2개만 다시 읽고 둘 다 개인정보 파일로 찾음(그대로인 1개는 건너뜀)", r3.Scanned == 2 && r3.Skipped == 1 && r3.Files.Count == 2 && r3.Reused.Count == 0, "읽음 " + r3.Scanned + ", 건너뜀 " + r3.Skipped + ", 찾음 " + r3.Files.Count);

                PiiScanResult plain = new PiiScanner().Run(roots, null, null, null);
                Check("알아 두기: 직접 누르는 검사는 기억을 쓰지 않고 늘 모두 읽음", plain.Scanned == 3 && plain.Skipped == 0, "읽음 " + plain.Scanned);

                ScanCache other = new ScanCache(cacheFile, "t2");
                Check("알아 두기: 검사 규칙의 판이 바뀌면 기억을 버리고 다시 봄", other.Count == 0 && new ScanCache(cacheFile, "t1").Count >= 1, "");
                Check("알아 두기: 크기나 시각이 다르면 '그대로'가 아님", !cache.IsClean(memo2, 999, File.GetLastWriteTimeUtc(memo2)) && !cache.IsClean(memo2, new FileInfo(memo2).Length, DateTime.UtcNow.AddDays(1)) && cache.IsClean(memo2, new FileInfo(memo2).Length, File.GetLastWriteTimeUtc(memo2)), "");
            }
            finally { try { Directory.Delete(dir, true); } catch (Exception) { } }
        }

        void TestOwnCanary()
        {
            // Defender가 실시간 보호 중이면 탐지 시험을 보내지 않고 AMSI를 씀(보내면 Windows 보안에 '위협 발견'이 남음)
            EnvironmentInfo e = new EnvironmentInfo();
            e.IsWindows = true; e.AmsiAvailable = true; e.DefenderRealtime = true; e.DefenderPath = @"C:\x\MpCmdRun.exe"; e.DefenderService = "Running / Auto";
            e.EnsureAmsiTrust();
            Check("탐지 시험: Defender가 실시간 보호 중이면 시험 문자열을 보내지 않고 AMSI를 씀", e.AmsiCanary == true && e.AmsiCanarySkipped && e.AmsiUsable && e.AmsiText.Contains("생략"), e.AmsiText);
            EnvironmentInfo other = new EnvironmentInfo();
            other.IsWindows = false; other.AmsiAvailable = true; other.DefenderRealtime = false;
            other.EnsureAmsiTrust();
            Check("탐지 시험: 다른 백신이면 생략하지 않음(시험해서 정함)", other.AmsiCanary != null && !other.AmsiCanarySkipped, "");
            EnvironmentInfo stopped = new EnvironmentInfo();
            stopped.IsWindows = false; stopped.AmsiAvailable = true; stopped.DefenderRealtime = true; stopped.DefenderPath = @"C:\x\MpCmdRun.exe"; stopped.DefenderService = "Stopped / Manual";
            stopped.EnsureAmsiTrust();
            Check("탐지 시험: Defender 서비스가 멈춰 있으면 생략하지 않음", !stopped.AmsiCanarySkipped, "");

            // 시험 문자열 탐지 기록은 실제 위협이 아님
            Check("탐지 기록: EICAR·AMSI 시험 이름을 알아봄", EventRules.IsTestDetection("Virus:DOS/EICAR_Test_File") && EventRules.IsTestDetection("Virus:Win32/MpTest!amsi") && !EventRules.IsTestDetection("Trojan:Win32/Sample") && !EventRules.IsTestDetection(""), "");
            DateTime now = DateTime.Now;
            HardeningItem h = EventRules.AvDetections(Batch(Ev(1116, now, "Threat Name", "Virus:DOS/EICAR_Test_File", "Path", @"amsi:_\Device\HarddiskVolume3\x\Shieldillo.exe"), Ev(1116, now, "Threat Name", "Virus:Win32/MpTest!amsi")));
            Check("탐지 기록: 시험용 탐지만 있으면 양호(주의로 세지 않음)", h.Status == CheckStatus.Good && h.Detail.Contains("시험용 탐지 2건"), h.Detail);
            h = EventRules.AvDetections(Batch(Ev(1116, now, "Threat Name", "Virus:DOS/EICAR_Test_File"), Ev(1116, now, "Threat Name", "Trojan:Win32/Sample", "Path", @"file:_C:\Users\kim\Downloads\a.exe")));
            Check("탐지 기록: 실제 탐지가 섞여 있으면 주의, 시험용은 따로 셈", h.Status == CheckStatus.Caution && h.Detail.Contains("탐지 1종") && h.Detail.Contains("Trojan:Win32/Sample") && h.Detail.Contains("시험용 탐지 1건") && !h.Detail.Contains("EICAR_Test_File"), h.Detail);
            EventBatch full = Batch(Ev(1116, now, "Threat Name", "Virus:DOS/EICAR_Test_File"));
            full.Truncated = true;
            h = EventRules.AvDetections(full);
            Check("탐지 기록: 기록이 많아 다 읽지 못했으면 양호라고 하지 않음(참고)", h.Status == CheckStatus.Info && h.Detail.Contains("최근 것만"), h.Detail);
            Check("탐지 기록: 시험용 탐지의 가장 최근 시각을 적음", h.Detail.Contains("가장 최근 " + now.ToString("MM-dd HH:mm")), h.Detail);
            EventBatch none = Batch();
            List<Signal> sig = EventRules.Signals(Batch(Ev(1116, now, "Threat Name", "Virus:DOS/EICAR_Test_File"), Ev(1116, now, "Threat Name", "Trojan:Win32/Sample")), none, none, none, none, none, null, 30);
            Check("탐지 기록: 시험용 탐지는 사건 신호로 쓰지 않음", sig.Count == 1 && sig[0].Kind == SignalKind.AvDetection && sig[0].Subject == "Trojan:Win32/Sample", sig.Count.ToString());
        }

        void TestActionCenter()
        {
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-actions-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            try
            {
                DateTime t = new DateTime(2026, 12, 19, 10, 0, 0);
                ActionLog log = new ActionLog(dir);
                log.Add(ActionLog.Autorun("UpdaterHelper", @"HKCU\...\Run", "HKCU", "Run", "UpdaterHelper", t));
                log.Add(ActionLog.Removed("낡은 보안 프로그램", "제거 프로그램 종료(코드 0)", t.AddMinutes(1)));
                log.Add(ActionLog.Autorun("UpdaterHelper", @"HKCU\...\Run", "HKCU", "Run", "UpdaterHelper", t.AddMinutes(5)));
                List<ActionEntry> saved = new ActionLog(dir).Load();
                Check("조치 기록: 같은 자동 실행을 다시 끄면 한 줄로 남음(제거 기록은 따로)", saved.Count == 2 && saved[1].Kind == ActionEntry.AutorunOff && saved[1].When == t.AddMinutes(5) && saved[0].Title == "낡은 보안 프로그램", saved.Count.ToString());
                Check("조치 기록: 다시 켜면 기록에서 지움", log.Remove(saved[1].Key) == 1 && new ActionLog(dir).Load().Count == 1, "");
                log.Add(ActionLog.Autorun("UpdaterHelper", @"HKCU\...\Run", "HKCU", "Run", "UpdaterHelper", t.AddMinutes(5)));

                QuarantineItem q = new QuarantineItem();
                q.Id = "q1"; q.OriginalPath = @"C:\Users\kim\Downloads\tool.exe"; q.When = t.AddMinutes(10); q.Reason = "위험 (점수 80)";
                FixRecord applied = new FixRecord(), undone = new FixRecord(), nothing = new FixRecord();
                applied.When = t.AddMinutes(3); applied.Id = "rdp"; applied.Title = "원격 데스크톱"; applied.Summary = "연결 거부로 바꿈"; applied.Undo.Add("reg\u001eM\u001eSYSTEM\\X\u001eName\u001e1");
                undone.When = t.AddMinutes(2); undone.Id = "fw"; undone.Title = "Windows 방화벽"; undone.Summary = "켬"; undone.Undo.Add("reg\u001eM\u001eSYSTEM\\X\u001eName\u001e1"); undone.Undone = true;
                nothing.When = t.AddMinutes(-5); nothing.Id = "uac"; nothing.Title = "UAC"; nothing.Summary = "이미 안전";
                AllowEntry a = new AllowEntry();
                a.Key = "file|abc"; a.Label = "key_macro.exe"; a.When = t.AddMinutes(7);
                List<ActionRow> rows = ActionCenter.Build(new QuarantineItem[] { q }, new FixRecord[] { applied, undone, nothing }, new AllowEntry[] { a }, new ActionLog(dir).Load());
                string order = "";
                foreach (ActionRow r in rows) order += r.Kind + ",";
                Check("조치·복구: 기록 네 곳을 최근 것부터 한 목록으로", rows.Count == 7 && order == "file,allow,autorun,setting,setting,program,setting,", order);
                Check("조치·복구: 격리한 파일은 파일 이름이 제목, 원래 위치가 설명", rows[0].Title == "tool.exe" && rows[0].Detail.Contains(@"C:\Users\kim\Downloads\tool.exe") && rows[0].State == ActionState.CanUndo, rows[0].Detail);
                Check("조치·복구: 되돌린 설정은 '되돌림', 바꾼 것이 없는 조치는 '되돌릴 수 없음'", rows[4].State == ActionState.Undone && rows[6].State == ActionState.Never && rows[3].State == ActionState.CanUndo, "");
                Check("조치·복구: 제거한 프로그램은 되돌릴 수 없음으로 보임", rows[5].Kind == ActionRow.Program && rows[5].State == ActionState.Never && rows[5].Title == "낡은 보안 프로그램", "");
                Check("조치·복구: 종류로 걸러 보기와 세기", ActionCenter.Filter(rows, ActionRow.Setting).Count == 3 && ActionCenter.Filter(rows, "").Count == 7 && ActionCenter.Count(rows, ActionState.CanUndo) == 4, ActionCenter.Count(rows, ActionState.CanUndo).ToString());
                Check("조치·복구: 기록이 하나도 없어도 됨", ActionCenter.Build(null, null, null, null).Count == 0, "");
                bool effects = true;
                foreach (ActionRow r in rows) if (r.State == ActionState.CanUndo && ActionCenter.UndoEffect(r).Length == 0) effects = false;
                Check("조치·복구: 되돌릴 수 있는 줄마다 '되돌리면 일어나는 일'이 있음", effects, "");

                // 조치하면 달라지는 것, 쓰는 방식에 따라 갈리는 설정
                bool all = true;
                foreach (string id in new string[] { "fw", "uac", "rdp", "ra", "acct", "wdigest", "autoplay", "shares" }) if (SettingFix.Effect(id).Length == 0) all = false;
                Check("조치 안내: 고칠 수 있는 설정 여덟 가지 모두 '달라지는 것'이 적혀 있음", all, "");
                Check("조치 안내: 원격 데스크톱·공유 폴더·원격 지원·자동 실행 창은 '모두 조치'에서 뺌", SettingFix.IsUsageChoice("rdp") && SettingFix.IsUsageChoice("shares") && SettingFix.IsUsageChoice("ra") && SettingFix.IsUsageChoice("autoplay") && !SettingFix.IsUsageChoice("fw") && !SettingFix.IsUsageChoice("uac") && !SettingFix.IsUsageChoice("wdigest") && !SettingFix.IsUsageChoice("acct"), "");
                ThreatItem rdp = new ThreatItem(), file = new ThreatItem();
                rdp.Setting = new HardeningItem(); rdp.Setting.Id = "rdp"; rdp.Setting.Status = CheckStatus.Bad;
                file.File = new FileCheckResult(); file.File.Path = @"C:\x\a.exe";
                Check("조치 안내: 파일 격리·설정 고치기에 '달라지는 것' 한 줄, 설정 가운데 갈리는 것만 뺌", Remedy.Effect(file).Contains("실행되지 않습니다") && Remedy.Effect(rdp).Contains("원격 데스크톱") && Remedy.IsUsageChoice(rdp) && !Remedy.IsUsageChoice(file), Remedy.Effect(file));
            }
            finally { try { Directory.Delete(dir, true); } catch (Exception) { } }
        }

        void TestPiiOk()
        {
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-piiok-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            PiiOk before = PiiOk.Shared;
            try
            {
                string rrn = FakeRrn("850315", 2, "34567");
                string a = Path.Combine(dir, "예시 명단.txt"), copy = Path.Combine(dir, "사본.txt"), other = Path.Combine(dir, "실제 명단.txt");
                File.WriteAllText(a, "예시입니다 주민등록번호 " + rrn, Encoding.UTF8);
                File.Copy(a, copy);
                File.WriteAllText(other, "고객 주민등록번호 " + FakeRrn("900101", 1, "23456"), Encoding.UTF8);
                string sha = QuarantineStore.Sha256Of(a);

                PiiOk ok = new PiiOk(dir);
                Check("개인정보 아님: 지문으로 넣고 찾음", ok.Add(sha, a) && ok.Has(sha) && ok.Count == 1 && !ok.Add(sha, a), "");
                Check("개인정보 아님: 지문이 아닌 값은 받지 않음", !ok.Add("abc", "x") && !ok.Add(null, "x") && ok.Count == 1, "");
                PiiOk again = new PiiOk(dir);
                List<PiiOkEntry> all = again.All();
                Check("개인정보 아님: 저장하고 다시 읽음(파일 이름만 남기고 폴더는 적지 않음)", all.Count == 1 && all[0].Sha == sha && all[0].Name == "예시 명단.txt" && !File.ReadAllText(Path.Combine(dir, "pii-ok.tsv")).Contains(dir), all.Count > 0 ? all[0].Name : "");

                PiiOk.Shared = ok;
                PiiScanResult r = new PiiScanner().Run(new string[] { dir }, null, null, null);
                int found = r.Files.Count;
                PiiScanner.DropConfirmed(r);
                bool onlyOther = r.Files.Count == 1 && string.Equals(r.Files[0].Path, other, StringComparison.OrdinalIgnoreCase);
                Check("개인정보 아님: 확인해 둔 파일과 같은 내용의 사본은 검사 결과에서 빠지고 센 수가 남음", found == 3 && onlyOther && r.Confirmed == 2, found + " → " + r.Files.Count + " · 뺀 수 " + r.Confirmed);
                List<PiiKnown> known = PiiScanner.Known(r);
                Check("개인정보 아님: 알아 두는 목록에도 들어가지 않음", known.Count == 1 && known[0].Path == other, known.Count.ToString());

                PiiTracker t = new PiiTracker(null);
                PiiSummary sum = PiiRules.Scan("주민등록번호 " + rrn);
                t.Observe(a, sha, 10, sum, "", delegate(string p) { return true; });
                t.Observe(copy, sha, 10, sum, "", delegate(string p) { return true; });
                Check("개인정보 아님: 표시하면 이미 알아 둔 목록에서도 같은 내용의 파일을 모두 뺌", t.KnownCount == 2 && t.Forget(sha) == 2 && t.KnownCount == 0, t.KnownCount.ToString());

                File.AppendAllText(a, "\r\n추가 " + FakeRrn("700707", 1, "11111"), Encoding.UTF8);
                r = new PiiScanner().Run(new string[] { dir }, null, null, null);
                PiiScanner.DropConfirmed(r);
                Check("개인정보 아님: 파일 내용이 바뀌면 다시 개인정보 파일로 나옴", r.Files.Count == 2 && r.Confirmed == 1, r.Files.Count + " · 뺀 수 " + r.Confirmed);

                List<ActionRow> rows = ActionCenter.Build(null, null, null, null, ok.All());
                Check("개인정보 아님: '조치·복구' 목록에 되돌릴 수 있는 줄로 나오고 '허용'을 고르면 함께 보임",
                    rows.Count == 1 && rows[0].Kind == ActionRow.PiiOk && rows[0].State == ActionState.CanUndo && rows[0].Title == "예시 명단.txt" && ActionCenter.Filter(rows, ActionRow.Allow).Count == 1 && ActionCenter.Filter(rows, ActionRow.File).Count == 0, "");
                Check("개인정보 아님: 되돌리면 목록에서 지움", ok.Remove(sha) && !ok.Has(sha) && new PiiOk(dir).Count == 0, "");
            }
            finally
            {
                PiiOk.Shared = before;
                try { Directory.Delete(dir, true); } catch { }
            }

            // 왜 그 번호로 봤는지
            PiiSummary w1 = PiiRules.Scan("4111 1111 1111 1111"), w2 = PiiRules.Scan("카드 번호 4111111111111111"), w3 = PiiRules.Scan("4111111111111111\n5555555555554444");
            Check("개인정보: 잡은 까닭을 함께 남김(모양·옆의 낱말·숫자 목록)",
                w1.Samples.Count == 1 && w1.Samples[0].Why == PiiWhy.Format && w2.Samples.Count == 1 && w2.Samples[0].Why == PiiWhy.Word && w3.Samples.Count == 2 && w3.Samples[0].Why == PiiWhy.List, "");
        }

        void TestMemoryRelease()
        {
            // 감시 스레드에서 메모리를 정리할 때 멈추지 않아야 합니다. 화면 스레드가 쉬고 있어도(메시지를 돌리지 않아도) 바로 돌아와야 함.
            bool returned = false;
            System.Threading.Thread t = new System.Threading.Thread(delegate() { SecurityCheck.Engine.Guard.ReleaseMemoryNow(); returned = true; });
            t.IsBackground = true;
            t.Start();
            bool joined = t.Join(10000);
            Check("감시: 메모리 정리가 다른 스레드를 기다리며 멈추지 않음(10초 안에 돌아옴)", joined && returned, joined ? "" : "10초가 지나도 돌아오지 않음");
        }

        void TestFeedback()
        {
            FeedbackInfo f = new FeedbackInfo();
            f.Version = "0.15.0"; f.Built = "2026-12-19"; f.Os = "Microsoft Windows NT 10.0.26100.0"; f.Is64 = true; f.Language = "한국어"; f.ScalePercent = 150; f.ScreenSize = "2560x1440";
            f.Antivirus = "Microsoft Defender"; f.Amsi = "available"; f.GuardOn = true;
            f.Score = 85; f.Danger = 0; f.Caution = 6; f.FilesChecked = 523; f.Mode = "빠른 검사"; f.AuditSeconds = 39;
            f.ByCategory["파일"] = new int[] { 0, 4 };
            f.ByCategory["PC 설정"] = new int[] { 0, 1 };
            f.SettingIds.Add("rdp");
            f.PiiScanned = 3893; f.PiiFiles = 29; f.PiiConfirmed = 2; f.PiiSeconds = 41;
            f.PiiByExt[".json"] = 7; f.PiiByExt[".txt"] = 5;
            f.PiiByKind["카드 번호"] = 12;
            f.Actions["허용"] = 2;
            string text = Feedback.Build(f, new DateTime(2026, 12, 19, 3, 0, 0));
            Check("의견 보내기: 적을 자리 세 곳과 환경·검사 결과(개수)가 들어감",
                text.Contains("1. 불편했거나 이상했던 점") && text.Contains("2. 잘못 잡았다고 생각하는 것") && text.Contains("3. 있었으면 하는 기능") && text.Contains("Shieldillo 0.15.0 (2026-12-19)")
                && text.Contains("150%") && text.Contains("종합 85점") && text.Contains(".json 7") && text.Contains("카드 번호 12") && text.Contains("rdp") && text.Contains("허용 2"), "");
            Check("의견 보내기: 경로·사용자 이름이 섞이지 않았는지 보는 검사가 깨끗한 글은 통과시킴", Feedback.Leak(text, "kimcheolsu", "DESKTOP-ABC123") == null, Feedback.Leak(text, "kimcheolsu", "DESKTOP-ABC123") ?? "");
            Check("의견 보내기: 드라이브 경로·사용자 폴더·사용자 이름·PC 이름이 섞이면 잡음",
                Feedback.Leak(text + @" C:\Users\kim\a.txt") == "path" && Feedback.Leak(text + @" \\server\share") == "path" && Feedback.Leak(text + " kimcheolsu", "kimcheolsu") == "name" && Feedback.Leak(text + " desktop-abc123", "x", "DESKTOP-ABC123") == "name", "");
            FeedbackInfo empty = new FeedbackInfo();
            empty.Version = "0.15.0";
            string none = Feedback.Build(empty, DateTime.Now);
            Check("의견 보내기: 점검을 하지 않았어도 만들어짐", none.Contains("점검을 하지 않았습니다") && none.Contains("개인정보 검사를 하지 않았습니다") && Feedback.Leak(none) == null, "");

            // 만든 날: 실행 파일 머리의 시각
            DateTime now = new DateTime(2026, 12, 19, 12, 0, 0);
            uint stamp = (uint)(new DateTime(2026, 8, 1, 0, 0, 0, DateTimeKind.Utc) - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            DateTime built = BuildInfo.FromStamp(stamp, now);
            Check("버전 날짜: 120일이 넘으면 오래된 버전으로 보고, 말이 안 되는 값(옛날·앞날)은 쓰지 않음",
                built != DateTime.MinValue && BuildInfo.IsStale(built, now) && BuildInfo.AgeDays(built, now) >= 139 && !BuildInfo.IsStale(now.AddDays(-30), now)
                && BuildInfo.FromStamp(1000, now) == DateTime.MinValue && BuildInfo.FromStamp(stamp, new DateTime(2026, 1, 1)) == DateTime.MinValue && !BuildInfo.IsStale(DateTime.MinValue, now) && BuildInfo.AgeDays(DateTime.MinValue, now) == -1, built.ToString("yyyy-MM-dd"));
            DateTime self = BuildInfo.Read(System.Reflection.Assembly.GetExecutingAssembly().Location, DateTime.Now);
            if (self != DateTime.MinValue || Environment.OSVersion.Platform == PlatformID.Win32NT)
                Check("버전 날짜: 이 실행 파일의 만든 날을 읽음", self != DateTime.MinValue, self == DateTime.MinValue ? "읽지 못함" : self.ToString("yyyy-MM-dd"));
            else Skip("버전 날짜: 이 실행 파일의 만든 날을 읽음", "이 빌드 도구는 실행 파일에 만든 시각을 적지 않음(Windows 빌드에서 확인)");
        }

        void TestPiiPrecision()
        {
            string rrn = FakeRrn("850315", 2, "34567"), bare = rrn.Replace("-", "");
            // 이음표 없는 13자리: 낱말이 옆에 있거나, 13자리 숫자의 절반 이상이 번호 규칙에 맞을 때만
            Check("개인정보 정밀도: 이음표 있는 주민등록번호는 그대로 찾음", PiiRules.Scan("홍길동 " + rrn).Count(PiiKind.Rrn) == 1, "");
            Check("개인정보 정밀도: 이음표 없는 번호도 '주민등록번호' 낱말이 옆에 있으면 찾음", PiiRules.Scan("주민등록번호: " + bare).Count(PiiKind.Rrn) == 1, "");
            Check("개인정보 정밀도: 이음표 없는 번호만 모아 둔 목록(절반 이상이 규칙에 맞음)은 찾음", PiiRules.Scan(bare + "\n" + FakeRrn("900101", 1, "23456").Replace("-", "") + "\n1234567890123").Count(PiiKind.Rrn) == 2, "");
            System.Text.StringBuilder data = new System.Text.StringBuilder();
            data.Append("{\"items\":[");
            for (int i = 0; i < 40; i++) data.Append("{\"id\":").Append((5550000000000L + i * 7919L).ToString()).Append("},");
            data.Append("{\"id\":").Append(bare).Append("}]}");
            PiiSummary noisy = PiiRules.Scan(data.ToString());
            Check("개인정보 정밀도: 13자리 숫자가 가득한 자료 파일에서 우연히 규칙에 맞은 하나는 세지 않음", noisy.Count(PiiKind.Rrn) == 0 && !noisy.Notable, noisy.Describe());

            // 계좌: 은행 계좌를 뜻하는 낱말일 때만(프로그램의 이름표 account_id, accountId, 시각 값은 아님)
            Check("개인정보 정밀도: '계좌'·'Account No' 옆의 번호는 계좌번호", PiiRules.Scan("입금 계좌 110-234-567890").Count(PiiKind.Account) == 1 && PiiRules.Scan("Account No: 110-234-567890").Count(PiiKind.Account) == 1 && PiiRules.Scan("bank account 11023456789012").Count(PiiKind.Account) == 1, "");
            Check("개인정보 정밀도: 프로그램 자료의 account_id·accountId 옆 숫자는 계좌번호가 아님", PiiRules.Scan("{\"account_id\": 11023456789012, \"accountId\": 22023456789012, \"bankCode\": 33023456789012}").Count(PiiKind.Account) == 0, PiiRules.Scan("{\"account_id\": 11023456789012}").Describe());
            Check("개인정보 정밀도: 'account' 옆의 시각 값(1970년부터 센 초·밀리초)은 계좌번호가 아님", PiiRules.Scan("account created 1797664062882 last login 1797664062").Count(PiiKind.Account) == 0, "");

            // 카드: 붙여 적은 15·16자리 숫자는 낱말이 옆에 있거나 카드 번호 목록일 때만(프로그램 자료의 일련번호와 모양이 같음)
            const string c1 = "4111111111111111", c2 = "5555555555554444", c3 = "4012888888881881";   // 카드사가 공개한 시험용 번호
            Check("개인정보 정밀도: 4자리씩 나눠 적은 카드 번호는 낱말 없이도 찾음", PiiRules.Scan("4111 1111 1111 1111").Count(PiiKind.Card) == 1 && PiiRules.Scan("결제 5555-5555-5555-4444").Count(PiiKind.Card) == 1, "");
            Check("개인정보 정밀도: 붙여 적은 카드 번호도 '카드'·card_number·Visa 낱말이 옆에 있으면 찾음",
                PiiRules.Scan("카드 번호 " + c1).Count(PiiKind.Card) == 1 && PiiRules.Scan("{\"card_number\": \"" + c2 + "\"}").Count(PiiKind.Card) == 1 && PiiRules.Scan("Visa " + c3).Count(PiiKind.Card) == 1, "");
            Check("개인정보 정밀도: 붙여 적은 카드 번호만 적어 둔 메모·목록(긴 숫자의 절반 이상이 규칙에 맞음)은 찾음", PiiRules.Scan(c1 + "\n" + c2 + "\n" + c3 + "\n1234567890123456").Count(PiiKind.Card) == 3 && PiiRules.Scan("memo " + c1).Count(PiiKind.Card) == 1, "");
            System.Text.StringBuilder ids = new System.Text.StringBuilder();
            ids.Append("{\"rows\":[");
            for (int i = 0; i < 60; i++) ids.Append("{\"id\":").Append((4532015112830000L + i * 104729L).ToString()).Append(",\"guild\":").Append((112233445566778899L + i).ToString()).Append("},");
            ids.Append("{\"id\":").Append(c1).Append("}]}");
            PiiSummary idFile = PiiRules.Scan(ids.ToString());
            Check("개인정보 정밀도: 16자리 일련번호가 가득한 자료 파일에서 우연히 규칙에 맞은 것은 카드 번호로 세지 않음", idFile.Count(PiiKind.Card) == 0 && !idFile.Notable, idFile.Describe());
            const string others = " 1234567890123456 2345678901234567 3456789012345678 ";   // 규칙에 맞지 않는 16자리 숫자 셋
            Check("개인정보 정밀도: 일련번호 사이의 card_id·discard 옆 숫자는 카드 번호가 아니고, 'card number' 옆이면 카드 번호",
                PiiRules.Scan("{\"card_id\": " + c1 + "}" + others).Count(PiiKind.Card) == 0 && PiiRules.Scan("discard " + c1 + others).Count(PiiKind.Card) == 0 && PiiRules.Scan("card number " + c1 + others).Count(PiiKind.Card) == 1, "");

            // 이진 데이터를 글자로 읽은 것은 검사하지 않음
            System.Text.StringBuilder junk = new System.Text.StringBuilder();
            Random rnd = new Random(7);
            for (int i = 0; i < 4000; i++) junk.Append((char)rnd.Next(1, 0x30));
            junk.Append(" 주민등록번호 ").Append(rrn).Append(' ');
            for (int i = 0; i < 4000; i++) junk.Append((char)rnd.Next(1, 0x30));
            PiiSummary j = PiiRules.Scan(junk.ToString());
            Check("개인정보 정밀도: 깨진 값(제어 문자가 가득한 이진 데이터)은 글이 아니라고 보고 검사하지 않음", j.NotText && j.Total == 0, j.Total.ToString());
            Check("개인정보 정밀도: 평범한 글(한글·영문·줄바꿈·탭)은 글로 봄", PiiRules.LooksLikeText("이름\t번호\r\n홍길동\t" + rrn + "\r\nJane\tDoe") && !PiiRules.Scan("이름\t번호\r\n홍길동\t" + rrn).NotText, "");
            string surrogates = new string('\uD83D', 300) + " 주민등록번호 " + rrn + new string('A', 2000);
            Check("개인정보 정밀도: 짝이 맞지 않는 대용 문자가 많은 값도 글이 아님", !PiiRules.LooksLikeText(surrogates), "");
        }

        void TestCloudRunning()
        {
            // 폴더는 있어도 동기화 프로그램이 꺼져 있으면 '나가는 곳'이 아님
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-cloud-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            string oldVar = Environment.GetEnvironmentVariable("OneDrive");
            Func<string, bool> oldRunning = Places.IsRunning;
            try
            {
                Environment.SetEnvironmentVariable("OneDrive", dir);
                Places.IsRunning = delegate(string name) { return false; };
                List<Place> off = Places.Cloud();
                bool listed = false, idle = false;
                foreach (Place p in off) if (string.Equals(p.Path, dir, StringComparison.OrdinalIgnoreCase)) listed = true;
                foreach (Place p in Places.IdleCloud) if (string.Equals(p.Path, dir, StringComparison.OrdinalIgnoreCase)) idle = true;
                Check("길목: OneDrive 폴더가 있어도 동기화 프로그램이 꺼져 있으면 나가는 곳으로 보지 않음", !listed && idle, off.Count + " " + Places.IdleCloud.Count);
                Places.IsRunning = delegate(string name) { return name == "OneDrive"; };
                List<Place> on = Places.Cloud();
                listed = false;
                foreach (Place p in on) if (string.Equals(p.Path, dir, StringComparison.OrdinalIgnoreCase)) listed = true;
                Check("길목: 동기화 프로그램이 돌고 있으면 나가는 곳", listed && Places.IdleCloud.Count == 0, on.Count.ToString());
            }
            finally
            {
                Places.IsRunning = oldRunning;
                Environment.SetEnvironmentVariable("OneDrive", oldVar);
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        /// <summary>Windows에서만: 이 PC의 실제 상태(읽기만 함).</summary>
        void TestCloudLive()
        {
            List<Place> cloud = Places.Cloud();
            string names = "";
            foreach (Place p in cloud) names += (names.Length > 0 ? ", " : "") + p.Name;
            string idle = "";
            foreach (Place p in Places.IdleCloud) idle += (idle.Length > 0 ? ", " : "") + p.Name;
            Check("길목: 이 PC의 클라우드 폴더 상태 읽기", true, "동기화 중 " + cloud.Count + "곳" + (names.Length > 0 ? " (" + names + ")" : "") + " · 폴더만 있고 꺼진 곳 " + Places.IdleCloud.Count + "곳" + (idle.Length > 0 ? " (" + idle + ")" : ""));
            int policy = ReadAudit.QueryPolicy();
            Check("읽기 감사: 감사 정책 읽기(관리자 권한이 없으면 읽지 못함이 정상)", true, "관리자 권한 " + (Platform.IsAdmin ? "있음" : "없음") + " · 파일 시스템 감사 " + (policy < 0 ? "읽지 못함" : policy.ToString()));
            Check("보내기: 앞에 있는 창의 프로그램과 제목 읽기", true, "프로그램 " + SendRules.BareName(Foreground.ProcessName()) + " · 제목 길이 " + Foreground.Title().Length);
        }
    }
}
