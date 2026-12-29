// 자가 진단 8: 0.16.0에서 더한 것 — 조치 방식 표시, 백신 탐지 이름 풀이, 알림 허용 사이트 가리기, 문서 대량 변경 알림.
using System;
using System.Collections.Generic;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class SelfTest
    {
        void TestRemedyWays()
        {
            ThreatItem file = FileThreat(@"C:\x\a.exe", "aa11", Verdict.Danger);
            ThreatItem fw = new ThreatItem();
            fw.Category = "PC 설정"; fw.Verdict = Verdict.Danger; fw.Title = "Windows 방화벽";
            fw.Setting = HardeningRules.Firewall(1, 1, 0, false);
            ThreatItem upd = new ThreatItem();
            upd.Category = "PC 설정"; upd.Verdict = Verdict.Caution; upd.Title = "업데이트";
            upd.Setting = HardeningRules.Updates(DateTime.Now.AddDays(-200), DateTime.Now, false, false);
            ThreatItem av = new ThreatItem();
            av.Category = "PC 설정"; av.Verdict = Verdict.Caution; av.Title = "백신이 악성코드를 탐지한 기록";
            av.Setting = new HardeningItem(); av.Setting.Id = "evt-av"; av.Setting.Weight = 8;
            Check("조치 방식: 파일·고칠 수 있는 설정은 자동, 못 고치는 설정은 직접, 이벤트 기록은 확인만",
                Remedy.WayOf(file) == Remedy.Way.Auto && Remedy.WayOf(fw) == Remedy.Way.Auto && Remedy.WayOf(upd) == Remedy.Way.Manual && Remedy.WayOf(av) == Remedy.Way.Review,
                Remedy.WayOf(file) + " " + Remedy.WayOf(fw) + " " + Remedy.WayOf(upd) + " " + Remedy.WayOf(av));
            Check("조치 방식: 줄에 적는 표시가 방식마다 다름",
                Remedy.RowLabel(file) == I18n.T("자동 · 격리") && Remedy.RowLabel(fw) == I18n.T("자동 · 설정 고치기") && Remedy.RowLabel(upd) == I18n.T("직접 바꾸기") && Remedy.RowLabel(av) == I18n.T("확인만"),
                Remedy.RowLabel(file) + " / " + Remedy.RowLabel(fw) + " / " + Remedy.RowLabel(upd) + " / " + Remedy.RowLabel(av));
            List<ThreatItem> all = new List<ThreatItem>();
            all.Add(file); all.Add(fw); all.Add(upd); all.Add(av);
            int[] n = Remedy.CountWays(all);
            fw.Resolved = true;
            int[] after = Remedy.CountWays(all);
            Check("조치 방식: 개수를 방식별로 세고, 끝난 항목은 빼고 셈",
                n[0] == 2 && n[1] == 1 && n[2] == 1 && after[0] == 1 && Remedy.WaySummary(after).Contains("1") && Remedy.WaySummary(new int[3]) == I18n.T("남은 항목이 없습니다."),
                n[0] + "/" + n[1] + "/" + n[2] + " → " + after[0]);
        }

        void TestSeenRecords()
        {
            string dir = NewTempDir();
            try
            {
                AllowList allow = new AllowList(dir);
                DateTime now = DateTime.Now;
                HardeningItem h1 = EventRules.AvDetections(Batch(Ev(1116, now, "Threat Name", "Trojan:Win32/Sample.A", "Path", @"file:_C:\x\a.exe")));
                ThreatItem t1 = new ThreatItem(); t1.Category = "PC 설정"; t1.Verdict = Verdict.Caution; t1.Title = h1.Title; t1.Detail = h1.Detail; t1.Setting = h1;
                allow.Add(Remedy.SeenKey(t1), "PC 설정 | " + h1.Title);
                AuditResult same = new AuditResult(); same.Threats.Add(t1);
                Remedy.ApplyAllowList(same, allow);
                HardeningItem h2 = EventRules.AvDetections(Batch(Ev(1116, now, "Threat Name", "Trojan:Win32/Sample.A", "Path", @"file:_C:\x\a.exe"), Ev(1116, now, "Threat Name", "Ransom:Win32/Other.B", "Path", @"file:_C:\x\b.exe")));
                ThreatItem t2 = new ThreatItem(); t2.Category = "PC 설정"; t2.Verdict = Verdict.Caution; t2.Title = h2.Title; t2.Detail = h2.Detail; t2.Setting = h2;
                AuditResult changed = new AuditResult(); changed.Threats.Add(t2);
                Remedy.ApplyAllowList(changed, allow);
                Check("확인한 기록: '확인했음'으로 넘긴 기록은 내용이 같으면 빼고, 새 탐지가 생기면 다시 보여 줌",
                    same.Threats.Count == 0 && same.Allowed.Count == 1 && changed.Threats.Count == 1 && Remedy.SeenKey(t1) != Remedy.SeenKey(t2) && Remedy.SeenKey(t1).StartsWith("seen|evt-av|"), Remedy.SeenKey(t1) + " / " + Remedy.SeenKey(t2));
                Check("탐지 이름: 기록의 경로 앞머리(file:_ 등)를 떼고 보여 줌",
                    EventRules.PlainPath(@"file:_C:\x\a.exe") == @"C:\x\a.exe" && EventRules.PlainPath(@"amsi:_\Device\HarddiskVolume3\x.exe; process:_pid:12") == @"\Device\HarddiskVolume3\x.exe" && EventRules.PlainPath(@"C:\x\b.exe") == @"C:\x\b.exe" && EventRules.PlainPath("") == ""
                    && h1.Plain.Contains(@"C:\x\a.exe") && !h1.Plain.Contains("file:_"), h1.Plain);
            }
            finally { Remedy.DeleteFolder(dir); }
        }

        void TestReopenAfterUndo()
        {
            ThreatItem file = FileThreat(@"C:\x\Tool.exe", "aa11", Verdict.Caution);
            file.Resolved = true; file.Resolution = "격리함";
            ThreatItem other = FileThreat(@"C:\x\other.exe", "bb22", Verdict.Caution);
            other.Resolved = true; other.Resolution = "격리함";
            ThreatItem fw = new ThreatItem();
            fw.Category = "PC 설정"; fw.Verdict = Verdict.Danger; fw.Title = "Windows 방화벽";
            fw.Setting = HardeningRules.Firewall(1, 1, 1, false);
            fw.Resolved = true; fw.Resolution = "고침";
            ThreatItem run = new ThreatItem();
            run.Category = "자동 실행"; run.Verdict = Verdict.Caution; run.Title = "Updater";
            run.Autorun = new AutorunEntry(); run.Autorun.Name = "Updater"; run.Autorun.CanToggle = true; run.Autorun.ToggleHive = "HKCU"; run.Autorun.ToggleKey = "Run"; run.Autorun.ToggleValue = "Updater"; run.Autorun.Enabled = false;
            run.Resolved = true; run.Resolution = "자동 실행 끔";
            ThreatItem allowed = FileThreat(@"C:\x\known.exe", "cc33", Verdict.Caution);
            AuditResult a = new AuditResult();
            a.Threats.Add(file); a.Threats.Add(other); a.Threats.Add(fw); a.Threats.Add(run);
            foreach (ThreatItem t in a.Threats) t.Key = Remedy.KeyOf(t);
            allowed.Key = Remedy.KeyOf(allowed);
            a.Allowed.Add(allowed);
            Remedy.Rescore(a);
            int before = a.Score;

            int f1 = Remedy.ReopenFile(a, @"c:\X\tool.EXE");
            Check("되돌린 뒤: 격리를 되돌린 파일만 다시 남은 항목이 됨(경로 대소문자 무시, 다른 파일은 그대로)",
                f1 == 1 && !file.Resolved && file.Resolution == null && other.Resolved && Remedy.ReopenFile(a, @"C:\x\none.exe") == 0, "돌아간 것 " + f1);
            int r1 = Remedy.ReopenAutorun(a, "HKCU", "Run", "Updater");
            Check("되돌린 뒤: 다시 켠 자동 실행이 남은 항목으로 돌아감", r1 == 1 && !run.Resolved && run.Autorun.Enabled && Remedy.ReopenAutorun(a, "HKCU", "Run", "Nope") == 0, "돌아간 것 " + r1);
            HardeningItem stillGood = HardeningRules.Firewall(1, 1, 1, false), bad = HardeningRules.Firewall(0, 0, 0, false);
            int s0 = Remedy.ReopenSetting(a, stillGood), s1 = Remedy.ReopenSetting(a, bad);
            Check("되돌린 뒤: 설정은 다시 읽은 값이 실제로 나빠졌을 때만 남은 항목으로 돌아감(판정과 설명도 새 값으로)",
                s0 == 0 && s1 == 1 && !fw.Resolved && fw.Verdict == Verdict.Danger && fw.Detail == bad.Detail, s0 + "/" + s1 + " " + stillGood.Status + " " + bad.Status);
            int a1 = Remedy.ReopenAllowed(a, allowed.Key);
            Check("되돌린 뒤: 허용을 취소한 항목이 목록으로 돌아옴", a1 == 1 && a.Allowed.Count == 0 && a.Threats.Contains(allowed) && Remedy.ReopenAllowed(a, "file|none") == 0, "돌아간 것 " + a1);
            Remedy.Rescore(a);
            int[] ways = Remedy.CountWays(a.Threats);
            Check("되돌린 뒤: 점수와 남은 개수가 바로 달라짐", a.Score < before && ways[0] + ways[1] + ways[2] == 4, before + " → " + a.Score + ", 남은 것 " + (ways[0] + ways[1] + ways[2]));
        }

        void TestIncompleteDocs()
        {
            string dir = NewTempDir(), data = NewTempDir();
            try
            {
                string cacheFile = System.IO.Path.Combine(data, "cache.tsv");
                string locked = System.IO.Path.Combine(dir, "locked.pdf"), old = System.IO.Path.Combine(dir, "old.doc");
                System.IO.File.WriteAllText(System.IO.Path.Combine(dir, "notes.txt"), "회의 메모입니다. 다음 주 일정만 적었습니다.");
                System.IO.File.WriteAllText(locked, "%PDF-1.4\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF");
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(dir, "broken.docx"), new byte[] { 0x50, 0x4B, 0x03, 0x04, 1, 2, 3, 4, 5, 6, 7, 8, 9 });
                System.IO.File.WriteAllText(old, "Meeting notes only. Nothing personal is written in this old format document.", System.Text.Encoding.ASCII);

                ScanCache cache = new ScanCache(cacheFile, "t1");
                PiiScanner sc = new PiiScanner();
                sc.Cache = cache;
                PiiScanResult first = sc.Run(new string[] { dir }, null, null, null);
                cache.Save();
                bool lockedListed = false, brokenListed = false, oldListed = false;
                foreach (PiiIncomplete i in first.Incomplete)
                {
                    if (i.Path.EndsWith("locked.pdf") && i.Kind == PiiIncomplete.Unreadable && i.Note.Length > 0) lockedListed = true;
                    if (i.Path.EndsWith("broken.docx") && i.Kind == PiiIncomplete.Unreadable && i.Note == "손상됐거나 형식이 맞지 않는 문서") brokenListed = true;
                    if (i.Path.EndsWith("old.doc") && i.Kind == PiiIncomplete.Partial && i.Note.Length > 0) oldListed = true;
                }
                Check("다 확인 못 한 문서: 암호 걸린 문서·깨진 문서는 검사를 멈추지 않고 '읽지 못함'으로, 조각만 읽은 옛 형식 문서는 '일부만 읽음'으로 세고 까닭과 함께 목록에 담음",
                    first.Files.Count == 0 && first.IncompleteCount == 3 && first.Unreadable == 2 && first.Partial == 1 && first.Scanned == 2 && lockedListed && brokenListed && oldListed,
                    "확인 " + first.Scanned + " · 미완료 " + first.IncompleteCount + " (일부 " + first.Partial + ", 못 읽음 " + first.Unreadable + ")");

                cache = new ScanCache(cacheFile, "t1");
                sc = new PiiScanner();
                sc.Cache = cache;
                PiiScanResult second = sc.Run(new string[] { dir }, null, null, null);
                bool again = false;
                foreach (PiiIncomplete i in second.Incomplete) if (i.Path.EndsWith("locked.pdf") && i.Kind == PiiIncomplete.Unreadable && i.Note.Length > 0) again = true;
                string note; bool nothing, nothingOld;
                System.IO.FileInfo li = new System.IO.FileInfo(locked), oi = new System.IO.FileInfo(old);
                Check("다 확인 못 한 문서: 다 읽지 못한 문서를 '없음'으로 기억하지 않음 — 다음 검사에서 다시 읽지는 않아도 같은 까닭으로 다시 세고 보여 줌",
                    second.Scanned == 0 && second.Skipped == 4 && second.Partial == 1 && second.Unreadable == 2 && second.IncompleteCount == 3 && again
                    && !cache.IsClean(locked, li.Length, li.LastWriteTimeUtc) && !cache.IsClean(old, oi.Length, oi.LastWriteTimeUtc)
                    && cache.IsPartial(locked, li.Length, li.LastWriteTimeUtc, out note, out nothing) && nothing
                    && cache.IsPartial(old, oi.Length, oi.LastWriteTimeUtc, out note, out nothingOld) && !nothingOld
                    && cache.PartialCount == 3,
                    "다시 읽은 것 " + second.Scanned + " · 건너뜀 " + second.Skipped + " · 일부만 읽음 " + second.Partial + " · 못 읽음 " + second.Unreadable);

                // 문서가 바뀌면(암호를 풀어 다시 저장한 경우 등) 기억을 쓰지 않고 다시 읽습니다.
                System.IO.File.WriteAllText(locked, "%PDF-1.4 rewritten without a password, still no text\n%%EOF  ");
                System.IO.File.SetLastWriteTimeUtc(locked, DateTime.UtcNow.AddMinutes(3));
                PiiScanResult third = sc.Run(new string[] { dir }, null, null, null);
                Check("다 확인 못 한 문서: 문서가 바뀌면 예전 기억을 쓰지 않고 다시 읽음", third.Skipped == 3, "건너뜀 " + third.Skipped);

                // 예전 모양(v1: 일부만 읽은 것도 '없음'으로 적던 것)의 기억은 버리고 다시 봅니다.
                System.IO.File.WriteAllText(cacheFile, "v1\tt1\n10\t20\t" + locked + "\n");
                Check("다 확인 못 한 문서: 예전 모양의 기억 파일은 읽지 않고 처음부터 다시 봄", new ScanCache(cacheFile, "t1").Count == 0, "");
                string text = MainForm.IncompleteText(first);
                Check("다 확인 못 한 문서: 까닭별 목록에 문서 경로와 까닭이 나오고, 전체 개수가 맞음(확인 2 + 읽지 못함 2 = 4개 가운데 3개)",
                    text.Contains("locked.pdf") && text.Contains("broken.docx") && text.Contains("old.doc")
                    && text.StartsWith(string.Format(I18n.T("확인한 문서 {0}개 가운데 {1}개는 끝까지 확인하지 못했습니다. 아래 문서에는 이 검사가 보지 못한 부분이 있습니다."), 4, 3)), "");
            }
            finally { Remedy.DeleteFolder(dir); Remedy.DeleteFolder(data); }
        }

        void TestWatchGaps()
        {
            DateTime t0 = new DateTime(2026, 12, 20, 9, 0, 0, DateTimeKind.Utc);
            WatchGaps gaps = new WatchGaps();
            bool opened = gaps.Note(@"C:\Users\kim\Downloads", false, t0), second = gaps.Note(@"C:\Users\kim\Downloads", false, t0.AddSeconds(2)), other = gaps.Note(@"C:\Users\kim\Downloads", true, t0);
            Check("감시 공백: 같은 폴더의 공백은 한 번만 열리고(알림 한 번), 새 파일 쪽과 개인정보 쪽은 따로 셈", opened && !second && other && gaps.Count == 2, "");
            WatchGap g = null;
            foreach (WatchGap x in gaps.Open()) if (!x.Pii) g = x;
            Check("감시 공백: 마지막으로 놓친 뒤 잠잠해져야 다시 훑음", !gaps.Ready(g, t0.AddSeconds(4), 5) && gaps.Ready(g, t0.AddSeconds(8), 5), "");
            List<GapFile> files = new List<GapFile>();
            files.Add(new GapFile(@"C:\d\old.docx", t0.AddDays(-3), t0.AddDays(-9)));                  // 공백 전부터 있던 것
            files.Add(new GapFile(@"C:\d\edited.xlsx", t0.AddSeconds(1), t0.AddDays(-9)));             // 그사이 고쳐짐
            files.Add(new GapFile(@"C:\d\copied.pdf", t0.AddDays(-30), t0.AddSeconds(3)));             // 그사이 복사돼 옴(고친 시각은 옛날, 만든 시각이 새것)
            files.Add(new GapFile(@"C:\d\just-before.txt", t0.AddSeconds(-30), t0.AddSeconds(-30)));   // 여유 1분 안
            gaps.Sweep(g, files, t0.AddSeconds(9));
            List<string> fed = gaps.Feed(g, 2), rest = gaps.Feed(g, 10);
            bool again;
            Check("감시 공백: 공백 구간에 고쳐졌거나 새로 생긴 파일만 다시 찾고, 대기 목록에 자리가 난 만큼씩 넣은 뒤 닫음",
                g.Found == 3 && g.Examined == 4 && fed.Count == 2 && rest.Count == 1 && !fed.Contains(@"C:\d\old.docx") && !rest.Contains(@"C:\d\old.docx") && gaps.Close(g, out again) && !again && gaps.Count == 1,
                "찾은 것 " + g.Found + " / 살핀 것 " + g.Examined);
            Check("감시 공백: 다 메운 뒤의 알림에 구간과 개수, 찾지 못하는 경우를 적음", WatchGaps.DoneText(g).Contains("3") && WatchGaps.DoneText(g).Contains(I18n.T("같은 드라이브 안에서 옮겨 온 파일은 시각이 그대로라 이 방법으로는 찾지 못합니다.")), WatchGaps.DoneText(g));
            // 살필 파일이 한도를 넘으면 거기서 멈추고 그 사실을 적음. 훑은 뒤에 또 놓치면 한 번 더 훑음.
            WatchGaps small = new WatchGaps();
            small.MaxExamined = 2;
            small.Note(@"C:\big", false, t0);
            WatchGap b = small.Open()[0];
            small.Sweep(b, files, t0.AddSeconds(9));
            small.Note(@"C:\big", false, t0.AddSeconds(20));
            small.Feed(b, 100);
            bool closed = small.Close(b, out again);
            Check("감시 공백: 파일이 너무 많으면 살핀 데까지만 적고 '확인하지 못함'을 알리며, 훑은 뒤 또 놓치면 그때부터 다시 훑음",
                b.Capped && b.Examined == 2 && WatchGaps.DoneText(b).Contains(string.Format(I18n.T("파일이 너무 많아 {0}개까지만 살폈습니다. 그 뒤쪽은 확인하지 못했습니다."), 2)) && !closed && again && !b.Swept && b.StartUtc == t0.AddSeconds(20) && small.Count == 1, "");
        }

        /// <summary>실제 감시를 켜고 대기 목록 한도를 아주 작게 잡아 일부러 넘치게 한 뒤, 놓친 파일을 다시 훑어 모두 점검하는지 봅니다.</summary>
        void TestGuardOverflow()
        {
            string dir = NewTempDir(), qdir = NewTempDir();
            SecurityCheck.Engine.Guard g = null;
            try
            {
                AppConfig cfg = new AppConfig();
                cfg.DetectRules = AppConfig.BuiltInRules();
                Scanner sc = new Scanner(cfg, EnvironmentInfo.Detect());
                sc.UseDefender = false;
                sc.UseAmsi = false;
                g = new SecurityCheck.Engine.Guard(sc, cfg, new QuarantineStore(qdir));
                g.WatchProcesses = false;
                g.WatchAutoruns = false;
                g.WatchBurst = false;
                g.QueueLimit = 5;
                g.GapSettleSeconds = 1;
                g.Folders.Add(dir);
                List<GuardEvent> events = new List<GuardEvent>();
                g.Event += delegate(GuardEvent ev) { lock (events) events.Add(ev); };
                g.Start();
                System.Threading.Thread.Sleep(400);
                const int total = 30;
                for (int i = 0; i < total; i++) System.IO.File.WriteAllText(System.IO.Path.Combine(dir, "bulk-" + i + ".cmd"), "rem selftest file " + i);
                bool openedNotice = false, doneNotice = false;
                for (int i = 0; i < 400 && !(doneNotice && g.FilesChecked >= total); i++)
                {
                    System.Threading.Thread.Sleep(100);
                    lock (events) foreach (GuardEvent ev in events)
                    {
                        if (ev.Message.Contains(I18n.T("변경이 한꺼번에 너무 많아 이 폴더의 변경 알림 일부를 놓쳤을 수 있습니다. 잠잠해지면 이 폴더를 다시 훑어 확인합니다."))) openedNotice = true;
                        if (ev.Message.Contains(I18n.T("같은 드라이브 안에서 옮겨 온 파일은 시각이 그대로라 이 방법으로는 찾지 못합니다."))) doneNotice = true;
                    }
                }
                Check("감시 공백: 대기 목록이 넘쳐도 파일을 조용히 버리지 않음 — 놓쳤다고 알리고, 폴더를 다시 훑어 30개를 모두 점검",
                    openedNotice && doneNotice && g.GapsOpened >= 1 && g.GapsClosed >= 1 && g.FilesChecked >= total,
                    "공백 " + g.GapsOpened + "번 · 메움 " + g.GapsClosed + "번 · 점검한 파일 " + g.FilesChecked + "/" + total);
            }
            finally
            {
                if (g != null) g.Dispose();
                Remedy.DeleteFolder(dir);
                Remedy.DeleteFolder(qdir);
            }
        }

        void TestDrainRules()
        {
            string qdir = NewTempDir();
            SecurityCheck.Engine.Guard g = null;
            try
            {
                AppConfig cfg = new AppConfig();
                cfg.DetectRules = AppConfig.BuiltInRules();
                g = new SecurityCheck.Engine.Guard(new Scanner(cfg, EnvironmentInfo.Detect()), cfg, new QuarantineStore(qdir));
                List<GuardEvent> events = new List<GuardEvent>();
                g.Event += delegate(GuardEvent ev) { lock (events) events.Add(ev); };
                Dictionary<string, SecurityCheck.Engine.Guard.Pending> q = new Dictionary<string, SecurityCheck.Engine.Guard.Pending>(StringComparer.OrdinalIgnoreCase);

                // 1) 점검하는 사이에 또 바뀐 파일은 지우지 않고 남깁니다.
                q["a.exe"] = new SecurityCheck.Engine.Guard.Pending();
                int checks = 0;
                g.Drain(q, 0, "파일", delegate(string path) { checks++; q[path].Last = q[path].Last.AddSeconds(1); return true; });
                bool kept = q.ContainsKey("a.exe");
                g.Drain(q, 0, "파일", delegate(string path) { checks++; return true; });   // 아직 '조용한 시간'이 안 됨(Last가 1초 뒤)
                q["a.exe"].Last = DateTime.UtcNow.AddSeconds(-5);
                g.Drain(q, 0, "파일", delegate(string path) { checks++; return true; });
                Check("대기 목록: 점검하는 사이에 또 바뀐 파일은 지우지 않고 남겨 다시 점검(마지막 변경을 놓치지 않음)", kept && checks == 2 && q.Count == 0, "점검 " + checks + "번");

                // 2) 못 읽은 파일: 곧바로 다시 하지 않고 기다렸다가 다시, 끝내 못 읽으면 알리고 내려놓습니다.
                g.RetryFastSeconds = 1000; g.GiveUpSeconds = 100000;
                q["b.exe"] = new SecurityCheck.Engine.Guard.Pending();
                q["b.exe"].Last = DateTime.UtcNow.AddSeconds(-5);
                int tries = 0;
                g.Drain(q, 0, "파일", delegate(string path) { tries++; return false; });
                g.Drain(q, 0, "파일", delegate(string path) { tries++; return false; });   // NextTry 전이라 건너뜀
                bool waits = tries == 1 && q.ContainsKey("b.exe") && q["b.exe"].NextTry > DateTime.UtcNow;
                q["b.exe"].NextTry = DateTime.MinValue;
                q["b.exe"].First = DateTime.UtcNow.AddSeconds(-50);
                g.RetryFastSeconds = 30; g.RetrySlowSeconds = 600;
                g.Drain(q, 0, "파일", delegate(string path) { tries++; return false; });
                bool slow = q.ContainsKey("b.exe") && (q["b.exe"].NextTry - DateTime.UtcNow).TotalSeconds > 300;
                q["b.exe"].NextTry = DateTime.MinValue;
                q["b.exe"].First = DateTime.UtcNow.AddSeconds(-4000);
                g.GiveUpSeconds = 1800;
                g.Drain(q, 0, "파일", delegate(string path) { tries++; return false; });
                bool told = false;
                lock (events) foreach (GuardEvent ev in events) if (ev.Subject == "b.exe" && ev.Message == string.Format(I18n.T("다른 프로그램이 계속 쓰고 있어 {0}분 동안 읽지 못했습니다. 이 파일은 확인하지 못했습니다. 그 프로그램이 끝난 뒤 '파일 직접 점검'으로 확인하세요."), 30)) told = true;
                Check("대기 목록: 못 읽은 파일은 기다렸다 다시 보고(처음엔 자주, 그 뒤엔 천천히), 끝내 못 읽으면 조용히 버리지 않고 '확인하지 못함'으로 알림",
                    waits && slow && tries == 3 && !q.ContainsKey("b.exe") && g.GaveUp == 1 && told, "시도 " + tries + "번 · 내려놓음 " + g.GaveUp);

                // 3) 한 번에 쓰는 시간 한도: 파일이 몰려도 다른 감시가 밀리지 않게 나머지는 다음 바퀴로 넘깁니다.
                g.DrainBudgetMs = 30;
                for (int i = 0; i < 20; i++) { q["c" + i + ".exe"] = new SecurityCheck.Engine.Guard.Pending(); q["c" + i + ".exe"].Last = DateTime.UtcNow.AddSeconds(-5); }
                int done = 0;
                g.Drain(q, 0, "파일", delegate(string path) { done++; System.Threading.Thread.Sleep(12); return true; });
                int first = done;
                for (int round = 0; round < 40 && q.Count > 0; round++) g.Drain(q, 0, "파일", delegate(string path) { done++; System.Threading.Thread.Sleep(12); return true; });
                Check("대기 목록: 한 번에 시간 한도까지만 점검하고 나머지는 다음 바퀴에(하나도 빠뜨리지 않음)", first >= 1 && first < 20 && done == 20 && q.Count == 0, "첫 바퀴 " + first + "개 · 모두 " + done + "개");
                Check("감시 상태 줄: 평소에는 비어 있고, 밀리거나 끊기면 그 사실을 적음",
                    MainForm.GuardExtraText(3, false, 0, 0) == "" && MainForm.GuardExtraText(120, true, 2, 1).Contains("120") && MainForm.GuardExtraText(0, false, 2, 0).Contains("2"), MainForm.GuardExtraText(120, true, 2, 1));
            }
            finally { if (g != null) g.Dispose(); Remedy.DeleteFolder(qdir); }
        }

        /// <summary>실제 감시를 켜고, 감시하던 폴더가 사라졌다가 돌아올 때 끊김을 알리고 다시 잇는지 봅니다.</summary>
        void TestWatchReconnect()
        {
            string parent = NewTempDir(), qdir = NewTempDir();
            string dir = System.IO.Path.Combine(parent, "watched"), away = System.IO.Path.Combine(parent, "moved-away");
            System.IO.Directory.CreateDirectory(dir);
            SecurityCheck.Engine.Guard g = null;
            try
            {
                AppConfig cfg = new AppConfig();
                cfg.DetectRules = AppConfig.BuiltInRules();
                Scanner sc = new Scanner(cfg, EnvironmentInfo.Detect());
                sc.UseDefender = false; sc.UseAmsi = false;
                g = new SecurityCheck.Engine.Guard(sc, cfg, new QuarantineStore(qdir));
                g.WatchProcesses = false; g.WatchAutoruns = false; g.WatchBurst = false;
                g.VerifySeconds = 1; g.GapSettleSeconds = 1;
                g.Folders.Add(dir);
                List<GuardEvent> events = new List<GuardEvent>();
                g.Event += delegate(GuardEvent ev) { lock (events) events.Add(ev); };
                g.Start();
                System.Threading.Thread.Sleep(400);
                bool moved = true;
                try { System.IO.Directory.Move(dir, away); } catch (System.IO.IOException) { moved = false; } catch (UnauthorizedAccessException) { moved = false; }
                if (!moved) { Skip("감시 연결: 폴더가 사라지면 끊김을 알리고, 돌아오면 다시 이음", "감시 중인 폴더의 이름을 바꿀 수 없는 환경"); return; }
                bool lostSeen = false, backSeen = false;
                for (int i = 0; i < 80 && g.Disconnected == 0; i++) System.Threading.Thread.Sleep(100);
                int whenLost = g.Disconnected;
                // 끊긴 동안 생긴 파일: 알림은 오지 않지만, 다시 이은 뒤 훑어서 찾아야 합니다.
                System.IO.File.WriteAllText(System.IO.Path.Combine(away, "while-away.cmd"), "rem made while the watch was disconnected");
                System.IO.Directory.Move(away, dir);
                for (int i = 0; i < 80 && g.Disconnected != 0; i++) System.Threading.Thread.Sleep(100);
                System.Threading.Thread.Sleep(300);
                System.IO.File.WriteAllText(System.IO.Path.Combine(dir, "after-back.cmd"), "rem made after the watch came back");
                for (int i = 0; i < 150 && g.FilesChecked < 2; i++) System.Threading.Thread.Sleep(100);
                lock (events) foreach (GuardEvent ev in events)
                {
                    if (ev.Message == I18n.T("이 폴더의 감시가 끊겼습니다(폴더가 없어졌거나 연결이 끊김). 끊긴 동안의 변경은 알 수 없습니다. 폴더가 돌아오면 다시 잇고 알려 드립니다.")) lostSeen = true;
                    if (ev.Message == I18n.T("끊겼던 폴더 감시를 다시 이었습니다. 끊긴 동안 바뀐 파일을 이 폴더에서 다시 찾아 확인합니다.")) backSeen = true;
                }
                Check("감시 연결: 감시하던 폴더가 사라지면 끊김을 알리고, 돌아오면 다시 이은 뒤 끊긴 동안 생긴 파일까지 찾아 점검",
                    whenLost == 1 && g.Disconnected == 0 && lostSeen && backSeen && g.FilesChecked >= 2,
                    "끊김 " + whenLost + " → " + g.Disconnected + " · 점검한 파일 " + g.FilesChecked + "/2");
            }
            finally
            {
                if (g != null) g.Dispose();
                Remedy.DeleteFolder(parent);
                Remedy.DeleteFolder(qdir);
            }
        }

        void TestSweepSlices()
        {
            DateTime t0 = new DateTime(2026, 12, 20, 9, 0, 0, DateTimeKind.Utc);
            List<GapFile> files = new List<GapFile>();
            for (int i = 0; i < 40; i++) files.Add(new GapFile(@"C:\d\f" + i + ".docx", i % 4 == 0 ? t0.AddSeconds(2) : t0.AddDays(-3), t0.AddDays(-9)));
            WatchGaps gaps = new WatchGaps();
            gaps.Note(@"C:\d", false, t0);
            WatchGap g = gaps.Open()[0];
            int started = 0, steps = 0;
            Func<IEnumerable<GapFile>> slowly = delegate { started++; return Slow(files, g); };
            bool finished = false;
            while (!finished && steps < 500) { finished = gaps.SweepStep(g, slowly, t0.AddSeconds(9), 3); steps++; if (steps == 2) gaps.Note(@"C:\d", false, t0.AddSeconds(30)); }
            bool again;
            gaps.Feed(g, 100);
            bool closed = gaps.Close(g, out again);
            Check("감시 공백: 큰 폴더는 조금씩 나눠 훑음 — 여러 번에 나눠도 결과가 같고, 폴더 목록은 한 번만 열며, 훑는 사이에 또 놓치면 한 번 더 훑음",
                finished && steps > 3 && started == 1 && g.Examined == 0 + 40 && g.Found == 10 && !closed && again && !g.Swept && !g.Sweeping,
                steps + "번에 나눠 " + g.Examined + "개 살핌 · 찾은 것 " + g.Found);
            g.Unopened = 2; g.Swept = true; g.SweptUtc = t0.AddSeconds(40);
            Check("감시 공백: 열지 못한 폴더가 있으면 그 수를 알림에 적음", WatchGaps.DoneText(g).Contains(string.Format(I18n.T("열지 못한 폴더 {0}개의 안은 확인하지 못했습니다."), 2)), "");
        }

        static IEnumerable<GapFile> Slow(List<GapFile> files, WatchGap g)
        {
            foreach (GapFile f in files) { System.Threading.Thread.Sleep(2); yield return f; }
        }

        void TestPicturesOnly()
        {
            byte[] picture = new byte[3000];
            for (int i = 0; i < picture.Length; i++) picture[i] = (byte)(i * 31);
            byte[] scan = ZipOf(new string[] { "word/document.xml", "word/media/image1.png" }, new byte[][] { System.Text.Encoding.UTF8.GetBytes("<w:document><w:body><w:p><w:r><w:t> </w:t></w:r></w:p></w:body></w:document>"), picture });
            DocTextResult a = DocText.FromBytes(".docx", scan, 0);
            byte[] report = ZipOf(new string[] { "word/document.xml", "word/media/image1.png" }, new byte[][] { System.Text.Encoding.UTF8.GetBytes("<w:document><w:body><w:p><w:r><w:t>분기 실적 보고서입니다. 매출과 비용을 정리했습니다. 로고 그림이 하나 들어 있습니다.</w:t></w:r></w:p></w:body></w:document>"), picture });
            DocTextResult b = DocText.FromBytes(".docx", report, 0);
            byte[] blank = ZipOf(new string[] { "word/document.xml" }, new byte[][] { System.Text.Encoding.UTF8.GetBytes("<w:document><w:body><w:p/></w:body></w:document>") });
            DocTextResult c = DocText.FromBytes(".docx", blank, 0);
            Check("그림만 든 문서: 글자 없이 그림만 붙인 문서(신분증 사본 등)는 '다 읽음'으로 치지 않고 '읽지 못함'과 까닭을 남김. 글이 있는 문서와 빈 문서는 그대로",
                a.Partial && a.Unread && a.Note == "글자는 거의 없고 그림만 든 문서(스캔본·사진)라 그림 속 글자는 읽지 못함" && !b.Partial && !c.Partial && !c.Unread, a.Note ?? "");
        }

        static byte[] ZipOf(string[] names, byte[][] contents)
        {
            using (System.IO.MemoryStream ms = new System.IO.MemoryStream())
            {
                using (System.IO.Compression.ZipArchive z = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, true))
                    for (int i = 0; i < names.Length; i++)
                        using (System.IO.Stream s = z.CreateEntry(names[i]).Open()) s.Write(contents[i], 0, contents[i].Length);
                return ms.ToArray();
            }
        }

        void TestRetryIncomplete()
        {
            string dir = NewTempDir();
            try
            {
                string busyDoc = System.IO.Path.Combine(dir, "list.txt"), old = System.IO.Path.Combine(dir, "old.doc"), locked = System.IO.Path.Combine(dir, "locked.pdf");
                System.IO.File.WriteAllText(busyDoc, "고객 주민등록번호 " + FakeRrn("900101", 1, "23456"), System.Text.Encoding.UTF8);
                System.IO.File.WriteAllText(old, "Meeting notes only. Nothing personal is written in this old format document.", System.Text.Encoding.ASCII);
                System.IO.File.WriteAllText(locked, "%PDF-1.4\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF");
                PiiScanResult first;
                using (System.IO.FileStream hold = new System.IO.FileStream(busyDoc, System.IO.FileMode.Open, System.IO.FileAccess.ReadWrite, System.IO.FileShare.None))
                    first = new PiiScanner().Run(new string[] { dir }, null, null, null);
                if (first.Files.Count != 0) { Skip("다시 읽기: 열려 있어 못 읽은 문서만 다시 읽어 지난 결과에 합침", "이 환경에서는 다른 프로그램이 연 파일도 읽힘"); return; }
                List<string> retry = PiiScanner.RetryList(first);
                int before = first.IncompleteCount;
                PiiScanResult again = PiiScanner.Recheck(retry, null, null);
                PiiScanner.MergeRetry(first, again, retry);
                bool stillLocked = false, busyGone = true;
                foreach (PiiIncomplete i in first.Incomplete) { if (i.Path == locked && i.Kind == PiiIncomplete.Unreadable) stillLocked = true; if (i.Path == busyDoc) busyGone = false; }
                Check("다시 읽기: 다른 프로그램이 열어 둬 못 읽은 문서만 다시 읽어 지난 결과에 합침(찾은 개인정보 파일이 더해지고, 미완료 개수가 줄고, 암호 문서는 그대로 남음)",
                    before == 3 && retry.Count == 3 && first.IncompleteCount == 2 && first.Files.Count == 1 && first.Files[0].Path == busyDoc && stillLocked && busyGone
                    && first.Unreadable == 1 && first.Partial == 1 && first.Scanned == 2,
                    "미완료 " + before + " → " + first.IncompleteCount + " · 개인정보 파일 " + first.Files.Count + " · 확인한 문서 " + first.Scanned);
            }
            finally { Remedy.DeleteFolder(dir); }
        }

        void TestKnownRules()
        {
            string dir = NewTempDir(), data = NewTempDir();
            try
            {
                string doc = System.IO.Path.Combine(dir, "customers.txt");
                System.IO.File.WriteAllText(doc, "고객 주민등록번호 " + FakeRrn("900101", 1, "23456"), System.Text.Encoding.UTF8);
                PiiKnown k = new PiiKnown();
                k.Path = doc; k.Size = new System.IO.FileInfo(doc).Length; k.Seen = DateTime.Now.AddMinutes(5); k.Sha = "x"; k.Summary = "old"; k.Rules = "";
                PiiScanner sc = new PiiScanner();
                sc.KnownLookup = delegate(string p) { return p == doc ? k : null; };
                PiiScanResult oldRules = sc.Run(new string[] { dir }, null, null, null);
                k.Rules = PiiRules.RulesVersion;
                PiiScanResult sameRules = sc.Run(new string[] { dir }, null, null, null);
                PiiTracker t = new PiiTracker(data);
                t.Inventory(new string[0], PiiScanner.Known(oldRules), null);
                PiiKnown loaded = new PiiTracker(data).Find(doc);
                Check("알아 둔 개인정보 파일: 검사 규칙이 바뀌기 전의 결과는 그대로 쓰지 않고 다시 읽음(같은 규칙으로 본 것만 다시 씀). 규칙의 판은 저장했다가 다시 읽어도 남음",
                    oldRules.Reused.Count == 0 && oldRules.Files.Count == 1 && sameRules.Reused.Count == 1 && sameRules.Files.Count == 0 && loaded != null && loaded.Rules == PiiRules.RulesVersion, "");
            }
            finally { Remedy.DeleteFolder(dir); Remedy.DeleteFolder(data); }
        }

        void TestAmsiSource()
        {
            string amsiPath = @"amsi:_\Device\HarddiskVolume3\Users\kim\Tools\scanner.exe", filePath = @"file:_C:\Users\kim\Downloads\setup.exe; file:_C:\x";
            string viaAmsi = ThreatNames.Explain("Trojan:Win32/Wacatac.H!ml", AvOutcome.Handled, "Quarantine", EventRules.PlainPath(amsiPath), EventRules.PathKind(amsiPath));
            string viaFile = ThreatNames.Explain("Trojan:Win32/Wacatac.H!ml", AvOutcome.Handled, "Quarantine", EventRules.PlainPath(filePath), EventRules.PathKind(filePath));
            Check("백신 탐지 풀이: 프로그램이 백신에 검사를 맡긴 내용에서 걸린 기록(AMSI)은 '그 프로그램 파일이 걸린 것이 아님'으로 풀이하고, 파일이 걸린 기록은 전과 같이 풀이",
                EventRules.PathKind(amsiPath) == "amsi" && EventRules.PathKind(filePath) == "file" && EventRules.PathKind(@"C:\plain\path.exe") == ""
                && viaAmsi.Contains(I18n.T("검사를 맡긴 프로그램: ") + @"\Device\HarddiskVolume3\Users\kim\Tools\scanner.exe") && !viaAmsi.Contains(I18n.T("걸린 것: "))
                && viaAmsi.Contains(I18n.T("백신이 그 내용을 막았습니다. 검사를 맡긴 프로그램 파일과, 검사받은 원래 파일은 이 기록만으로는 지워지지 않습니다."))
                && viaFile.Contains(I18n.T("걸린 것: ") + @"C:\Users\kim\Downloads\setup.exe") && viaFile.Contains(I18n.T("백신이 이미 조치했습니다(격리 또는 제거).")), "");
            EventBatch b = new EventBatch();
            EventLite det = new EventLite(); det.Id = 1116; det.When = DateTime.Now.AddHours(-1);
            det.Fields["Threat Name"] = "Trojan:Win32/Wacatac.H!ml"; det.Fields["Path"] = amsiPath;
            b.Events.Add(det);
            HardeningItem item = EventRules.AvDetections(b);
            Check("백신 탐지 풀이: 목록 한 줄에도 '검사를 맡긴 프로그램'이라고 적어, 그 프로그램이 탐지된 것으로 읽히지 않게 함",
                item.Detail.Contains(I18n.T("검사를 맡긴 프로그램: ")) && item.Plain.Contains(I18n.T("검사를 맡긴 프로그램: ")), item.Detail);
        }

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static void ThrowDeep(string path) { throw new System.IO.FileNotFoundException("C:\\Users\\kim\\Documents\\급여.xlsx 을(를) 찾을 수 없습니다", path); }

        void TestCrashLog()
        {
            string dir = NewTempDir();
            string oldDir = CrashLog.Dir, oldVersion = CrashLog.Version;
            try
            {
                Exception caught = null;
                try { ThrowDeep(@"C:\Users\kim\Documents\급여.xlsx"); } catch (Exception e) { caught = e; }
                CrashEntry c = CrashLog.Describe(caught, "ui", new DateTime(2026, 12, 21, 9, 0, 0));
                Check("오류 기록: 오류의 종류와 이 프로그램 코드의 자리만 남기고, 오류 문구에 든 경로·파일 이름은 남기지 않음",
                    c.Type == "FileNotFoundException" && c.Site.Contains("ThrowDeep") && c.Frames.Contains("TestCrashLog") && !c.Frames.Contains("kim") && !c.Frames.Contains("xlsx") && !c.Signature.Contains("\\") && !c.Frames.Contains(":"),
                    c.Signature + " | " + c.Frames);
                List<string> frames = CrashLog.OwnFrames("   at System.IO.File.Open(String path)\r\n   at SecurityCheck.Core.DocText.FromFile(String path) in C:\\Users\\dev\\src\\Core\\DocText.cs:line 55\r\n   위치: SecurityCheck.Engine.PiiScanner.CheckFile(String path, PiiScanResult counters)\r\n   at System.Threading.Thread.Start()", 5);
                Check("오류 기록: 호출 자리에서 프로그램의 메서드 이름만 뽑고(한글 Windows의 '위치:' 줄 포함) 소스 경로·줄 번호는 버림",
                    frames.Count == 2 && frames[0] == "DocText.FromFile" && frames[1] == "PiiScanner.CheckFile", string.Join(" < ", frames.ToArray()));

                CrashLog.Dir = dir; CrashLog.Version = "9.9.9";
                CrashEntry first = CrashLog.Record(caught, "ui"), again = CrashLog.Record(caught, "ui");
                CrashLog.Record(new InvalidOperationException("다른 오류"), "background");
                List<CrashEntry> read = CrashLog.Read();
                string raw = System.IO.File.ReadAllText(System.IO.Path.Combine(dir, CrashLog.FileName));
                List<string> summary = CrashLog.Summary(read, 5);
                Check("오류 기록: 파일에 적었다가 다시 읽음. 같은 오류가 잇달아 나면 한 번만 적고, 요약은 '종류 @ 자리 · 횟수 · 날짜 · 버전'",
                    !first.Repeated && again.Repeated && read.Count == 2 && read[0].Type == "FileNotFoundException" && read[0].Version == "9.9.9" && read[1].Type == "InvalidOperationException"
                    && !raw.Contains("kim") && !raw.Contains("급여") && !raw.Contains("다른 오류") && summary.Count == 2 && summary[0].Contains(" · x1 · ") && summary[0].Contains("9.9.9"),
                    summary.Count > 0 ? summary[0] : "");
                FeedbackInfo info = new FeedbackInfo();
                info.Version = "9.9.9"; info.CrashTotal = read.Count; info.Crashes.AddRange(summary);
                string text = Feedback.Build(info, DateTime.Now);
                Check("의견 내용: 예기치 않은 오류가 몇 번, 어떤 종류였는지 들어가고, 넣지 않기로 한 것(경로·이름)은 여전히 없음",
                    text.Contains(string.Format(I18n.T("예기치 않은 오류: {0}번 (오류의 종류와 프로그램 코드의 자리만 적습니다)"), 2)) && text.Contains("FileNotFoundException @ ") && Feedback.Leak(text, "kim", "KIM-PC") == null
                    && Feedback.Build(new FeedbackInfo(), DateTime.Now).Contains(I18n.T("예기치 않은 오류: 기록 없음")), "");
                Check("오류 알림: 계속 쓸 수 있는 오류와 프로그램이 끝나는 오류를 다른 말로 알리고, 기록에 무엇이 남는지 적음",
                    MainForm.CrashText(c, false).Contains(I18n.T("예기치 않은 오류가 났습니다. 방금 하던 일은 끝나지 않았을 수 있습니다. 프로그램은 계속 쓸 수 있습니다.")) && MainForm.CrashText(c, true).Contains(I18n.T("예기치 않은 오류가 나서 프로그램을 끝냅니다. 다시 실행하면 쓸 수 있습니다.")) && MainForm.CrashText(c, false).Contains(c.Signature), "");
            }
            finally { CrashLog.Dir = oldDir; CrashLog.Version = oldVersion; Remedy.DeleteFolder(dir); }
        }

        void TestFeedbackTo()
        {
            string[] good = { "shieldillo.feedback@example.com", "mailto:help+tool@example.co.kr", "https://example.com/feedback?v=1", "HTTPS://Forms.Example.com/x" };
            string[] bad = { "", "http://example.com/feedback", "calc.exe", @"C:\Windows\System32\cmd.exe", "file:///C:/x.bat", "javascript:alert(1)", "ms-settings:privacy", "a b@example.com", "a@b", "a@@example.com",
                "https://user:pw@example.com/", "https://localhost/x", "mailto:a@example.com?attach=C:\\secret.txt", "ftp://example.com/x", "https://example.com/a b", "\"https://example.com\" & calc" };
            bool allGood = true, allBad = true;
            string detail = "";
            foreach (string g in good) { string n = FeedbackTo.Normalize(g); if (n == null || !(n.StartsWith("mailto:") || n.StartsWith("https://"))) { allGood = false; detail += " 받지 않음:" + g; } }
            foreach (string b in bad) if (FeedbackTo.Normalize(b) != null) { allBad = false; detail += " 받음:" + b; }
            Check("의견 받을 곳: 메일 주소와 https 주소만 받고, 그 밖의 것(프로그램 경로, http, 다른 종류의 주소, 덧붙인 명령)은 받지 않음 — 설정 한 줄로 아무것이나 실행되지 않게",
                allGood && allBad && FeedbackTo.Normalize("mailto:help+tool@example.co.kr") == "mailto:help+tool@example.co.kr", detail);
            string dir = NewTempDir();
            try
            {
                string none = FeedbackTo.Read(dir);
                bool made = System.IO.File.Exists(System.IO.Path.Combine(dir, FeedbackTo.FileName));
                System.IO.File.AppendAllText(System.IO.Path.Combine(dir, FeedbackTo.FileName), "\r\n  feedback@example.com  \r\nhttps://example.com/second\r\n");
                string set = FeedbackTo.Read(dir);
                string link = FeedbackTo.MailLink(set, "Shieldillo 9.9.9 feedback", "붙여 넣으세요: Ctrl+V & more");
                Check("의견 받을 곳: 파일이 없으면 설명만 든 파일을 만들고 '정해지지 않음'으로 봄. 첫 줄의 주소를 쓰고, 메일 쓰기 주소의 제목·안내 글은 안전하게 바꿔 넣음",
                    none == null && made && set == "mailto:feedback@example.com" && link.StartsWith("mailto:feedback@example.com?subject=Shieldillo%209.9.9%20feedback&body=") && !link.Substring(7).Contains(" ") && link.Contains("%26"), link);
            }
            finally { Remedy.DeleteFolder(dir); }
        }

        void TestWarm()
        {
            Warm.Run();
            DocTextResult after = DocText.FromBytes(".txt", System.Text.Encoding.UTF8.GetBytes("미리 준비한 뒤에도 그대로 읽힘"), 0);
            Check("미리 준비: 문서를 많이 읽기 전에 쓰일 코드를 한 번 준비함(오류 없이 끝나고, 두 번째부터는 하지 않음)",
                Warm.Prepared > 300 && Warm.Run() == 0 && after.Text.Contains("그대로 읽힘"), Warm.Prepared + "개 메서드 · " + Warm.Milliseconds + "ms");
        }

        void TestQuarantineUnchanged()
        {
            string dir = NewTempDir(), qdir = NewTempDir();
            try
            {
                string file = System.IO.Path.Combine(dir, "tool.exe");
                System.IO.File.WriteAllText(file, "first content");
                string scanned = QuarantineStore.Sha256Of(file);
                System.IO.File.WriteAllText(file, "replaced with a different file after the scan");
                QuarantineStore store = new QuarantineStore(qdir);
                bool refused = false;
                try { store.Add(file, "시험", scanned); } catch (System.IO.IOException) { refused = true; }
                Check("격리: 검사한 뒤 내용이 바뀐 파일은 예전 판정으로 격리하지 않음(파일은 그대로, 격리함도 비어 있음)", refused && System.IO.File.Exists(file) && store.List().Count == 0, "");
                QuarantineItem ok = store.Add(file, "시험", QuarantineStore.Sha256Of(file));
                Check("격리: 내용이 그대로면 전과 같이 격리하고, 지문을 주지 않은 호출도 그대로 동작", ok != null && !System.IO.File.Exists(file) && store.List().Count == 1, "");
            }
            finally { Remedy.DeleteFolder(dir); Remedy.DeleteFolder(qdir); }
        }

        void TestMergeFile()
        {
            ThreatItem run = new ThreatItem();
            run.Category = "자동 실행"; run.Verdict = Verdict.Caution; run.Title = "Updater"; run.Detail = "서명 없음";
            FileCheckResult weak = new FileCheckResult(); weak.Path = @"C:\x\u.exe"; weak.Verdict = Verdict.Caution; weak.Score = 20; weak.Reasons.Add("서명 없음");
            run.File = weak;
            FileCheckResult strong = new FileCheckResult(); strong.Path = @"C:\x\u.exe"; strong.Verdict = Verdict.Danger; strong.Score = 90; strong.Defender = AvStatus.Detected;
            strong.Reasons.Add("서명 없음"); strong.Reasons.Add("Defender 탐지 (+70)");
            Auditor.MergeFile(run, strong);
            Check("같은 파일 합치기: 자동 실행 항목의 파일이 백신에 걸렸으면 그 항목을 위험으로 올리고 까닭을 덧붙임(같은 까닭은 한 번만)",
                run.Verdict == Verdict.Danger && run.Detail == "서명 없음 / Defender 탐지 (+70)" && ReferenceEquals(run.File, strong) && run.Advice != null, run.Detail);
            ThreatItem high = new ThreatItem(); high.Verdict = Verdict.Danger; high.Detail = "차단 목록"; high.File = strong;
            Auditor.MergeFile(high, weak);
            Check("같은 파일 합치기: 더 가벼운 결과가 와도 판정을 내리지 않음", high.Verdict == Verdict.Danger && ReferenceEquals(high.File, strong), "");
        }

        void TestThreatNames()
        {
            ThreatNameInfo a = ThreatNames.Parse("Trojan:Win32/Wacatac.H!ml");
            Check("탐지 이름: 종류·대상·이름·붙임말로 나눔", a.Type == "Trojan" && a.Platform == "Win32" && a.Family == "Wacatac" && a.Suffix == "ml", a.Type + "|" + a.Platform + "|" + a.Family + "|" + a.Suffix);
            Check("탐지 이름: !ml은 기계 학습의 추정 판정(오탐일 수 있음)으로 풀이", a.Heuristic && a.Certainty.Length > 0 && !a.LowSeverity, a.Certainty);
            ThreatNameInfo b = ThreatNames.Parse("Behavior:Win32/MaleficAms.B");
            Check("탐지 이름: Behavior는 파일이 아니라 행동을 막은 것으로 풀이(추정)", b.Type == "Behavior" && b.Family == "MaleficAms" && b.Heuristic && b.Suffix == "", b.Kind);
            ThreatNameInfo c = ThreatNames.Parse("Ransom:Win32/Sample.A"), d = ThreatNames.Parse("PUA:Win32/Bundler"), e = ThreatNames.Parse("Virus:DOS/EICAR_Test_File"), f = ThreatNames.Parse("");
            Check("탐지 이름: 랜섬웨어·원하지 않는 프로그램을 가려 풀이하고, 확정 판정은 추정으로 보지 않음",
                !c.Heuristic && !c.LowSeverity && c.Kind != d.Kind && d.LowSeverity && e.Family == "EICAR_Test_File" && !e.Heuristic && f.Kind.Length > 0, c.Kind + " / " + d.Kind);
            string done = ThreatNames.Explain("Trojan:Win32/Sample.A", true, @"C:\x\a.exe"), open = ThreatNames.Explain("Trojan:Win32/Sample.A", false, null), guess = ThreatNames.Explain("Trojan:Win32/Wacatac.H!ml", true, null);
            Check("탐지 이름: 백신이 처리했는지에 따라 '지금 할 일'이 달라짐", done != open && done.Contains(@"C:\x\a.exe") && done.Contains(I18n.T("백신이 이미 조치했습니다(격리 또는 제거).")) && open.Contains(I18n.T("보호 기록")), "");
            Check("탐지 이름: 추정 판정은 오탐 가능성과 '모르면 그대로 두기'를 알려 줌", guess.Contains(I18n.T("확실한 정도: ")) && guess != done, "");
            DateTime now = DateTime.Now;
            HardeningItem h = EventRules.AvDetections(Batch(Ev(1116, now, "Threat Name", "Trojan:Win32/Wacatac.H!ml", "Path", @"file:_C:\Users\kim\Downloads\a.exe"), Ev(1117, now, "Threat Name", "Trojan:Win32/Wacatac.H!ml", "Action ID", "2", "Action Name", "Quarantine"),
                Ev(1116, now, "Threat Name", "Behavior:Win32/MaleficAms.B")));
            Check("탐지 이름: 탐지 기록 항목에 쉬운 말 풀이가 이름마다 붙음(처리한 것과 아닌 것을 가림)",
                h.Status == CheckStatus.Caution && !string.IsNullOrEmpty(h.Plain) && h.Plain.Contains("Wacatac") && h.Plain.Contains("MaleficAms")
                && h.Plain.Contains(I18n.T("백신이 이미 조치했습니다(격리 또는 제거).")) && h.Plain.Contains(I18n.T("조치한 기록이 없습니다. Windows 보안의 '보호 기록'에서 상태를 확인하세요.")), h.Plain == null ? "풀이 없음" : "");
            Check("탐지 이름: 백신 기록의 조치 번호를 결과로 바꿈(격리·제거·차단은 조치함, 6은 허용, 9는 불분명, 1118은 실패)",
                ThreatNames.OutcomeOf(1117, "2") == AvOutcome.Handled && ThreatNames.OutcomeOf(1117, "3") == AvOutcome.Handled && ThreatNames.OutcomeOf(1117, "10") == AvOutcome.Handled
                && ThreatNames.OutcomeOf(1117, "6") == AvOutcome.Allowed && ThreatNames.OutcomeOf(1117, "9") == AvOutcome.Unclear && ThreatNames.OutcomeOf(1117, "") == AvOutcome.Unclear
                && ThreatNames.OutcomeOf(1118, "2") == AvOutcome.Failed && ThreatNames.OutcomeOf(1116, "2") == AvOutcome.None, "");
            // 같은 이름에 '격리'가 먼저 있고 그 뒤에 '허용'이 있으면 가장 최근 것(허용)으로 풀이합니다. 조치가 실패한 것은 실패로.
            HardeningItem allowedNow = EventRules.AvDetections(Batch(Ev(1116, now.AddMinutes(-9), "Threat Name", "Trojan:Win32/Wacatac.H!ml", "Path", @"file:_C:\x\tool.exe"),
                Ev(1117, now.AddMinutes(-8), "Threat Name", "Trojan:Win32/Wacatac.H!ml", "Action ID", "2", "Action Name", "Quarantine"),
                Ev(1117, now.AddMinutes(-1), "Threat Name", "Trojan:Win32/Wacatac.H!ml", "Action ID", "6", "Action Name", "Allow"),
                Ev(1116, now.AddMinutes(-5), "Threat Name", "Trojan:Win32/Other.A", "Path", @"file:_C:\x\b.exe"),
                Ev(1118, now.AddMinutes(-4), "Threat Name", "Trojan:Win32/Other.A", "Action ID", "2", "Action Name", "Quarantine")));
            Check("탐지 이름: '허용'된 탐지를 격리·제거됐다고 하지 않고, 조치 실패도 가려서 풀이(백신이 적은 조치 이름도 보여 줌)",
                allowedNow.Plain.Contains(I18n.T("'허용'으로 처리됐습니다. 백신이 이 파일을 막지 않고, 파일은 그대로 있습니다.")) && allowedNow.Plain.Contains("Allow")
                && allowedNow.Plain.Contains(I18n.T("백신이 조치하려 했지만 끝내지 못했습니다.")) && !allowedNow.Plain.Contains(I18n.T("백신이 이미 조치했습니다(격리 또는 제거).")), allowedNow.Plain);
            HardeningItem none = EventRules.AvDetections(Batch(Ev(1116, now, "Threat Name", "Virus:DOS/EICAR_Test_File")));
            Check("탐지 이름: 시험 파일만 있을 때는 풀이를 붙이지 않음", string.IsNullOrEmpty(none.Plain), none.Plain);
        }

        void TestNotifyRules()
        {
            Check("알림 허용: 목록의 줄에서 사이트 이름만 꺼냄",
                NotifyRules.Site("https://mail.google.com:443,*") == "mail.google.com" && NotifyRules.Site("http://example.com:80,*") == "http://example.com" && NotifyRules.Site("https://a.b.co.kr:8443,*") == "a.b.co.kr:8443", NotifyRules.Site("http://example.com:80,*"));
            Check("알림 허용: 잘 알려진 서비스와 평범한 주소는 의심하지 않음",
                NotifyRules.Why("mail.google.com") == null && NotifyRules.Why("www.naver.com") == null && NotifyRules.Why("news.example.co.kr") == null && NotifyRules.Why("alerts.google.com") == null && NotifyRules.Why("") == null,
                NotifyRules.Why("news.example.co.kr") + "|" + NotifyRules.Why("alerts.google.com"));
            Check("알림 허용: 숫자 주소·http·자주 쓰이는 끝자리·알림 낱말이 든 이름은 의심",
                NotifyRules.Why("203.0.113.7") != null && NotifyRules.Why("http://example.com") != null && NotifyRules.Why("news-update.xyz") != null && NotifyRules.Why("push-notification-center.com") != null
                && NotifyRules.Why("robot-captcha-check.example.net") != null && NotifyRules.Why("203.0.113.7:8080") != null, "");
            List<string> bad = new List<string>(), ok = new List<string>();
            NotifyRules.Sort(new string[] { "www.naver.com", "win-prize-today.top", "mail.google.com", "203.0.113.7" }, bad, ok);
            Check("알림 허용: 의심스러운 것과 나머지를 나누고 까닭을 붙임", bad.Count == 2 && ok.Count == 2 && bad[0].Contains(" — ") && ok[0] == "mail.google.com", bad.Count + "/" + ok.Count);
        }

        void TestChangeBurst()
        {
            DateTime t0 = new DateTime(2026, 12, 19, 10, 0, 0, DateTimeKind.Utc);
            // 1) 같은 낯선 확장자로 이름이 바뀜
            ChangeBurst b = new ChangeBurst();
            BurstAlert a = null; int at = 0;
            for (int i = 0; i < 20 && a == null; i++) { a = b.Renamed(@"C:\Users\kim\Documents\work\file" + i + ".docx", @"C:\Users\kim\Documents\work\file" + i + ".docx.locked", t0.AddSeconds(i)); at = i + 1; }
            Check("문서 대량 변경: 문서 12개가 1분 안에 같은 낯선 확장자로 바뀌면 위험으로 알림", a != null && at == 12 && a.Kind == BurstAlert.Rename && a.Danger && a.What == ".locked" && a.Count == 12 && a.Folder.EndsWith("work") && a.Message().Contains(".locked"), a == null ? "알림 없음" : at + "번째");
            Check("문서 대량 변경: 한번 알린 뒤 10분 동안은 같은 종류를 다시 알리지 않고, 지나면 다시 알림",
                b.Renamed(@"C:\d\x1.pdf", @"C:\d\x1.pdf.locked", t0.AddSeconds(30)) == null && Many(b, t0.AddMinutes(11)) != null, "");
            ChangeBurst w = new ChangeBurst();
            BurstAlert wa = null; int wat = 0;
            for (int i = 0; i < 20 && wa == null; i++) { wa = w.Created(@"C:\Users\kim\Pictures\trip\img" + i + ".jpg.qzx9", t0.AddSeconds(i)); wat = i + 1; }
            bool twice = false;
            ChangeBurst w2 = new ChangeBurst();
            for (int i = 0; i < 30; i++) if (w2.Created(@"C:\d\same.docx.qzx9", t0.AddSeconds(i)) != null || w2.Created(@"C:\d\v" + i + ".docx.bak", t0.AddSeconds(i)) != null) twice = true;
            Check("문서 대량 변경: 원본 대신 '문서이름.낯선확장자' 사본이 새로 생기는 방식도 같이 셈(같은 파일은 한 번, .bak 같은 흔한 것은 빼고)", wa != null && wat == 12 && wa.What == ".qzx9" && !twice, wa == null ? "알림 없음" : wat + "번째");
            // 정상 작업: 저장할 때의 임시 파일, 형식 바꾸기, 천천히 바뀜, 문서가 아닌 것
            ChangeBurst ok = new ChangeBurst();
            bool quiet = true;
            for (int i = 0; i < 40; i++)
            {
                if (ok.Renamed(@"C:\d\a" + i + ".docx", @"C:\d\a" + i + ".tmp", t0.AddSeconds(i)) != null) quiet = false;
                if (ok.Renamed(@"C:\d\b" + i + ".png", @"C:\d\b" + i + ".jpg", t0.AddSeconds(i)) != null) quiet = false;
                if (ok.Renamed(@"C:\d\c" + i + ".exe", @"C:\d\c" + i + ".locked", t0.AddSeconds(i)) != null) quiet = false;
                if (ok.Renamed(@"C:\d\d" + i + ".txt", @"C:\d\d" + i + ".2024", t0.AddSeconds(i)) != null) quiet = false;
                if (ok.Renamed(@"C:\d\e" + i + ".xlsx", @"C:\d\e" + i + ".xlsx.enc", t0.AddSeconds(i * 20)) != null) quiet = false;
            }
            Check("문서 대량 변경: 임시 파일로 저장·형식 바꾸기·문서가 아닌 것·천천히 바뀌는 것은 알리지 않음", quiet, "");
            // 2) 폴더마다 같은 이름의 안내 파일
            ChangeBurst n = new ChangeBurst();
            BurstAlert n1 = n.Created(@"C:\Users\kim\Documents\a\HOW_TO_DECRYPT.txt", t0), n2 = n.Created(@"C:\Users\kim\Documents\b\HOW_TO_DECRYPT.txt", t0.AddSeconds(2)), n3 = n.Created(@"C:\Users\kim\Desktop\HOW_TO_DECRYPT.txt", t0.AddSeconds(4));
            Check("문서 대량 변경: 폴더 세 곳에 같은 이름의 복구 안내 파일이 생기면 위험으로 알림", n1 == null && n2 == null && n3 != null && n3.Kind == BurstAlert.Note && n3.Danger && n3.Count == 3 && n3.What == "HOW_TO_DECRYPT.txt", n3 == null ? "알림 없음" : "");
            ChangeBurst r = new ChangeBurst();
            bool readmeQuiet = true;
            for (int i = 0; i < 30; i++) if (r.Created(@"C:\src\pkg" + i + @"\README.md", t0.AddSeconds(i)) != null || r.Created(@"C:\src\pkg" + i + @"\notes.txt", t0.AddSeconds(i)) != null) readmeQuiet = false;
            Check("문서 대량 변경: 평범한 README·메모가 여러 폴더에 생기는 것은 알리지 않음", readmeQuiet && !ChangeBurst.LooksLikeNote(@"C:\a\README.md") && ChangeBurst.LooksLikeNote(@"C:\a\RECOVER-FILES.html") && !ChangeBurst.LooksLikeNote(@"C:\a\how_to_decrypt.exe"), "");
            // 3) 원래 있던 문서가 많이 고쳐짐
            ChangeBurst m = new ChangeBurst();
            BurstAlert ma = null; int mat = 0;
            for (int i = 0; i < 200 && ma == null; i++) { ma = m.Changed(@"C:\Users\kim\Documents\p" + (i % 4) + @"\doc" + i + ".xlsx", t0.AddMilliseconds(i * 200)); mat = i + 1; }
            Check("문서 대량 변경: 원래 있던 문서 120개가 1분 안에 고쳐지면 주의로 알림", ma != null && mat == 120 && ma.Kind == BurstAlert.Modify && !ma.Danger && ma.Count == 120, ma == null ? "알림 없음" : mat + "번째");
            ChangeBurst c = new ChangeBurst();
            bool copyQuiet = true;
            for (int i = 0; i < 300; i++)
            {
                string p = @"C:\Users\kim\Downloads\unzip\photo" + i + ".jpg";
                if (c.Created(p, t0.AddMilliseconds(i * 50)) != null || c.Changed(p, t0.AddMilliseconds(i * 50 + 10)) != null) copyQuiet = false;       // 새로 생긴 파일(압축 풀기·복사)
                if (c.Changed(@"C:\Users\kim\Documents\one.docx", t0.AddMilliseconds(i * 50)) != null) copyQuiet = false;                                // 같은 파일을 여러 번 저장
                if (c.Changed(@"C:\Users\kim\Documents\repo\.git\objects\x" + i + ".png", t0.AddMilliseconds(i * 50)) != null) copyQuiet = false;       // 개발 폴더
                if (c.Changed(@"C:\Users\kim\Documents\repo\data" + i + ".json", t0.AddMilliseconds(i * 50)) != null) copyQuiet = false;                // 소스 저장소의 자료 파일
            }
            Check("문서 대량 변경: 압축 풀기·복사로 새로 생긴 파일, 같은 파일의 거듭 저장, 개발 폴더는 세지 않음", copyQuiet, "");
        }

        /// <summary>실제 감시를 켜고 임시 폴더의 가짜 문서 이름을 한꺼번에 바꿔, 알림이 정말 오는지 봅니다(파일 내용은 건드리지 않음).</summary>
        void TestGuardBurst()
        {
            string dir = NewTempDir(), qdir = NewTempDir();
            SecurityCheck.Engine.Guard g = null;
            try
            {
                AppConfig cfg = new AppConfig();
                cfg.DetectRules = AppConfig.BuiltInRules();
                Scanner sc = new Scanner(cfg, EnvironmentInfo.Detect());
                sc.UseDefender = false;
                sc.UseAmsi = false;
                g = new SecurityCheck.Engine.Guard(sc, cfg, new QuarantineStore(qdir));
                g.WatchProcesses = false;
                g.WatchAutoruns = false;
                g.Folders.Add(dir);
                List<GuardEvent> events = new List<GuardEvent>();
                g.Event += delegate(GuardEvent ev) { lock (events) events.Add(ev); };
                List<string> made = new List<string>();
                for (int i = 0; i < 16; i++)
                {
                    string p = System.IO.Path.Combine(dir, "report-" + i + ".docx");
                    System.IO.File.WriteAllText(p, "selftest document " + i);
                    made.Add(p);
                }
                g.Start();
                System.Threading.Thread.Sleep(400);
                foreach (string p in made) System.IO.File.Move(p, p + ".selftest-locked");
                GuardEvent hit = null;
                for (int i = 0; i < 100 && hit == null; i++)
                {
                    System.Threading.Thread.Sleep(100);
                    lock (events) foreach (GuardEvent ev in events) if (ev.Kind == I18n.T("문서 대량 변경")) hit = ev;
                }
                int still = 0;
                foreach (string p in made) if (System.IO.File.Exists(p + ".selftest-locked")) still++;
                Check("문서 대량 변경: 감시 중 문서 16개의 이름이 낯선 확장자로 바뀌면 실제로 알림이 옴(막지는 않음)",
                    hit != null && hit.Verdict == Verdict.Danger && hit.Message.Contains(".selftest-locked") && still == 16 && g.BurstAlerts == 1,
                    hit == null ? "알림이 오지 않음 (받은 일 " + events.Count + "건, 확인한 파일 " + g.FilesChecked + ")" : "알림 " + g.BurstAlerts + "번, 남은 파일 " + still);
            }
            finally
            {
                if (g != null) g.Dispose();
                Remedy.DeleteFolder(dir);
                Remedy.DeleteFolder(qdir);
            }
        }

        static BurstAlert Many(ChangeBurst b, DateTime from)
        {
            BurstAlert a = null;
            for (int i = 0; i < 20 && a == null; i++) a = b.Renamed(@"C:\d\y" + i + ".pdf", @"C:\d\y" + i + ".pdf.crypt", from.AddSeconds(i));
            return a;
        }
    }
}
