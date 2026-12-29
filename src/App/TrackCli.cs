// 개인정보 이동 추적을 실제 파일로 시험합니다(시험·확인용).  --track-test <작업 폴더> --source <꾸며 낸 문서 폴더> --out <결과 파일>
// 작업 폴더 안에서만 파일을 만들고 지웁니다. 꾸며 낸 번호가 든 시험 문서만 씁니다. 화면 문구가 아니어서 번역 대상에서 뺐습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.App
{
    static class TrackCli
    {
        public static int Run(string work, string source, string outFile)
        {
            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 개인정보 이동 추적 시험 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            int pass = 0, fail = 0;
            Guard guard = null;
            try
            {
                string inside = Path.Combine(work, "pc-안"), outside = Path.Combine(work, "나가는-곳"), data = Path.Combine(work, "data");
                // 작업 폴더는 비우고 시작합니다. 남의 폴더를 지우지 않도록, 이 시험이 만든 폴더(표시 파일이 있음)이거나 빈 폴더일 때만 씁니다.
                string marker = Path.Combine(work, ".shieldillo-track-test");
                if (Directory.Exists(work))
                {
                    if (File.Exists(marker)) Directory.Delete(work, true);
                    else if (Directory.GetFileSystemEntries(work).Length > 0) throw new InvalidOperationException("작업 폴더가 비어 있지 않고 이 시험이 만든 폴더도 아닙니다. 새 폴더 이름을 주세요: " + work);
                }
                Directory.CreateDirectory(work);
                File.WriteAllText(marker, "Shieldillo track test work folder. Safe to delete.");
                Directory.CreateDirectory(inside); Directory.CreateDirectory(outside); Directory.CreateDirectory(data);
                string doc = null, clean = null;
                foreach (string f in Directory.GetFiles(source))
                {
                    string name = Path.GetFileName(f);
                    if (name.EndsWith(".docx", StringComparison.OrdinalIgnoreCase) && !name.Contains("clean")) doc = f;
                    if (name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) && name.Contains("clean")) clean = f;
                }
                if (doc == null || clean == null) throw new InvalidOperationException("시험 문서를 찾지 못함: " + source);

                AppConfig config = AppConfig.Load(Program.ConfigDir);
                PiiTracker tracker = new PiiTracker(data);
                List<GuardEvent> alerts = new List<GuardEvent>();
                guard = new Guard(new Scanner(config, EnvironmentInfo.Detect()), config, new QuarantineStore(Path.Combine(data, "q")));
                guard.WatchFiles = false; guard.WatchProcesses = false; guard.WatchAutoruns = false; guard.WatchPiiUsb = false; guard.WatchPiiCloud = false;
                guard.TrackPiiLocal = true;
                guard.LocalRoots = new List<string>(new string[] { inside });
                guard.PiiFolders = new List<string>(new string[] { outside });
                guard.Tracker = tracker;
                guard.Event += delegate(GuardEvent ev) { lock (alerts) if (ev.Verdict != Verdict.Safe) alerts.Add(ev); };
                guard.Start();
                Thread.Sleep(1500);

                string a = Path.Combine(inside, "계약서.docx"), b = Path.Combine(outside, "계약서_사본.docx"), a2 = Path.Combine(inside, "계약서_최종.docx"), c = Path.Combine(outside, "이름바꾼것.docx");
                Step(log, ref pass, ref fail, "1. PC 안에 개인정보 문서가 생김 → '새로 생김', 알림 없음", tracker, alerts, delegate { File.Copy(doc, a); }, "new", a, null, 0);
                Step(log, ref pass, ref fail, "2. 나가는 곳으로 복사 → '복사됨' + 원본 경로, 알림 1건", tracker, alerts, delegate { File.Copy(a, b); }, "copy", b, a, 1);
                Step(log, ref pass, ref fail, "3. PC 안에서 이름 바꿈 → '이름 바뀜'", tracker, alerts, delegate { File.Move(a, a2); }, "rename", a2, a, 0);
                Step(log, ref pass, ref fail, "4. 이름을 바꿔 나가는 곳으로 옮김 → '옮겨짐' + 전 위치, 알림 1건", tracker, alerts, delegate { File.Move(a2, c); }, "move", c, a2, 1);
                Step(log, ref pass, ref fail, "5. 개인정보 없는 파일을 나가는 곳에 둠 → 기록 없음", tracker, alerts, delegate { File.Copy(clean, Path.Combine(outside, "메모.txt")); }, null, null, null, 0);
                Step(log, ref pass, ref fail, "6. 나가는 곳의 사본을 지움 → '지워짐'", tracker, alerts, delegate { File.Delete(b); }, "delete", b, null, 0);

                guard.Stop(); guard = null;
                tracker.Save();
                PiiTracker again = new PiiTracker(data);
                bool kept = again.Recent(100).Count == tracker.Recent(100).Count && again.KnownCount == 1;
                Line(log, ref pass, ref fail, kept, "7. 기록을 저장하고 다시 읽음 (기록 " + again.Recent(100).Count + "건, 알아 둔 파일 " + again.KnownCount + "개)");
                string raw = File.ReadAllText(Path.Combine(data, "pii-moves.tsv")) + File.ReadAllText(Path.Combine(data, "pii-index.tsv"));
                bool masked = true;
                foreach (PiiMove m in again.Recent(100)) if (m.Summary.IndexOf('-') >= 0 && m.Summary.IndexOf('*') < 0 && System.Text.RegularExpressions.Regex.IsMatch(m.Summary, @"\d{6}-\d{7}")) masked = false;
                Line(log, ref pass, ref fail, masked && !System.Text.RegularExpressions.Regex.IsMatch(raw, @"\d{6}-\d{7}|\d{4}-\d{4}-\d{4}-\d{4}"), "8. 저장 파일에 번호가 그대로 들어 있지 않음");

                log.Append("\r\n남은 이동 기록(최근 것부터)\r\n");
                foreach (PiiMove m in again.Recent(100))
                    log.Append("  " + m.When.ToString("HH:mm:ss") + "  " + PiiTracker.KindLabel(m.Kind) + "  " + Rel(work, m.Path) + (m.From.Length > 0 ? "  ← " + Rel(work, m.From) : "") + (m.Place.Length > 0 ? "  [" + Rel(work, m.Place) + "]" : "") + "  " + m.Summary + "\r\n");
            }
            catch (Exception e) { log.Append("오류: " + e + "\r\n"); fail++; }
            finally { if (guard != null) try { guard.Stop(); } catch { } }
            log.Append("\r\n결과: 통과 " + pass + " · 실패 " + fail + "\r\n");
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return fail == 0 ? 0 : 1;
        }

        static string Rel(string work, string path)
        {
            return path.StartsWith(work, StringComparison.OrdinalIgnoreCase) ? path.Substring(work.Length).TrimStart('\\', '/') : path;
        }

        internal static void Line(StringBuilder log, ref int pass, ref int fail, bool ok, string text)
        {
            if (ok) pass++; else fail++;
            log.Append(ok ? "[통과] " : "[실패] ").Append(text).Append("\r\n");
        }

        /// <summary>파일 작업을 하나 하고, 최대 20초 동안 기대한 기록이 생기는지 봅니다.</summary>
        internal static void Step(StringBuilder log, ref int pass, ref int fail, string name, PiiTracker tracker, List<GuardEvent> alerts, Action act, string kind, string path, string from, int wantAlerts)
        {
            int before = tracker.Recent(1000).Count, alertsBefore;
            lock (alerts) alertsBefore = alerts.Count;
            act();
            PiiMove got = null;
            int waited = 0;
            // 기록이 없어야 하는 단계는 8초를 다 기다려 봅니다.
            while (waited < (kind == null ? 8000 : 20000))
            {
                Thread.Sleep(500); waited += 500;
                List<PiiMove> now = tracker.Recent(1000);
                if (now.Count > before) { got = now[0]; if (kind != null) break; }
            }
            Thread.Sleep(1500);     // 알림은 기록 바로 뒤에 나옵니다
            int newAlerts;
            lock (alerts) newAlerts = alerts.Count - alertsBefore;
            int added = tracker.Recent(1000).Count - before;
            bool ok = kind == null ? added == 0 : got != null && added == 1 && got.Kind == kind && string.Equals(got.Path, path, StringComparison.OrdinalIgnoreCase)
                && (from == null ? got.From.Length == 0 : string.Equals(got.From, from, StringComparison.OrdinalIgnoreCase));
            ok = ok && newAlerts == wantAlerts;
            Line(log, ref pass, ref fail, ok, name + "  (기록 " + added + "건" + (got == null ? "" : ": " + got.Kind + (got.From.Length > 0 ? " ← " + Path.GetFileName(got.From) : "")) + ", 알림 " + newAlerts + "건, " + (waited / 1000.0).ToString("0.0") + "초)");
        }
    }
}
