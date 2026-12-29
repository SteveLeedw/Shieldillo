// 파일 읽기 감사를 실제로 켜 보고, 다른 프로그램이 시험 파일을 읽으면 기록되는지 확인한 뒤 원래대로 되돌립니다(시험·확인용).
//   --read-audit-test --source <꾸며 낸 문서 폴더> --out <결과 파일> [--hold 초 --extra 파일|파일]
// 관리자 권한이 필요해서, 일반 권한으로 실행하면 Windows 승인 창을 띄워 관리자 권한으로 다시 실행합니다.
// 바꾸는 것: 감사 정책 '파일 시스템'(시험 뒤 원래 값으로), 임시 폴더의 시험 파일과 --extra로 준 파일의 감사 항목(시험 뒤 지움).
// --hold: 그 시간 동안 감사를 켜 둔 채 기다립니다. 그 사이에 다른 프로그램으로 --extra 파일을 열어 보면 어느 프로그램으로 기록되는지 결과에 적습니다.
// 화면 문구가 아니어서 번역 대상에서 뺐습니다.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    static class ReadAuditCli
    {
        static string Quote(string s) { return "\"" + s.TrimEnd('\\') + "\""; }

        public static int Run(string source, string outFile, int holdSeconds, string extra)
        {
            if (!Platform.IsAdmin)
            {
                // 관리자 권한으로 다시 실행(Windows 승인 창). 결과 파일은 그쪽에서 씁니다.
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(System.Reflection.Assembly.GetExecutingAssembly().Location,
                        "--read-audit-test --source " + Quote(source) + " --out " + Quote(outFile) + (holdSeconds > 0 ? " --hold " + holdSeconds : "") + (string.IsNullOrEmpty(extra) ? "" : " --extra " + Quote(extra))
                        + (Program.DataDirOverride != null ? " --data " + Quote(Program.DataDirOverride) : ""));
                    psi.UseShellExecute = true;
                    psi.Verb = "runas";
                    using (Process p = Process.Start(psi)) { p.WaitForExit(); return p.ExitCode; }
                }
                catch (Win32Exception)
                {
                    try { File.WriteAllText(outFile, "Shieldillo " + Program.Version + " 파일 읽기 감사 시험\r\n관리자 권한 승인이 취소돼 시험하지 못했습니다.\r\n\r\n결과: 통과 0 · 실패 1\r\n", new UTF8Encoding(true)); } catch { }
                    return 1;
                }
            }

            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 파일 읽기 감사 시험 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " · 관리자 권한 있음\r\n");
            int pass = 0, fail = 0;
            string work = Path.Combine(Path.GetTempPath(), "shieldillo-audit-" + Guid.NewGuid().ToString("N").Substring(0, 8)), data = Path.Combine(work, "data");
            int prior = -2;
            try
            {
                string doc = null;
                foreach (string f in Directory.GetFiles(source)) if (f.EndsWith(".docx", StringComparison.OrdinalIgnoreCase) && !Path.GetFileName(f).Contains("clean")) doc = f;
                if (doc == null) throw new InvalidOperationException("시험 문서를 찾지 못함: " + source);
                Directory.CreateDirectory(data);
                string file = Path.Combine(work, "계약서.docx");
                File.Copy(doc, file);
                List<string> files = new List<string>();
                files.Add(file);
                foreach (string part in (extra ?? "").Split('|')) if (part.Trim().Length > 0 && File.Exists(part.Trim())) files.Add(part.Trim());

                PiiTracker tracker = new PiiTracker(data);
                foreach (string f in files)
                {
                    bool unreadable;
                    PiiFile found = PiiScanner.CheckFile(f, null, null, out unreadable);
                    if (found != null) tracker.Observe(f, QuarantineStore.Sha256Of(f), found.Size, found.Found, "", delegate(string p) { return true; });
                }
                TrackCli.Line(log, ref pass, ref fail, tracker.KnownCount == files.Count, "1. 시험 파일 " + files.Count + "개를 개인정보 파일로 알아 둠");

                prior = ReadAudit.QueryPolicy();
                log.Append("   켜기 전 감사 정책(파일 시스템): " + PolicyText(prior) + "\r\n");
                string error;
                DateTime started = DateTime.Now;
                int added = ReadAuditSetup.Enable(data, files, out error);
                int nowPolicy = ReadAudit.QueryPolicy();
                bool allHave = true;
                foreach (string f in files) if (!ReadAudit.HasEntry(f)) allHave = false;
                TrackCli.Line(log, ref pass, ref fail, added == files.Count && (nowPolicy & 1) == 1 && allHave, "2. 감사 켜기: 정책 " + PolicyText(nowPolicy) + ", 감사 항목을 단 파일 " + added + "개" + (error == null ? "" : " (" + error + ")"));

                // 다른 프로그램(Windows의 findstr.exe)이 시험 파일을 읽게 하고, 이 프로그램도 한 번 읽습니다.
                Thread.Sleep(1500);
                string reader = Path.Combine(Environment.SystemDirectory, "findstr.exe");
                ProcessStartInfo rp = new ProcessStartInfo(reader, "/c:zzzz-not-there " + Quote(file));
                rp.UseShellExecute = false; rp.CreateNoWindow = true;
                using (Process p = Process.Start(rp)) p.WaitForExit(10000);
                File.ReadAllBytes(file);

                ReadEvent hit = null;
                int self = 0, total = 0;
                for (int i = 0; i < 24 && hit == null; i++)
                {
                    Thread.Sleep(500);
                    bool denied;
                    foreach (ReadEvent e in ReadAudit.EventsSince(started, out denied))
                    {
                        if (!string.Equals(e.Path, file, StringComparison.OrdinalIgnoreCase)) continue;
                        total++;
                        string app = SendRules.BareName(e.Process);
                        if (app == "findstr") hit = e; else if (app == "shieldillo") self++;
                    }
                }
                TrackCli.Line(log, ref pass, ref fail, hit != null, "3. 다른 프로그램(findstr)이 읽자 보안 로그에 그 프로그램 이름으로 기록됨" + (hit == null ? " (그 파일의 기록 " + total + "건)" : " (" + hit.When.ToString("HH:mm:ss") + ", " + Path.GetFileName(hit.Process) + ")"));

                ReadWatch watch = new ReadWatch(data, started, 1);
                watch.Tracker = tracker; watch.AllApps = true;
                List<string> alerts = new List<string>();
                watch.Alert = delegate(PiiMove m, string message) { alerts.Add(message); };
                int before = tracker.Recent(1000).Count;
                watch.Poll(DateTime.Now);
                List<PiiMove> recent = tracker.Recent(1000);
                PiiMove rec = null;
                bool selfLogged = false;
                for (int i = 0; i < recent.Count - before; i++)
                {
                    if (recent[i].Kind == "read" && recent[i].Place.StartsWith("findstr ")) rec = recent[i];
                    if (recent[i].Kind == "read" && recent[i].Place.StartsWith("shieldillo")) selfLogged = true;
                }
                TrackCli.Line(log, ref pass, ref fail, rec != null && string.Equals(rec.Path, file, StringComparison.OrdinalIgnoreCase), "4. 이동 기록에 '프로그램이 읽음'으로 남음" + (rec == null ? "" : " (" + rec.Place + " · " + rec.Summary + ")"));
                TrackCli.Line(log, ref pass, ref fail, !selfLogged, "5. 이 프로그램 자신이 읽은 것은 기록하지 않음 (보안 로그에는 " + self + "건)");
                int again = tracker.Recent(1000).Count;
                watch.Poll(DateTime.Now);
                TrackCli.Line(log, ref pass, ref fail, tracker.Recent(1000).Count == again, "6. 같은 기록을 두 번 읽어 오지 않음");

                if (holdSeconds > 0)
                {
                    // 감사를 켠 채 기다리는 동안, 밖에서 다른 프로그램으로 --extra 파일을 열어 봅니다.
                    string flag = Path.Combine(Path.GetDirectoryName(outFile) ?? work, "read-audit-holding.txt");
                    DateTime holdStart = DateTime.Now;
                    try { File.WriteAllText(flag, holdStart.ToString("o")); } catch { }
                    Thread.Sleep(holdSeconds * 1000);
                    try { File.Delete(flag); } catch { }
                    bool denied;
                    Dictionary<string, int> seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    foreach (ReadEvent e in ReadAudit.EventsSince(holdStart, out denied))
                    {
                        if (tracker.Find(e.Path) == null) continue;
                        string key = SendRules.BareName(e.Process) + " ← " + Path.GetFileName(e.Path) + (ReadRules.IsQuiet(e.Process, "shieldillo") ? "  (조용한 프로그램: 기록 안 함)" : ReadRules.Worth(e.Process, false, "shieldillo") ? "  (" + SendRules.KindName(SendRules.Classify(e.Process)) + ": 기록함)" : "  (그 밖의 프로그램: 평소에는 기록 안 함)");
                        int n; seen.TryGetValue(key, out n); seen[key] = n + 1;
                    }
                    log.Append("\r\n감사를 켠 " + holdSeconds + "초 동안 시험 파일을 읽은 프로그램\r\n");
                    if (seen.Count == 0) log.Append("  (없음)\r\n");
                    foreach (KeyValuePair<string, int> s in seen) log.Append("  " + s.Key + "  ×" + s.Value + "\r\n");
                    int holdBefore = tracker.Recent(1000).Count;
                    watch.AllApps = false;
                    watch.Poll(DateTime.Now);
                    List<PiiMove> held = tracker.Recent(1000);
                    log.Append("그중 평소 설정으로 이동 기록에 남은 것: " + (held.Count - holdBefore) + "건\r\n");
                    for (int i = 0; i < held.Count - holdBefore; i++) log.Append("  " + held[i].When.ToString("HH:mm:ss") + "  " + held[i].Place + "  ← " + Path.GetFileName(held[i].Path) + "\r\n");
                    log.Append("\r\n");
                }

                int removed = ReadAuditSetup.Disable(data, out error);
                int after = ReadAudit.QueryPolicy();
                bool noneLeft = true;
                foreach (string f in files) if (ReadAudit.HasEntry(f)) noneLeft = false;
                TrackCli.Line(log, ref pass, ref fail, removed == files.Count && after == prior && noneLeft && error == null, "7. 감사 끄기: 감사 항목을 지운 파일 " + removed + "개, 정책이 켜기 전 값(" + PolicyText(prior) + ")으로 돌아옴 → 지금 " + PolicyText(after) + (error == null ? "" : " (" + error + ")"));
            }
            catch (Exception e) { log.Append("오류: " + e + "\r\n"); fail++; }
            finally
            {
                // 무슨 일이 있어도 되돌립니다.
                try { string err; if (ReadAuditSetup.IsEnabled(data)) ReadAuditSetup.Disable(data, out err); } catch { }
                try { if (prior >= 0 && ReadAudit.QueryPolicy() != prior) ReadAudit.SetPolicy(prior); } catch { }
                try { if (Directory.Exists(work)) Directory.Delete(work, true); } catch { }
            }
            log.Append("\r\n결과: 통과 " + pass + " · 실패 " + fail + "\r\n");
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return fail == 0 ? 0 : 1;
        }

        static string PolicyText(int v)
        {
            return v < 0 ? "읽지 못함" : v == 0 ? "감사 안 함" : v == 1 ? "성공" : v == 2 ? "실패" : "성공과 실패";
        }

        /// <summary>실제 문서·바탕 화면·다운로드 폴더를 한 번 훑는 데 걸리는 시간을 잽니다(읽기만 함. 결과에는 개수와 시간만 적고 경로는 적지 않음).  --inventory-time --out 결과</summary>
        public static int InventoryTime(string outFile)
        {
            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 알아 두기 소요 시간 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            log.Append("실제 문서·바탕 화면·다운로드 폴더를 두 번 훑습니다. 파일 이름·내용은 적지 않고 개수·시간·확장자만 적습니다.\r\n");
            string work = Path.Combine(Path.GetTempPath(), "shieldillo-inv-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string progressFile = outFile + ".progress";
            try
            {
                Directory.CreateDirectory(work);
                List<string> roots = PiiScanner.DefaultRoots();
                PiiTracker tracker = new PiiTracker(work);
                for (int round = 1; round <= 2; round++)
                {
                    ScanCache cache = new ScanCache(Path.Combine(work, "pii-scan-cache.tsv"), PiiRules.RulesVersion);
                    PiiScanner scanner = new PiiScanner();
                    scanner.Cache = cache;
                    scanner.KnownLookup = tracker.Find;
                    Stopwatch all = Stopwatch.StartNew();
                    DateTime lastNote = DateTime.UtcNow;
                    int roundNow = round;
                    PiiScanResult r = scanner.Run(roots, Program.DataDir, null, delegate(string file, int scanned, int found)
                    {
                        if ((DateTime.UtcNow - lastNote).TotalSeconds < 10) return;
                        lastNote = DateTime.UtcNow;
                        try { File.WriteAllText(progressFile, roundNow + "번째 · " + all.Elapsed.TotalSeconds.ToString("0") + "초 · 읽은 문서 " + scanned + " · 개인정보 파일 " + found + " · 지금 보는 파일 확장자 " + Path.GetExtension(file).ToLowerInvariant() + "\r\n", new UTF8Encoding(true)); } catch (IOException) { }
                    });
                    cache.Save();
                    Stopwatch sw = Stopwatch.StartNew();
                    List<PiiKnown> known = PiiScanner.Known(r);
                    sw.Stop();
                    tracker.Inventory(roots, known, delegate(string p) { return File.Exists(p); });
                    log.Append("\r\n[" + round + "번째" + (round == 1 ? " — 처음(기억해 둔 것 없음)" : " — 다시(바뀐 파일만)") + "]\r\n");
                    log.Append("훑은 폴더 " + roots.Count + "곳(하위 폴더 " + r.Folders + "개) · 읽은 문서 " + r.Scanned + "개 · 그대로여서 건너뜀 " + r.Skipped + "개 · 개인정보 파일 " + (r.Files.Count + r.Reused.Count) + "개 · 훑는 데 " + r.Seconds.ToString("0.0") + "초 · 지문 계산 " + sw.Elapsed.TotalSeconds.ToString("0.0") + "초\r\n");
                    log.Append("건너뜀: 클라우드에만 있음 " + r.CloudOnly + " · 너무 큼 " + r.TooBig + " · 못 읽음 " + r.Unreadable + " · 일부만 읽음 " + r.Partial + "\r\n");
                    List<KeyValuePair<string, double[]>> ext = new List<KeyValuePair<string, double[]>>(r.ByExt);
                    ext.Sort(delegate(KeyValuePair<string, double[]> a, KeyValuePair<string, double[]> b) { return b.Value[1].CompareTo(a.Value[1]); });
                    for (int i = 0; i < ext.Count && i < 12; i++)
                        log.Append("   " + (ext[i].Key.Length > 0 ? ext[i].Key : "(없음)").PadRight(7) + " " + ext[i].Value[0].ToString("0").PadLeft(7) + "개 " + ext[i].Value[1].ToString("0.0").PadLeft(8) + "초 " + (ext[i].Value[2] / 1048576.0).ToString("0.0").PadLeft(9) + "MB · 개인정보 파일 " + ext[i].Value[3].ToString("0") + "개\r\n");
                    if (r.SlowSeconds > 0) log.Append("   가장 오래 걸린 파일: " + r.SlowExt + " · " + (r.SlowBytes / 1048576.0).ToString("0.0") + "MB · " + r.SlowSeconds.ToString("0.0") + "초\r\n");
                    if (round == 1 && r.Files.Count > 0)
                    {
                        // 어떤 번호 때문에 개인정보 파일로 올랐는지(파일 수, 한 파일이 여러 종류에 셀 수 있음). 값과 파일 이름은 적지 않습니다.
                        Array kindValues = Enum.GetValues(typeof(PiiKind));
                        Dictionary<string, int[]> why = new Dictionary<string, int[]>(StringComparer.OrdinalIgnoreCase);
                        foreach (PiiFile f in r.Files)
                        {
                            string x = Path.GetExtension(f.Path).ToLowerInvariant();
                            int[] w;
                            if (!why.TryGetValue(x, out w)) why[x] = w = new int[kindValues.Length + 1];
                            foreach (PiiKind k in kindValues) if (f.Found.Count(k) > 0) w[(int)k]++;
                            if (f.Found.Sensitive == 0) w[kindValues.Length]++;
                        }
                        log.Append("   어떤 번호로 올랐나(파일 수):\r\n");
                        foreach (KeyValuePair<string, int[]> e in why)
                        {
                            StringBuilder line = new StringBuilder();
                            foreach (PiiKind k in kindValues) if (e.Value[(int)k] > 0) line.Append(line.Length > 0 ? " · " : "").Append(PiiRules.Name(k)).Append(' ').Append(e.Value[(int)k]);
                            if (e.Value[kindValues.Length] > 0) line.Append(line.Length > 0 ? " · " : "").Append("(신분·금융 번호 없이 연락처 목록만) ").Append(e.Value[kindValues.Length]);
                            log.Append("     " + (e.Key.Length > 0 ? e.Key : "(없음)").PadRight(7) + " " + line + "\r\n");
                        }
                    }
                    try { File.WriteAllText(outFile, log.ToString() + "\r\n(진행 중)\r\n", new UTF8Encoding(true)); } catch (IOException) { }
                }
                List<Place> cloud = Places.Cloud();
                log.Append("\r\n동기화 중인 클라우드 폴더 " + cloud.Count + "곳 · 폴더는 있지만 동기화 프로그램이 꺼진 곳 " + Places.IdleCloud.Count + "곳" + (Places.IdleCloud.Count > 0 ? " (" + Places.IdleCloud[0].Name + ")" : "") + "\r\n");
            }
            catch (Exception e) { log.Append("오류: " + e.GetType().Name + " " + e.Message + "\r\n"); }
            finally
            {
                // 지문과 경로가 든 임시 기록은 남기지 않습니다.
                try { if (Directory.Exists(work)) Directory.Delete(work, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                try { if (File.Exists(progressFile)) File.Delete(progressFile); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return 0;
        }
    }
}
