// 오래 켜 두기 시험: 화면 없이 실시간 감시를 기본 설정으로 켜 두고, 이 프로그램이 쓰는 메모리·핸들·스레드·CPU를 30초마다 잽니다.
//   Shieldillo.exe --soak-test <분> [--out 결과.txt]
// 감시는 평소와 같이 이 PC의 실제 폴더를 봅니다(읽기만). 기록은 임시 폴더에 두었다가 끝나면 지우고,
// 결과 파일에는 숫자만 적습니다(파일 이름·경로는 적지 않음). 보내기 흔적 기록(클립보드·선택 창)은 화면이 있어야 해서 이 시험에서는 켜지 않습니다.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.App
{
    static class SoakCli
    {
        class Sample
        {
            public double Minute, CpuPercent;
            public long WorkingMb, PrivateMb, ManagedMb;
            public int Handles, Threads, Files, Procs, Pii, Alerts;
            public bool Indexing;
        }

        /// <summary>source: 개인정보 시험 문서 폴더. 주면 1분마다 그 문서들과 큰 글 파일 하나를 감시 폴더에 새로 넣어, 문서를 읽는 길도 되풀이해 봅니다.</summary>
        public static int Run(int minutes, string outPath, string source)
        {
            if (minutes < 1) minutes = 1;
            if (minutes > 24 * 60) minutes = 24 * 60;
            Lang.English = false;      // 감시 알림 문구(한글)로 "알아 두기 끝"을 알아봅니다
            StringBuilder log = new StringBuilder();
            string data = Path.Combine(Path.GetTempPath(), "Shieldillo-soak-" + Guid.NewGuid().ToString("N"));
            string work = Path.Combine(Path.GetTempPath(), "Shieldillo-soak-work-" + Guid.NewGuid().ToString("N"));
            bool load = !string.IsNullOrEmpty(source) && Directory.Exists(source);
            Guard guard = null;
            int fail = 0, rounds = 0;
            try
            {
                Directory.CreateDirectory(data);
                log.Append("Shieldillo ").Append(Program.Version).Append(" 오래 켜 두기 시험 · ").Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")).Append(" · ").Append(minutes).Append("분\r\n");
                log.Append("실시간 감시를 기본 설정으로 켜 두고 이 프로그램이 쓰는 자원을 30초마다 잽니다. 숫자만 적고 파일 이름·경로는 적지 않습니다.\r\n");
                if (load)
                {
                    Directory.CreateDirectory(work);
                    log.Append("문서 읽기 되풀이: 1분마다 시험 문서(꾸며 낸 번호)와 8MB짜리 글 파일을 임시 감시 폴더에 새로 넣고, 두 번 전에 넣은 것은 지웁니다. 끝나면 임시 폴더를 지웁니다.\r\n");
                }
                log.Append("켠 것: 새 실행 파일, 새 프로세스, 자동 실행 변경, 개인정보 이동(USB·클라우드·PC 안), 개인정보 파일 알아 두기. 켜지 않은 것: 보내기 흔적 기록(화면이 있어야 함), 파일 읽기 감사.\r\n\r\n");

                AppConfig config = AppConfig.Load(Program.ConfigDir);
                PiiTracker tracker = new PiiTracker(data);
                int alerts = 0, indexEnd = 0;
                guard = new Guard(new Scanner(config, EnvironmentInfo.Detect()), config, new QuarantineStore(Path.Combine(data, "q")));
                guard.WatchFiles = true; guard.WatchProcesses = true; guard.WatchAutoruns = true;
                guard.WatchPiiUsb = true; guard.WatchPiiCloud = true; guard.TrackPiiLocal = true;
                guard.Tracker = tracker;
                guard.DataDir = data;
                if (load) guard.PiiFolders.Add(work);
                guard.Event += delegate(GuardEvent ev)
                {
                    if (ev.Verdict != Verdict.Safe) Interlocked.Increment(ref alerts);
                    // '알아 두기 끝' 알림이 오면 그때부터를 '평소 상태'로 봅니다.
                    else if (ev.Message != null && (ev.Message.IndexOf("알아 두기 끝", StringComparison.Ordinal) >= 0 || ev.Message.IndexOf("마치지 못했습니다", StringComparison.Ordinal) >= 0)) Interlocked.Exchange(ref indexEnd, 1);
                };
                Process me = Process.GetCurrentProcess();
                Stopwatch sw = Stopwatch.StartNew();
                TimeSpan cpu0 = me.TotalProcessorTime;
                double t0 = 0;
                guard.Start();
                List<Sample> samples = new List<Sample>();
                double indexDoneAt = -1;
                double nextLoad = 1.0;
                while (sw.Elapsed.TotalMinutes < minutes)
                {
                    // 30초 쉬되, 화면이 있을 때처럼 이 스레드로 오는 메시지를 돌립니다. 그냥 자면 정리 스레드(finalizer)가
                    // 이 스레드를 기다리다 멈추고, 그 뒤로는 끝난 스레드의 핸들이 닫히지 않아 핸들 수가 계속 늘어난 것처럼 보입니다.
                    for (int k = 0; k < 150; k++) { System.Windows.Forms.Application.DoEvents(); Thread.CurrentThread.Join(200); }
                    if (load && sw.Elapsed.TotalMinutes >= nextLoad)
                    {
                        nextLoad += 1.0;
                        try { DropDocuments(source, work, ++rounds); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                    }
                    me.Refresh();
                    Sample s = new Sample();
                    s.Minute = sw.Elapsed.TotalMinutes;
                    TimeSpan cpu = me.TotalProcessorTime;
                    double span = sw.Elapsed.TotalSeconds - t0;
                    s.CpuPercent = span > 0 ? (cpu - cpu0).TotalSeconds / span * 100.0 / Math.Max(1, Environment.ProcessorCount) : 0;
                    cpu0 = cpu; t0 = sw.Elapsed.TotalSeconds;
                    s.WorkingMb = me.WorkingSet64 / 1048576; s.PrivateMb = me.PrivateMemorySize64 / 1048576; s.ManagedMb = GC.GetTotalMemory(false) / 1048576;
                    s.Handles = me.HandleCount; s.Threads = me.Threads.Count;
                    s.Files = guard.FilesChecked; s.Procs = guard.ProcessesChecked; s.Pii = guard.PiiChecked; s.Alerts = alerts;
                    s.Indexing = indexEnd == 0;
                    if (!s.Indexing && indexDoneAt < 0) indexDoneAt = s.Minute;
                    samples.Add(s);
                }
                int releases = guard.MemoryReleases;
                int gapsOpened = guard.GapsOpened, gapsClosed = guard.GapsClosed, gaveUp = guard.GaveUp, disconnected = guard.Disconnected;
                // 진단: 지금 잡고 있는 전용 메모리가 정리하면 돌아오는 것인지(관리 힙이 붙들고 있는 빈 자리), 정리해도 남는 것인지 가립니다.
                string memDiag = "";
                try
                {
                    me.Refresh();
                    long p0 = me.PrivateMemorySize64 / 1048576, m0 = GC.GetTotalMemory(false) / 1048576;
                    System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                    GC.Collect();
                    Thread.Sleep(700); me.Refresh();
                    long p1 = me.PrivateMemorySize64 / 1048576;
                    Thread fin = new Thread(delegate()
                    {
                        System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true, true);
                        GC.WaitForPendingFinalizers();
                        System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true, true);
                    });
                    fin.IsBackground = true; fin.Start();
                    bool finished = fin.Join(8000);
                    Thread.Sleep(700); me.Refresh();
                    long p2 = me.PrivateMemorySize64 / 1048576, m2 = GC.GetTotalMemory(false) / 1048576;
                    memDiag = "진단(메모리): 전용 " + p0 + "MB → 평소 방식 정리 뒤 " + p1 + "MB → 강제 압축 정리 뒤 " + p2 + "MB" + (finished ? "" : "(8초 안에 끝나지 않음)")
                        + " · 관리 " + m0 + "MB → " + m2 + "MB · 정리 횟수 0세대 " + GC.CollectionCount(0) + " / 1세대 " + GC.CollectionCount(1) + " / 2세대 " + GC.CollectionCount(2)
                        + " · 서버 GC " + (System.Runtime.GCSettings.IsServerGC ? "예" : "아니오") + " · " + System.Runtime.GCSettings.LatencyMode + " · " + (Environment.Is64BitProcess ? "64비트" : "32비트")
                        + " · 가상 " + (me.VirtualMemorySize64 / 1048576) + "MB\r\n";
                }
                catch (Exception e) { memDiag = "진단(메모리): 실패 " + e.GetType().Name + "\r\n"; }
                guard.Stop(); guard = null;
                // 감시를 끈 뒤(폴더 감시가 붙들고 있던 고정 버퍼가 풀린 뒤)에도 그대로인지 봅니다.
                try
                {
                    Thread fin2 = new Thread(delegate()
                    {
                        System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true, true);
                        GC.WaitForPendingFinalizers();
                        System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true, true);
                    });
                    fin2.IsBackground = true; fin2.Start(); fin2.Join(8000);
                    Thread.Sleep(700); me.Refresh();
                    memDiag += "진단(메모리): 감시를 끄고 다시 정리한 뒤 전용 " + (me.PrivateMemorySize64 / 1048576) + "MB · 관리 " + (GC.GetTotalMemory(false) / 1048576) + "MB\r\n";
                    // .NET이 한 번에 쓰려고 잡아 두는 '0세대 예산'을 잽니다: 작은 것을 계속 만들어 0세대 정리가 두 번 일어나는 사이에 만든 양.
                    int c0 = GC.CollectionCount(0); long made = 0; object keep = null;
                    while (GC.CollectionCount(0) == c0 && made < 2000L * 1048576) { keep = new byte[1000]; made += 1024; }
                    c0 = GC.CollectionCount(0); made = 0;
                    while (GC.CollectionCount(0) == c0 && made < 2000L * 1048576) { keep = new byte[1000]; made += 1024; }
                    GC.KeepAlive(keep);
                    string l3 = "?";
                    try
                    {
                        using (System.Management.ManagementObjectSearcher q = new System.Management.ManagementObjectSearcher("SELECT L3CacheSize, NumberOfLogicalProcessors FROM Win32_Processor"))
                            foreach (System.Management.ManagementObject o in q.Get()) l3 = (Convert.ToInt64(o["L3CacheSize"]) / 1024) + "MB(논리 프로세서 " + o["NumberOfLogicalProcessors"] + "개)";
                    }
                    catch (Exception) { }
                    memDiag += "진단(메모리): 0세대 예산 약 " + (made / 1048576) + "MB · CPU L3 캐시 " + l3 + "\r\n";
                }
                catch (Exception) { }

                log.Append("   분   CPU%  작업 메모리MB  전용 메모리MB  관리 메모리MB  핸들  스레드  검사한 파일  프로세스  개인정보 검사  알림  상태\r\n");
                int step = Math.Max(1, samples.Count / 40);
                for (int i = 0; i < samples.Count; i++)
                {
                    if (i % step != 0 && i != samples.Count - 1) continue;
                    Sample s = samples[i];
                    log.Append(s.Minute.ToString("0.0").PadLeft(5)).Append(s.CpuPercent.ToString("0.0").PadLeft(7)).Append(s.WorkingMb.ToString().PadLeft(13)).Append(s.PrivateMb.ToString().PadLeft(14))
                       .Append(s.ManagedMb.ToString().PadLeft(14)).Append(s.Handles.ToString().PadLeft(8)).Append(s.Threads.ToString().PadLeft(7)).Append(s.Files.ToString().PadLeft(11))
                       .Append(s.Procs.ToString().PadLeft(10)).Append(s.Pii.ToString().PadLeft(13)).Append(s.Alerts.ToString().PadLeft(8)).Append(s.Indexing ? "  알아 두는 중" : "  평소").Append("\r\n");
                }
                log.Append("\r\n");

                // 평소 상태(알아 두기가 끝난 뒤)의 표본만으로 판정합니다. 앞쪽 3분의 1과 뒤쪽 3분의 1을 견줘 계속 늘어나는지 봅니다.
                List<Sample> steady = new List<Sample>();
                foreach (Sample s in samples) if (!s.Indexing) steady.Add(s);
                log.Append("알아 두기: ").Append(indexDoneAt < 0 ? "시험이 끝날 때까지 끝나지 않음" : indexDoneAt.ToString("0.0") + "분쯤에 끝남").Append(" · 알아 둔 개인정보 파일 ").Append(tracker.KnownCount).Append("개\r\n");
                if (steady.Count < 6)
                {
                    log.Append("[판정 못 함] 평소 상태의 표본이 ").Append(steady.Count).Append("개뿐이라 늘어나는지 가릴 수 없습니다. 더 길게 돌려야 합니다.\r\n");
                    fail++;
                }
                else
                {
                    int third = steady.Count / 3;
                    // 문서를 읽을 때마다 메모리가 올랐다가 정리되면 내려오므로, 평균이 아니라 '바닥'(각 구간에서 가장 낮았던 값)이 올라가는지를 봅니다.
                    // 바닥이 계속 올라가면 돌려주지 못하는 메모리가 쌓이는 것입니다. 평균은 참고로 함께 적습니다.
                    double p1 = 0, p2 = 0, h1 = 0, h2 = 0, th1 = 0, th2 = 0, cpuAvg = 0, cpuMax = 0;
                    long peak = 0, low1 = long.MaxValue, low2 = long.MaxValue;
                    int hLow1 = int.MaxValue, hLow2 = int.MaxValue;
                    for (int i = 0; i < third; i++) { p1 += steady[i].PrivateMb; h1 += steady[i].Handles; th1 += steady[i].Threads; low1 = Math.Min(low1, steady[i].PrivateMb); hLow1 = Math.Min(hLow1, steady[i].Handles); }
                    for (int i = steady.Count - third; i < steady.Count; i++) { p2 += steady[i].PrivateMb; h2 += steady[i].Handles; th2 += steady[i].Threads; low2 = Math.Min(low2, steady[i].PrivateMb); hLow2 = Math.Min(hLow2, steady[i].Handles); }
                    p1 /= third; p2 /= third; h1 /= third; h2 /= third; th1 /= third; th2 /= third;
                    foreach (Sample s in steady) { cpuAvg += s.CpuPercent; if (s.CpuPercent > cpuMax) cpuMax = s.CpuPercent; }
                    foreach (Sample s in samples) if (s.PrivateMb > peak) peak = s.PrivateMb;
                    cpuAvg /= steady.Count;
                    double span = steady[steady.Count - 1].Minute - steady[0].Minute;
                    log.Append("평소 상태 ").Append(span.ToString("0.0")).Append("분 동안(표본 ").Append(steady.Count).Append("개) — 앞쪽 3분의 1과 뒤쪽 3분의 1을 견줌\r\n");
                    Line(log, ref fail, low2 - low1 < 30, "전용 메모리의 바닥이 올라가지 않음: 앞 " + low1 + "MB → 뒤 " + low2 + "MB (평균은 앞 " + p1.ToString("0") + "MB → 뒤 " + p2.ToString("0") + "MB, 가장 높았을 때 " + peak + "MB. 바닥이 30MB 넘게 오르면 실패)");
                    Line(log, ref fail, hLow2 - hLow1 < 150, "핸들이 계속 늘지 않음: 바닥 앞 " + hLow1 + " → 뒤 " + hLow2 + " (평균 앞 " + h1.ToString("0") + " → 뒤 " + h2.ToString("0") + ", 150 넘게 늘면 실패)");
                    Line(log, ref fail, th2 - th1 < 10, "스레드가 계속 늘지 않음: 앞 " + th1.ToString("0") + " → 뒤 " + th2.ToString("0") + " (10 넘게 늘면 실패)");
                    if (load) log.Append("[참고] CPU 사용: 평균 " + cpuAvg.ToString("0.00") + "% · 가장 높았을 때 " + cpuMax.ToString("0.0") + "% (PC 전체 기준. 1분마다 문서를 넣어 읽히는 중이라 판정하지 않음)\r\n");
                    else Line(log, ref fail, cpuAvg < 3, "평소 CPU 사용: 평균 " + cpuAvg.ToString("0.00") + "% · 가장 높았을 때 " + cpuMax.ToString("0.0") + "% (PC 전체 기준, 평균 3% 넘으면 실패)");
                }
                Sample last = samples.Count > 0 ? samples[samples.Count - 1] : new Sample();
                if (load) log.Append("문서 읽기 되풀이 ").Append(rounds).Append("번 · 메모리 정리 ").Append(releases).Append("번\r\n");
                log.Append("끝날 때까지: 검사한 실행 파일 ").Append(last.Files).Append(" · 본 프로세스 ").Append(last.Procs).Append(" · 개인정보 검사한 문서 ").Append(last.Pii).Append(" · 알림 ").Append(last.Alerts).Append("\r\n");
                log.Append("변경 알림을 놓쳐 폴더를 다시 훑은 일: 열림 ").Append(gapsOpened).Append(" · 메움 ").Append(gapsClosed).Append(" · 끝내 못 읽은 파일 ").Append(gaveUp).Append(" · 감시가 끊긴 폴더 ").Append(disconnected).Append("\r\n");
                log.Append(memDiag);
                log.Append("미리 준비한 코드: ").Append(Warm.Prepared).Append("개 메서드 · ").Append(Warm.Milliseconds).Append("ms").Append("\r\n");
            }
            catch (Exception e) { log.Append("[실패] 시험이 중단됨: ").Append(e.GetType().Name).Append(": ").Append(e.Message).Append("\r\n"); fail++; }
            finally
            {
                try { if (guard != null) guard.Stop(); } catch { }
                try { Directory.Delete(data, true); } catch { }
                try { if (Directory.Exists(work)) Directory.Delete(work, true); } catch { }
            }
            log.Append("\r\n결과: ").Append(fail == 0 ? "통과" : "실패 " + fail).Append("\r\n");
            try { File.WriteAllText(outPath, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return fail == 0 ? 0 : 1;
        }

        /// <summary>시험 문서와 큰 글 파일(꾸며 낸 번호 하나)을 새 폴더에 넣고, 두 번 전에 넣은 폴더는 지웁니다.</summary>
        static void DropDocuments(string source, string work, int round)
        {
            string dir = Path.Combine(work, "r" + round);
            Directory.CreateDirectory(dir);
            foreach (string f in Directory.GetFiles(source)) File.Copy(f, Path.Combine(dir, Path.GetFileName(f)), true);
            // 큰 문서: 8MB쯤의 글 한가운데에 꾸며 낸 주민등록번호 모양 하나(검증 숫자가 맞는 시험용 값).
            // 시험 도구가 스스로 메모리를 크게 쓰지 않게 한 줄씩 씁니다.
            string line = "soak test filler line " + round + " - the quick brown fox jumps over the lazy dog 0123456789";
            int lines = 8 * 1024 * 1024 / (line.Length + 2);
            using (StreamWriter w = new StreamWriter(Path.Combine(dir, "big-" + round + ".txt"), false, Encoding.UTF8, 64 * 1024))
            {
                for (int i = 0; i < lines; i++)
                {
                    if (i == lines / 2) w.WriteLine("주민등록번호 900101-1234568");
                    w.WriteLine(line);
                }
            }
            string old = Path.Combine(work, "r" + (round - 2));
            if (round > 2 && Directory.Exists(old)) Directory.Delete(old, true);
        }

        static void Line(StringBuilder log, ref int fail, bool ok, string text)
        {
            log.Append(ok ? "[통과] " : "[실패] ").Append(text).Append("\r\n");
            if (!ok) fail++;
        }
    }
}
