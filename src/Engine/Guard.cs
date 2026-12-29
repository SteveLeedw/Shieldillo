// 실시간 감시: (1) 지정한 폴더에 새로 생기거나 바뀐 파일, (2) 새로 시작된 프로세스, (3) 새로 등록된 자동 실행 항목을 지켜봅니다.
// 한계를 분명히 해 둡니다. 이 감시는 일반 프로그램 권한으로 동작하므로, 백신의 커널 드라이버처럼 파일이 열리거나
// 실행되는 순간을 가로막지는 못합니다. 파일이 생긴 직후(보통 1~3초 안)에 검사해서 알리고, 설정에 따라 격리하거나
// 프로세스를 끝냅니다. 그 사이에 이미 실행된 것은 막지 못합니다.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.Engine
{
    public class GuardEvent
    {
        public DateTime When = DateTime.Now;
        public string Kind;              // "파일", "프로세스", "자동 실행", "감시"
        public string Subject;           // 파일 경로나 항목 이름
        public string Message;
        public Verdict Verdict;
        public FileCheckResult File;     // 파일·프로세스 이벤트의 점검 결과(없으면 null)
        public int Pid;
        public string Action = "";       // 자동으로 한 조치(격리, 종료). 없으면 ""
    }

    public class Guard : IDisposable
    {
        public bool WatchFiles = true;
        public bool WatchProcesses = true;
        public bool WatchAutoruns = true;
        /// <summary>위험 판정 파일을 자동으로 격리함에 넣을지(복원 가능).</summary>
        public bool AutoQuarantine;
        /// <summary>위험 판정 파일로 시작된 프로세스를 자동으로 끝낼지.</summary>
        public bool AutoKill;
        public List<string> Folders = new List<string>();
        /// <summary>감시 폴더에서 문서가 한꺼번에 많이 바뀌면 알릴지(랜섬웨어의 모습). 파일 감시를 켰을 때만 동작합니다.</summary>
        public bool WatchBurst = true;
        public int BurstAlerts;
        /// <summary>확인 대기 목록의 한도. 넘치면 버리지 않고 공백으로 적어 나중에 다시 훑습니다.</summary>
        public int QueueLimit = 5000;
        /// <summary>변경이 몰아친 뒤 이만큼 잠잠해지면 다시 훑습니다.</summary>
        public int GapSettleSeconds = 5;
        /// <summary>놓친 변경을 다시 훑을 때 한 바퀴에 쓰는 시간(밀리초).</summary>
        public int SweepSliceMs = 150;
        public int GapsOpened, GapsClosed;
        readonly WatchGaps gaps = new WatchGaps();
        readonly ChangeBurst burst = new ChangeBurst();
        /// <summary>개인정보 이동 알림: 이동식 드라이브(USB)에 개인정보 파일이 생기면 알릴지.</summary>
        public bool WatchPiiUsb;
        /// <summary>개인정보 이동 알림: 클라우드 동기화 폴더에 개인정보 파일이 생기면 알릴지.</summary>
        public bool WatchPiiCloud;
        /// <summary>개인정보 이동 알림: 사용자가 따로 지정한 폴더(네트워크 드라이브 등).</summary>
        public List<string> PiiFolders = new List<string>();
        public int PiiChecked;
        /// <summary>PC 안(문서·바탕 화면·다운로드)에서 개인정보 파일이 생기고 옮겨지는 것도 기록할지. 알리지는 않고 이동 기록에만 남깁니다.</summary>
        public bool TrackPiiLocal;
        /// <summary>보내기 흔적(파일 선택 창에서 고름, 클립보드에 복사)도 기록할지.</summary>
        public bool WatchSend;
        public bool SendAllApps;
        public SendWatch Send;
        /// <summary>진단용: 보내기 흔적 감시가 무엇을 보고 어떻게 판단했는지 받는 곳(없으면 남기지 않음).</summary>
        public Action<string> SendTrace;
        /// <summary>파일 읽기 감사 기록을 읽을지(감사를 켜 둔 경우). 관리자 권한으로 실행 중일 때만 읽을 수 있습니다.</summary>
        public bool WatchRead;
        public ReadWatch Read;
        /// <summary>설정·기록을 두는 폴더(읽기 감사가 마지막으로 읽은 시각, 감사 항목을 단 파일 목록).</summary>
        public string DataDir;
        public const int ReadLookbackDays = 7;
        /// <summary>감시를 켤 때 문서 폴더를 한 번 훑어 '알아 둔 목록'을 만들지(마지막으로 훑은 지 12시간이 지났을 때만).</summary>
        public bool AutoInventory = true;
        public const int InventoryEveryHours = 12;
        /// <summary>PC 안에서 이동을 기록할 폴더. 비워 두면 문서·바탕 화면·다운로드.</summary>
        public List<string> LocalRoots;
        /// <summary>개인정보 이동 기록(없으면 기록하지 않고 알림만).</summary>
        public PiiTracker Tracker;

        /// <summary>감시 중 일어난 일. 감시 스레드에서 불리므로 화면 쪽에서는 화면 스레드로 넘겨 받아야 합니다.</summary>
        public event Action<GuardEvent> Event;

        public int FilesChecked, ProcessesChecked, Alerts;
        public bool Running { get; private set; }

        readonly Scanner scanner;
        readonly AppConfig config;
        readonly QuarantineStore quarantine;
        readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        readonly Dictionary<string, Pending> pending = new Dictionary<string, Pending>(StringComparer.OrdinalIgnoreCase);
        // 개인정보 이동 알림용: 길목(장소)마다 감시기 하나
        readonly List<Place> outbound = new List<Place>();
        readonly Dictionary<string, FileSystemWatcher> outboundWatchers = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, Pending> piiPending = new Dictionary<string, Pending>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, int> piiAlerted = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public bool WatchPii { get { return WatchPiiUsb || WatchPiiCloud || TrackPiiLocal || PiiFolders.Count > 0; } }
        Thread worker;
        volatile bool stop;

        internal class Pending
        {
            public DateTime First = DateTime.UtcNow;
            public DateTime Last = DateTime.UtcNow;
            /// <summary>읽지 못해 다시 시도할 때: 이 시각 전에는 다시 보지 않습니다.</summary>
            public DateTime NextTry = DateTime.MinValue;
        }

        /// <summary>다른 프로그램이 쓰고 있어 못 읽은 파일: 처음 RetryFastSeconds 동안은 1.5초마다, 그 뒤로는 RetrySlowSeconds마다 다시 보고, GiveUpSeconds가 지나면 "확인하지 못함"으로 알립니다.</summary>
        public int RetryFastSeconds = 30, RetrySlowSeconds = 30, GiveUpSeconds = 1800;
        /// <summary>한 번에 대기 목록을 비우는 데 쓰는 시간 한도. 파일이 몰려도 프로세스·자동 실행 감시가 밀리지 않게 합니다.</summary>
        public int DrainBudgetMs = 1500;
        /// <summary>끝내 확인하지 못하고 놓은 파일 수 · 지금 감시가 끊긴 폴더 수.</summary>
        public int GaveUp, Disconnected;
        /// <summary>감시 폴더가 사라졌는지 살피는 간격(초).</summary>
        public int VerifySeconds = 15;
        /// <summary>확인을 기다리는 파일 수(새 파일 + 개인정보 길목).</summary>
        public int Queued { get { int n; lock (pending) n = pending.Count; lock (piiPending) n += piiPending.Count; return n; } }
        /// <summary>변경 알림을 놓쳐 폴더를 다시 훑고 있는지.</summary>
        public bool CatchingUp { get { return gaps.Count > 0; } }

        // 내려받는 중인 임시 파일은 건너뜁니다(끝나면 실제 이름으로 바뀌면서 다시 감지됩니다).
        static readonly string[] PartialExts = { ".crdownload", ".part", ".partial", ".download", ".opdownload", ".tmp" };

        public Guard(Scanner scanner, AppConfig config, QuarantineStore quarantine)
        {
            this.scanner = scanner;
            this.config = config;
            this.quarantine = quarantine;
        }

        /// <summary>기본 감시 폴더: 다운로드, 바탕 화면, 문서, 시작프로그램 폴더.</summary>
        public static List<string> DefaultFolders()
        {
            List<string> list = new List<string>();
            string[] dirs = {
                Native.DownloadsFolder(),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
            };
            foreach (string d in dirs)
            {
                if (string.IsNullOrEmpty(d) || !Directory.Exists(d)) continue;
                bool dup = false;
                foreach (string have in list) if (PathRules.IsUnder(d, have)) dup = true;
                if (!dup) list.Add(d);
            }
            return list;
        }

        public void Start()
        {
            if (Running) return;
            stop = false;
            if (Folders.Count == 0) Folders = DefaultFolders();
            int watching = 0;
            if (WatchFiles)
            {
                foreach (string dir in Folders)
                {
                    try
                    {
                        FileSystemWatcher w = new FileSystemWatcher(dir);
                        w.IncludeSubdirectories = true;
                        w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
                        w.InternalBufferSize = 64 * 1024;
                        w.Created += OnFile;
                        w.Changed += OnFile;
                        w.Renamed += OnRenamed;
                        w.Error += delegate(object s, ErrorEventArgs e) { Suspect(w); NoteGap(dir, false); };
                        w.EnableRaisingEvents = true;
                        lock (watchers) watchers.Add(w);
                        watching++;
                    }
                    catch (Exception e) { Raise(I18n.T("감시"), dir, I18n.T("이 폴더는 감시하지 못합니다: ") + e.Message, Verdict.Safe); }
                }
            }
            if (WatchPiiCloud) foreach (Place p in Places.Cloud()) AddOutbound(p);
            foreach (string dir in PiiFolders)
            {
                if (string.IsNullOrEmpty(dir)) continue;
                Place p = new Place();
                p.Kind = "watch"; p.Name = dir; p.Path = dir;
                AddOutbound(p);
            }
            if (WatchPiiUsb) SyncRemovable(true);
            if (TrackPiiLocal)
                foreach (string dir in LocalRoots ?? PiiScanner.DefaultRoots())
                {
                    Place p = new Place();
                    p.Kind = "local"; p.Name = dir; p.Path = dir;
                    AddOutbound(p);
                }
            if (WatchSend && Tracker != null)
            {
                Send = new SendWatch();
                Send.Tracker = Tracker;
                Send.AllApps = SendAllApps;
                Send.Trace = SendTrace;
                Send.Alert = delegate(PiiMove m, string message) { Raise(I18n.T("개인정보"), m == null ? "" : m.Path == SendWatch.TextMark ? I18n.T("복사한 글자") : m.Path, message, Verdict.Caution); };
            }
            else Send = null;
            Read = null;
            if (WatchRead && Tracker != null && DataDir != null)
            {
                if (Platform.IsAdmin)
                {
                    Read = new ReadWatch(DataDir, DateTime.Now, ReadLookbackDays);
                    Read.Tracker = Tracker;
                    Read.AllApps = SendAllApps;
                    Read.Trace = SendTrace;
                    Read.Alert = delegate(PiiMove m, string message) { Raise(I18n.T("개인정보"), m == null ? "" : m.Path, message, Verdict.Caution); };
                }
                else Raise(I18n.T("감시"), "", I18n.T("파일 읽기 감사가 켜져 있지만 지금은 관리자 권한이 아니라 기록을 읽지 못합니다. 그동안의 읽기는 Windows 보안 로그에 쌓이고, 관리자 권한으로 실행하면 이어서 읽습니다('환경' 화면의 '관리자 권한으로 다시 실행')."), Verdict.Safe);
            }
            Running = true;
            if (TrackPiiLocal && Tracker != null && AutoInventory && (DateTime.Now - Tracker.LastInventory()).TotalHours >= InventoryEveryHours)
            {
                Thread index = new Thread(BuildInventory);
                index.IsBackground = true;
                index.Priority = ThreadPriority.BelowNormal;
                index.Name = "Shieldillo.Inventory";
                index.Start();
            }
            worker = new Thread(Loop);
            worker.IsBackground = true;
            worker.Name = "Shieldillo.Guard";
            worker.Start();
            Raise(I18n.T("감시"), "", I18n.T("실시간 감시 시작 — 폴더 ") + watching + I18n.T("개") + (WatchProcesses ? I18n.T(", 새 프로세스") : "") + (WatchAutoruns ? I18n.T(", 자동 실행 등록") : "") + (WatchPii ? I18n.T(", 개인정보가 나가는 길목 ") + OutboundCount() + I18n.T("곳") : "") + (TrackPiiLocal && Tracker != null ? I18n.T(", 개인정보 이동 기록") : "") + (Send != null ? I18n.T(", 보내기 흔적") : "") + (Read != null ? I18n.T(", 파일 읽기 감사") : ""), Verdict.Safe);
            // 따로 한 줄로 알립니다(시작 알림 끝에 붙이면 잘려서 보이지 않음).
            if (Places.IdleCloud.Count > 0 && WatchPiiCloud) Raise(I18n.T("감시"), "", Places.IdleCloud[0].Name + I18n.T(" 폴더는 동기화 프로그램이 꺼져 있어 PC 안 폴더로 봅니다"), Verdict.Safe);
        }

        public void Stop()
        {
            if (!Running) return;
            stop = true;
            lock (watchers)
            {
                foreach (FileSystemWatcher w in watchers)
                {
                    try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
                }
                watchers.Clear();
            }
            lock (outbound)
            {
                foreach (FileSystemWatcher w in outboundWatchers.Values)
                {
                    try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
                }
                outboundWatchers.Clear();
                outbound.Clear();
            }
            lock (piiPending) piiPending.Clear();
            Thread t = worker;
            worker = null;
            if (t != null && t != Thread.CurrentThread) t.Join(3000);
            lock (pending) pending.Clear();
            gaps.Clear();
            lock (suspects) { suspects.Clear(); lost.Clear(); }
            Disconnected = 0;
            Running = false;
            Raise(I18n.T("감시"), "", I18n.T("실시간 감시 중지"), Verdict.Safe);
        }

        public void Dispose() { Stop(); }

        void OnFile(object sender, FileSystemEventArgs e)
        {
            if (WatchBurst)
            {
                try { Burst(e.ChangeType == WatcherChangeTypes.Created ? burst.Created(e.FullPath, DateTime.UtcNow) : burst.Changed(e.FullPath, DateTime.UtcNow)); } catch { }
            }
            Queue(e.FullPath);
        }

        void OnRenamed(object sender, RenamedEventArgs e)
        {
            if (WatchBurst)
            {
                try { Burst(burst.Renamed(e.OldFullPath, e.FullPath, DateTime.UtcNow)); } catch { }
            }
            Queue(e.FullPath);
        }

        /// <summary>문서 대량 변경을 알립니다(막지는 않습니다).</summary>
        void Burst(BurstAlert a)
        {
            if (a == null) return;
            Interlocked.Increment(ref BurstAlerts);
            Raise(I18n.T("문서 대량 변경"), a.Folder, a.Message(), a.Danger ? Verdict.Danger : Verdict.Caution);
        }

        /// <summary>검사 대기열에 넣습니다. 같은 파일의 알림이 이어지는 동안에는 기다렸다가 한 번만 검사합니다.</summary>
        public void Queue(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            string ext = PathRules.Extension(path);
            if (Array.IndexOf(PartialExts, ext) >= 0) return;
            if (!PathRules.IsExecutableType(path) && ext != ".zip" && !PathRules.IsDocumentLike(path)) return;
            if (PathRules.IsUnder(path, quarantine.Directory)) return;
            bool full = false;
            lock (pending)
            {
                Pending p;
                if (pending.TryGetValue(path, out p)) p.Last = DateTime.UtcNow;
                else if (pending.Count < QueueLimit) pending[path] = new Pending();
                else full = true;
            }
            // 대기 목록이 가득 차 이 파일을 넣지 못했습니다. 조용히 버리지 않고, 그 폴더를 나중에 다시 훑도록 적어 둡니다.
            if (full) NoteGap(RootOf(path, Folders), false);
        }

        void Loop()
        {
            Dictionary<int, bool> known = null;
            Dictionary<string, string> autoruns = null;
            DateTime lastProc = DateTime.MinValue, lastAuto = DateTime.MinValue, lastDrives = DateTime.UtcNow;
            while (!stop)
            {
                try
                {
                    DrainFiles();
                    VerifyWatchers();
                    CatchUp();
                    if (WatchPii)
                    {
                        if (WatchPiiUsb && (DateTime.UtcNow - lastDrives).TotalSeconds >= 3)
                        {
                            lastDrives = DateTime.UtcNow;
                            SyncRemovable(false);
                        }
                        DrainPii();
                    }
                    if (Read != null && (DateTime.UtcNow - lastRead).TotalSeconds >= 5)
                    {
                        lastRead = DateTime.UtcNow;
                        Read.Poll(DateTime.Now);
                        // 새로 알게 된 개인정보 파일에도 감사 항목을 답니다(1분에 한 번).
                        if ((DateTime.UtcNow - lastReadSync).TotalSeconds >= 60)
                        {
                            lastReadSync = DateTime.UtcNow;
                            try { ReadAuditSetup.Sync(DataDir, Tracker.KnownPaths()); } catch (Exception) { }
                        }
                    }
                    if (Send != null && (DateTime.UtcNow - lastSend).TotalMilliseconds >= 1500)
                    {
                        lastSend = DateTime.UtcNow;
                        Send.Poll(lastSend);
                    }
                    if (WatchProcesses && (DateTime.UtcNow - lastProc).TotalSeconds >= 2)
                    {
                        lastProc = DateTime.UtcNow;
                        known = CheckProcesses(known);
                    }
                    if (WatchAutoruns && (DateTime.UtcNow - lastAuto).TotalSeconds >= 60)
                    {
                        lastAuto = DateTime.UtcNow;
                        autoruns = CheckAutoruns(autoruns);
                    }
                    // 큰 문서를 읽고 나면 그때 쓴 메모리가 한동안 그대로 남습니다(쉬는 동안에는 정리가 돌지 않아서).
                    // 읽은 양이 많고 15초 동안 더 읽은 것이 없으면 한 번 정리해 트레이에서 쓰는 메모리를 평소 수준으로 돌려놓습니다.
                    if (Interlocked.Read(ref scannedBytes) >= ReleaseAfterBytes && (DateTime.UtcNow - lastScanAt).TotalSeconds >= 15)
                    {
                        Interlocked.Exchange(ref scannedBytes, 0);
                        ReleaseMemory();
                    }
                }
                catch (Exception e) { Raise(I18n.T("감시"), "", I18n.T("감시 중 오류: ") + e.GetType().Name + " — " + e.Message, Verdict.Safe); }
                for (int i = 0; i < 5 && !stop; i++) Thread.Sleep(100);
            }
        }

        // ---------- 개인정보 이동 알림 ----------
        // PC 밖으로 나가는 길목(USB, 클라우드 동기화 폴더, 지정한 폴더)에 문서가 새로 생기거나 바뀌면 내용을 읽어
        // 개인정보가 들어 있을 때 알립니다. 알리기만 하고 막거나 지우지 않습니다. 파일이 놓인 뒤 2~4초 안에 압니다.

        DateTime lastSend = DateTime.MinValue, lastRead = DateTime.MinValue, lastReadSync = DateTime.UtcNow;

        // 문서를 읽은 양(바이트)과 마지막으로 읽은 때. 많이 읽은 뒤 조용해지면 메모리를 정리합니다.
        long scannedBytes;
        DateTime lastScanAt = DateTime.UtcNow;
        const long ReleaseAfterBytes = 2 * 1024 * 1024;
        /// <summary>메모리를 정리한 횟수(시험에서 봄).</summary>
        public int MemoryReleases;

        /// <summary>쓰고 난 메모리를 돌려줍니다. 큰 문서를 읽은 뒤처럼 한꺼번에 많이 쓴 다음에만 부릅니다.</summary>
        public static void ReleaseMemoryNow()
        {
            try
            {
                System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                // 정리만 하고, 마무리(finalizer)가 끝나기를 기다리지는 않습니다. 기다리면 화면 스레드가 바쁘거나 쉬고 있을 때
                // 감시 스레드가 함께 멈춥니다(오래 켜 두기 시험에서 실제로 멈췄던 원인).
                GC.Collect();
            }
            catch (Exception) { }
        }

        void ReleaseMemory()
        {
            ReleaseMemoryNow();
            Interlocked.Increment(ref MemoryReleases);
        }

        /// <summary>
        /// 문서 폴더를 한 번 훑어 개인정보가 든 파일의 지문을 알아 둡니다. 그래야 나중에 생긴 복사본이 "어느 파일에서 나왔는지" 알 수 있습니다.
        /// 읽기만 하고, 감시를 끄면 멈춥니다.
        /// </summary>
        void BuildInventory()
        {
            try
            {
                List<string> roots = LocalRoots ?? PiiScanner.DefaultRoots();
                if (roots.Count == 0) return;
                // 문서를 많이 읽기 전에 그때 쓰일 코드를 미리 준비합니다(읽고 난 뒤 메모리가 돌아오게. Core/Warm.cs 참고).
                Warm.Run();
                ScanCache cache = DataDir != null ? new ScanCache(Path.Combine(DataDir, "pii-scan-cache.tsv"), PiiRules.RulesVersion) : null;
                PiiScanner scanner = new PiiScanner();
                scanner.Cache = cache;
                scanner.KnownLookup = Tracker.Find;
                if (cache != null && cache.Count == 0)
                    Raise(I18n.T("감시"), "", I18n.T("개인정보 파일 알아 두기 시작 — 처음에는 문서가 많으면 오래 걸릴 수 있습니다. 낮은 우선순위로 천천히 하고, 다음부터는 바뀐 파일만 봅니다."), Verdict.Safe);
                PiiScanResult r = scanner.Run(roots, quarantine.Directory, delegate { return stop; }, null);
                if (cache != null) cache.Save();
                if (r.Cancelled || stop)
                {
                    // 중간에 멈췄으면 찾은 것만 더해 둡니다(없어진 파일 정리는 끝까지 훑었을 때만). 다음에는 확인한 데까지 건너뛰고 이어서 합니다.
                    Tracker.Inventory(new string[0], PiiScanner.Known(r), null);
                    return;
                }
                Tracker.Inventory(roots, PiiScanner.Known(r), delegate(string p) { return File.Exists(p); });
                Tracker.MarkInventory(DateTime.Now);
                Raise(I18n.T("감시"), "", I18n.T("개인정보 파일 알아 두기 끝 — 확인한 문서 ") + r.Scanned + I18n.T("개") + (r.Skipped > 0 ? I18n.T(" · 그대로여서 건너뜀 ") + r.Skipped + I18n.T("개") : "")
                    + (r.IncompleteCount > 0 ? string.Format(I18n.T(" · 끝까지 확인하지 못한 문서 {0}개(일부만 읽음 {1}, 읽지 못함 {2}, 너무 큼 {3}, 클라우드에만 있음 {4})"), r.IncompleteCount, r.Partial, r.Unreadable, r.TooBig, r.CloudOnly) : "")
                    + I18n.T(" · 개인정보 파일 ") + (r.Files.Count + r.Reused.Count) + I18n.T("개 · ") + r.Seconds.ToString("0.0") + I18n.T("초. 이제 복사본이 생기면 원본을 알려 줍니다."), Verdict.Safe);
                ReleaseMemory();       // 문서를 많이 읽고 난 뒤라 쓴 메모리를 돌려줍니다
            }
            catch (Exception e) { Raise(I18n.T("감시"), "", I18n.T("개인정보 파일 알아 두기를 마치지 못했습니다: ") + e.Message, Verdict.Safe); }
        }

        int OutboundCount()
        {
            int n = 0;
            lock (outbound) foreach (Place p in outbound) if (p.Kind != "local") n++;
            return n;
        }

        void AddOutbound(Place p)
        {
            lock (outbound)
            {
                if (outboundWatchers.ContainsKey(p.Path)) return;
                try
                {
                    FileSystemWatcher w = new FileSystemWatcher(p.Path);
                    w.IncludeSubdirectories = true;
                    w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
                    w.InternalBufferSize = 64 * 1024;
                    w.Created += OnOutbound;
                    w.Changed += OnOutbound;
                    w.Renamed += delegate(object s, RenamedEventArgs e) { if (Tracker != null) Tracker.Deleted(e.OldFullPath); QueuePii(e.FullPath); };
                    w.Deleted += delegate(object s, FileSystemEventArgs e) { if (Tracker != null) Tracker.Deleted(e.FullPath); };
                    string gapRoot = p.Path;
                    w.Error += delegate { Suspect(w); NoteGap(gapRoot, true); };       // 전에는 조용히 넘겼음: 놓친 것을 알리고 다시 훑습니다
                    w.EnableRaisingEvents = true;
                    outboundWatchers[p.Path] = w;
                    outbound.Add(p);
                }
                catch (Exception e) { Raise(I18n.T("감시"), p.Path, I18n.T("이 폴더는 감시하지 못합니다: ") + e.Message, Verdict.Safe); }
            }
        }

        /// <summary>이동식 드라이브가 꽂히거나 빠진 것을 반영합니다.</summary>
        void SyncRemovable(bool quiet)
        {
            List<Place> now = Places.Removable();
            List<string> gone = new List<string>();
            lock (outbound)
            {
                foreach (Place p in outbound)
                {
                    if (p.Kind != "removable") continue;
                    bool still = false;
                    foreach (Place n in now) if (string.Equals(n.Path, p.Path, StringComparison.OrdinalIgnoreCase)) still = true;
                    if (!still) gone.Add(p.Path);
                }
                foreach (string path in gone)
                {
                    FileSystemWatcher w;
                    if (outboundWatchers.TryGetValue(path, out w))
                    {
                        try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
                        outboundWatchers.Remove(path);
                        lock (suspects) { suspects.Remove(w); if (lost.Remove(w)) Interlocked.Decrement(ref Disconnected); }
                    }
                    outbound.RemoveAll(delegate(Place p) { return string.Equals(p.Path, path, StringComparison.OrdinalIgnoreCase); });
                }
            }
            foreach (Place n in now)
            {
                bool have;
                lock (outbound) have = outboundWatchers.ContainsKey(n.Path);
                if (have) continue;
                AddOutbound(n);
                if (!quiet)
                {
                    if (Tracker != null) Tracker.Drive(true, Places.Label(n));
                    Raise(I18n.T("감시"), n.Path, I18n.T("이동식 드라이브가 연결됐습니다. 개인정보 파일이 복사되는지 지켜봅니다."), Verdict.Safe);
                }
            }
            if (!quiet)
                foreach (string path in gone)
                {
                    if (Tracker != null) Tracker.Drive(false, path.TrimEnd('\\'));
                    Raise(I18n.T("감시"), path, I18n.T("이동식 드라이브가 분리됐습니다."), Verdict.Safe);
                }
        }

        void OnOutbound(object sender, FileSystemEventArgs e) { QueuePii(e.FullPath); }

        public void QueuePii(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            string ext = PathRules.Extension(path);
            if (Array.IndexOf(PartialExts, ext) >= 0 || !DocText.Supported(ext)) return;
            string name = Path.GetFileName(path);
            if (name.StartsWith("~$") || name.StartsWith(".~")) return;      // Office가 편집 중에 만드는 잠금 파일
            if (PathRules.IsUnder(path, quarantine.Directory)) return;
            bool piiFull = false;
            lock (piiPending)
            {
                Pending p;
                if (piiPending.TryGetValue(path, out p)) p.Last = DateTime.UtcNow;
                else if (piiPending.Count < QueueLimit) piiPending[path] = new Pending();
                else piiFull = true;
            }
            if (piiFull)
            {
                List<string> roots = new List<string>();
                lock (outbound) foreach (Place pl in outbound) roots.Add(pl.Path);
                if (LocalRoots != null) roots.AddRange(LocalRoots);
                roots.AddRange(Folders);
                NoteGap(RootOf(path, roots), true);
            }
        }

        // ── 놓친 변경 메우기 ──

        /// <summary>path가 들어 있는 감시 폴더(가장 긴 것). 없으면 그 파일의 폴더.</summary>
        static string RootOf(string path, IList<string> roots)
        {
            string best = null;
            if (roots != null)
                foreach (string r in roots)
                    if (!string.IsNullOrEmpty(r) && PathRules.IsUnder(path, r) && (best == null || r.Length > best.Length)) best = r;
            if (best != null) return best;
            try { return Path.GetDirectoryName(path); } catch (ArgumentException) { return null; }
        }

        /// <summary>변경 알림을 놓쳤을 수 있다고 적어 둡니다. 새로 생긴 공백이면 한 번 알립니다. 감시 루프가 잠잠해진 뒤 그 폴더를 다시 훑습니다.</summary>
        // ---------- 감시 연결 살피기 ----------
        // 감시하던 폴더가 사라지거나(외장 디스크·네트워크 폴더가 끊김, 폴더 이름 바꿈) Windows가 감시 오류를 알리면
        // 그 폴더의 변경 알림은 더 오지 않습니다. 전에는 그대로 "감시 중"으로 보였습니다.
        // 이제 주기적으로 살펴 끊긴 것을 알리고, 폴더가 돌아오면 다시 잇고 그사이 바뀐 파일을 다시 훑습니다.
        readonly HashSet<FileSystemWatcher> suspects = new HashSet<FileSystemWatcher>();
        readonly HashSet<FileSystemWatcher> lost = new HashSet<FileSystemWatcher>();
        DateTime lastVerify = DateTime.UtcNow;

        void Suspect(FileSystemWatcher w) { if (!stop) lock (suspects) suspects.Add(w); }

        void VerifyWatchers()
        {
            if ((DateTime.UtcNow - lastVerify).TotalSeconds < VerifySeconds) return;
            lastVerify = DateTime.UtcNow;
            List<KeyValuePair<FileSystemWatcher, bool>> all = new List<KeyValuePair<FileSystemWatcher, bool>>();
            lock (watchers) foreach (FileSystemWatcher w in watchers) all.Add(new KeyValuePair<FileSystemWatcher, bool>(w, false));
            lock (outbound) foreach (FileSystemWatcher w in outboundWatchers.Values) all.Add(new KeyValuePair<FileSystemWatcher, bool>(w, true));
            foreach (KeyValuePair<FileSystemWatcher, bool> item in all)
            {
                if (stop) return;
                FileSystemWatcher w = item.Key;
                string dir = "";
                bool wasLost, suspect;
                lock (suspects) { suspect = suspects.Remove(w); wasLost = lost.Contains(w); }
                try
                {
                    dir = w.Path;
                    bool healthy = !suspect && !wasLost && w.EnableRaisingEvents && Directory.Exists(dir);
                    if (healthy) continue;
                    // 다시 잇기: 폴더가 있으면 감시를 껐다 켭니다. 없으면 끊긴 것으로 둡니다.
                    w.EnableRaisingEvents = false;
                    if (!Directory.Exists(dir)) throw new DirectoryNotFoundException();
                    w.EnableRaisingEvents = true;
                    if (wasLost)
                    {
                        lock (suspects) lost.Remove(w);
                        Interlocked.Decrement(ref Disconnected);
                        Raise(I18n.T("감시"), dir, I18n.T("끊겼던 폴더 감시를 다시 이었습니다. 끊긴 동안 바뀐 파일을 이 폴더에서 다시 찾아 확인합니다."), Verdict.Safe);
                    }
                    NoteGap(dir, item.Value);
                }
                catch (ObjectDisposedException) { lock (suspects) { if (lost.Remove(w)) Interlocked.Decrement(ref Disconnected); } }
                catch (Exception)
                {
                    if (stop) return;
                    bool first;
                    lock (suspects) first = lost.Add(w);
                    if (first)
                    {
                        Interlocked.Increment(ref Disconnected);
                        Raise(I18n.T("감시"), dir, I18n.T("이 폴더의 감시가 끊겼습니다(폴더가 없어졌거나 연결이 끊김). 끊긴 동안의 변경은 알 수 없습니다. 폴더가 돌아오면 다시 잇고 알려 드립니다."), Verdict.Safe);
                    }
                }
            }
        }

        void NoteGap(string root, bool pii)
        {
            if (string.IsNullOrEmpty(root) || stop) return;
            if (!gaps.Note(root, pii, DateTime.UtcNow)) return;
            Interlocked.Increment(ref GapsOpened);
            Raise(I18n.T("감시"), root, I18n.T("변경이 한꺼번에 너무 많아 이 폴더의 변경 알림 일부를 놓쳤을 수 있습니다. 잠잠해지면 이 폴더를 다시 훑어 확인합니다."), Verdict.Safe);
        }

        /// <summary>열린 공백을 메웁니다: 잠잠해졌으면 폴더를 다시 훑어 그사이 바뀐 파일을 찾고, 대기 목록에 자리가 나는 만큼 넣습니다.</summary>
        void CatchUp()
        {
            if (gaps.Count == 0) return;
            foreach (WatchGap g in gaps.Open())
            {
                if (stop) return;
                DateTime now = DateTime.UtcNow;
                if (!g.Swept)
                {
                    if (!gaps.Ready(g, now, GapSettleSeconds)) continue;
                    // 한 번에 다 훑지 않고 조금씩 나눠 훑습니다(큰 폴더를 훑는 동안 다른 감시가 멈추지 않게).
                    WatchGap walking = g;
                    if (!gaps.SweepStep(g, delegate { return FilesUnder(walking.Root, walking); }, now, SweepSliceMs)) continue;
                }
                int count;
                if (g.Pii) lock (piiPending) count = piiPending.Count; else lock (pending) count = pending.Count;
                foreach (string path in gaps.Feed(g, Math.Max(0, QueueLimit * 4 / 5 - count)))
                {
                    if (g.Pii) QueuePii(path); else Queue(path);
                }
                bool again;
                if (gaps.Close(g, out again))
                {
                    Interlocked.Increment(ref GapsClosed);
                    Raise(I18n.T("감시"), g.Root, WatchGaps.DoneText(g), Verdict.Safe);
                }
            }
        }

        /// <summary>폴더 아래의 파일을 하나씩 내놓습니다(목록을 통째로 만들지 않음). 못 여는 폴더와 바로 가기 폴더는 건너뜁니다.</summary>
        IEnumerable<GapFile> FilesUnder(string root, WatchGap gap)
        {
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0 && !stop)
            {
                string dir = stack.Pop();
                IEnumerator<FileSystemInfo> e = null;
                try { e = new DirectoryInfo(dir).EnumerateFileSystemInfos().GetEnumerator(); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                catch (System.Security.SecurityException) { }
                if (e == null) { if (gap != null) gap.Unopened++; continue; }
                using (e)
                {
                    while (!stop)
                    {
                        FileSystemInfo info = null;
                        try { if (!e.MoveNext()) break; info = e.Current; }
                        catch (IOException) { break; }
                        catch (UnauthorizedAccessException) { break; }
                        GapFile found = null;
                        try
                        {
                            if ((info.Attributes & FileAttributes.Directory) != 0)
                            {
                                if ((info.Attributes & FileAttributes.ReparsePoint) == 0 && !PathRules.IsUnder(info.FullName, quarantine.Directory)) stack.Push(info.FullName);
                            }
                            else found = new GapFile(info.FullName, info.LastWriteTimeUtc, info.CreationTimeUtc);
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                        if (found != null) yield return found;
                    }
                }
            }
        }

        void DrainPii()
        {
            if (Tracker != null) Tracker.Flush(DateTime.UtcNow);
            Drain(piiPending, 2, I18n.T("개인정보"), delegate(string path) { return CheckOutbound(path); });
        }

        /// <summary>길목에 놓인 문서 하나를 검사합니다. 아직 읽을 수 없어 다시 해야 하면 false.</summary>
        bool CheckOutbound(string path)
        {
            if (!File.Exists(path)) return true;
            Place place;
            lock (outbound) place = Places.Find(path, outbound);
            if (place == null) return true;
            bool unreadable;
            long length = 0;
            try { length = new FileInfo(path).Length; } catch (IOException) { } catch (UnauthorizedAccessException) { }
            PiiFile f = PiiScanner.CheckFile(path, null, null, out unreadable);
            if (unreadable) return false;
            Interlocked.Increment(ref PiiChecked);
            Interlocked.Add(ref scannedBytes, length);
            lastScanAt = DateTime.UtcNow;
            if (f == null) return true;
            bool outside = place.Kind != "local";
            // 내용의 지문으로 어디서 온 파일인지 가려 이동 기록에 남깁니다.
            PiiMove move = null;
            PiiOk ok = PiiOk.Shared;
            if (Tracker != null || (ok != null && ok.Count > 0))
            {
                string sha;
                try { sha = QuarantineStore.Sha256Of(path); }
                catch (IOException) { return false; }
                catch (UnauthorizedAccessException) { return true; }
                // 쓰는 사람이 '개인정보 아님'으로 확인해 둔 파일(같은 내용)은 기록하지도 알리지도 않습니다.
                if (ok != null && ok.Has(sha)) return true;
                if (Tracker != null) move = Tracker.Observe(path, sha, f.Size, f.Found, Places.Label(place), delegate(string p) { return File.Exists(p); });
            }
            if (!outside) return true;          // PC 안의 이동은 기록만 하고 알리지 않습니다
            // 이미 알린 파일의 이름만 바꾸거나 같은 길목 안에서 옮긴 것은 다시 알리지 않습니다(기록에는 남음).
            if (move != null && (move.Kind == "rename" || move.Kind == "move") && move.From.Length > 0)
            {
                bool wasAlerted = false;
                lock (piiAlerted)
                {
                    int had;
                    if (piiAlerted.TryGetValue(move.From, out had) && f.Found.Total <= had) { piiAlerted.Remove(move.From); piiAlerted[path] = had; wasAlerted = true; }
                }
                if (wasAlerted) return true;
            }
            // 같은 파일을 고쳐 저장할 때마다 알리지 않습니다. 개인정보가 늘었을 때만 다시 알립니다.
            int before;
            lock (piiAlerted)
            {
                if (piiAlerted.TryGetValue(path, out before) && f.Found.Total <= before) return true;
                piiAlerted[path] = f.Found.Total;
            }
            GuardEvent ev = new GuardEvent();
            ev.Kind = I18n.T("개인정보");
            ev.Subject = path;
            ev.Verdict = Verdict.Caution;
            ev.Message = Places.Label(place) + I18n.T("에 개인정보가 든 파일이 놓였습니다") + " / " + f.Found.Describe() + " / " + f.Found.SampleText(4)
                + (move != null && move.From.Length > 0 ? " / " + (move.Kind != "copy" ? I18n.T("옮겨 온 곳: ") : I18n.T("같은 내용의 원본: ")) + move.From : "")
                + (f.Note == null ? "" : " / " + f.Note);
            Fire(ev);
            return true;
        }

        // ---------- 파일 ----------

        void DrainFiles()
        {
            Drain(pending, 1.5, I18n.T("파일"), delegate(string path) { return CheckNewFile(path); });
        }

        /// <summary>
        /// 대기 목록에서 잠잠해진 파일을 꺼내 점검합니다.
        /// · 점검하는 사이에 또 바뀐 파일은 지우지 않고 남겨 다시 봅니다(전에는 지워서 마지막 변경을 놓칠 수 있었음).
        /// · 다른 프로그램이 쓰고 있어 못 읽은 파일은 처음에는 자주, 그 뒤로는 천천히 다시 보고, 끝내 못 읽으면 조용히 버리지 않고 알립니다.
        /// · 한 번에 DrainBudgetMs까지만 씁니다(파일이 몰려도 프로세스 감시가 밀리지 않게).
        /// </summary>
        internal void Drain(Dictionary<string, Pending> queue, double quietSeconds, string kind, Func<string, bool> check)
        {
            List<KeyValuePair<string, DateTime>> ready = new List<KeyValuePair<string, DateTime>>();
            lock (queue)
            {
                DateTime now = DateTime.UtcNow;
                foreach (KeyValuePair<string, Pending> kv in queue)
                    if (now >= kv.Value.NextTry && (now - kv.Value.Last).TotalSeconds >= quietSeconds) ready.Add(new KeyValuePair<string, DateTime>(kv.Key, kv.Value.Last));
            }
            Stopwatch spent = Stopwatch.StartNew();
            foreach (KeyValuePair<string, DateTime> item in ready)
            {
                if (stop) return;
                if (DrainBudgetMs > 0 && spent.ElapsedMilliseconds >= DrainBudgetMs) return;   // 남은 것은 다음 바퀴에
                string path = item.Key;
                bool done = true;
                try { done = check(path); }
                catch (Exception e) { Raise(kind, path, I18n.T("점검 실패: ") + e.GetType().Name, Verdict.Safe); }
                bool gaveUp = false;
                lock (queue)
                {
                    Pending p;
                    if (!queue.TryGetValue(path, out p)) continue;
                    if (p.Last != item.Value) continue;          // 점검하는 사이에 또 바뀜: 잠잠해지면 다시 봅니다
                    if (done) queue.Remove(path);
                    else
                    {
                        DateTime now = DateTime.UtcNow;
                        double age = (now - p.First).TotalSeconds;
                        if (age > GiveUpSeconds) { queue.Remove(path); gaveUp = true; }
                        else p.NextTry = now.AddSeconds(age > RetryFastSeconds ? RetrySlowSeconds : 1.5);
                    }
                }
                if (gaveUp)
                {
                    Interlocked.Increment(ref GaveUp);
                    Raise(kind, path, string.Format(I18n.T("다른 프로그램이 계속 쓰고 있어 {0}분 동안 읽지 못했습니다. 이 파일은 확인하지 못했습니다. 그 프로그램이 끝난 뒤 '파일 직접 점검'으로 확인하세요."), Math.Max(1, GiveUpSeconds / 60)), Verdict.Safe);
                }
            }
        }

        /// <summary>새 파일 하나를 점검합니다. 아직 읽을 수 없어 나중에 다시 해야 하면 false.</summary>
        bool CheckNewFile(string path)
        {
            if (!File.Exists(path)) return true;
            if (!PathRules.IsExecutableType(path) && PathRules.Extension(path) != ".zip")
            {
                // 문서·그림 확장자는 내용이 실행 파일일 때만 점검합니다.
                try
                {
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16))
                        if (!(fs.ReadByte() == 'M' && fs.ReadByte() == 'Z')) return true;
                }
                catch (IOException) { return false; }
                catch (UnauthorizedAccessException) { return true; }
            }
            FileCheckResult r = scanner.CheckSingle(path, true);
            if (r.Error != null) return !File.Exists(path);   // 읽기 실패: 파일이 남아 있으면 다시 시도
            Interlocked.Increment(ref FilesChecked);
            GuardEvent ev = new GuardEvent();
            ev.Kind = I18n.T("파일");
            ev.Subject = path;
            ev.File = r;
            ev.Verdict = r.Verdict;
            ev.Message = r.VerdictText + I18n.T(" (점수 ") + r.Score + ")" + (r.Reasons.Count > 0 && r.Verdict != Verdict.Safe ? " — " + string.Join(" / ", r.Reasons.ToArray()) : "");
            if (r.Verdict == Verdict.Danger && AutoQuarantine)
            {
                string why;
                if (!Scanner.CanQuarantine(r, out why)) ev.Action = I18n.T("자동 격리 제외: ") + why;
                else
                {
                    try { quarantine.Add(path, QuarantineReason.Of(r, true), r.Sha256); ev.Action = I18n.T("격리함으로 옮김"); }
                    catch (Exception e) { ev.Action = I18n.T("자동 격리 실패: ") + e.Message; }
                }
            }
            Fire(ev);
            return true;
        }

        // ---------- 프로세스 ----------

        Dictionary<int, bool> CheckProcesses(Dictionary<int, bool> known)
        {
            Dictionary<int, bool> now = new Dictionary<int, bool>();
            List<int> fresh = new List<int>();
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    now[p.Id] = true;
                    if (known != null && !known.ContainsKey(p.Id)) fresh.Add(p.Id);
                }
                catch { }
                finally { p.Dispose(); }
            }
            foreach (int pid in fresh)
            {
                if (stop) break;
                string path = Native.ProcessPath(pid);
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                Interlocked.Increment(ref ProcessesChecked);
                FileCheckResult r = scanner.CheckSingle(path, false);
                string cmd = CommandLine(pid);
                List<HeuristicHit> hits = Heuristics.AnalyzeCommandLine(cmd, config.DetectRules);
                int cmdScore = 0;
                foreach (HeuristicHit h in hits) cmdScore += h.Points;
                Verdict v = r.Verdict;
                if (cmdScore >= Scoring.DangerAt) v = Verdict.Danger;
                else if (cmdScore >= Scoring.CautionAt && v == Verdict.Safe) v = Verdict.Caution;
                if (v == Verdict.Safe) continue;

                GuardEvent ev = new GuardEvent();
                ev.Kind = I18n.T("프로세스");
                ev.Subject = path;
                ev.Pid = pid;
                ev.File = r;
                ev.Verdict = v;
                List<string> why = new List<string>();
                foreach (HeuristicHit h in hits) why.Add(I18n.T("명령줄: ") + h.ToString());
                if (r.Verdict != Verdict.Safe) why.AddRange(r.Reasons);
                ev.Message = I18n.T("프로세스 시작(PID ") + pid + ") — " + string.Join(" / ", why.ToArray()) + (string.IsNullOrEmpty(cmd) ? "" : I18n.T(" · 명령줄: ") + (cmd.Length > 300 ? cmd.Substring(0, 300) + "…" : cmd));
                if (r.Verdict == Verdict.Danger && AutoKill)
                {
                    string why2;
                    if (!Scanner.CanQuarantine(r, out why2)) ev.Action = I18n.T("자동 종료 제외: ") + why2;
                    else
                    {
                        List<int> one = new List<int>();
                        one.Add(pid);
                        string report;
                        ev.Action = Perf.Kill(one, out report) > 0 ? I18n.T("프로세스를 끝냄") : I18n.T("자동 종료 실패: ") + report.Trim();
                    }
                }
                Fire(ev);
            }
            return now;
        }

        static string CommandLine(int pid)
        {
            if (!Platform.IsWindows) return "";
            try
            {
                using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE ProcessId=" + pid))
                using (System.Management.ManagementObjectCollection found = s.Get())
                    foreach (System.Management.ManagementBaseObject o in found) return Convert.ToString(o["CommandLine"]) ?? "";
            }
            catch { }
            return "";
        }

        // ---------- 자동 실행 등록 ----------

        Dictionary<string, string> CheckAutoruns(Dictionary<string, string> before)
        {
            Dictionary<string, string> now = Autoruns.QuickSnapshot();
            if (before == null) return now;
            foreach (KeyValuePair<string, string> kv in now)
            {
                string old;
                bool added = !before.TryGetValue(kv.Key, out old);
                if (!added && old == kv.Value) continue;
                List<HeuristicHit> hits = Heuristics.AnalyzeCommandLine(kv.Value, config.DetectRules);
                int score = 0;
                List<string> why = new List<string>();
                foreach (HeuristicHit h in hits) { score += h.Points; why.Add(h.ToString()); }
                GuardEvent ev = new GuardEvent();
                ev.Kind = I18n.T("자동 실행");
                ev.Subject = kv.Key;
                ev.Verdict = score >= Scoring.DangerAt ? Verdict.Danger : Verdict.Caution;
                ev.Message = (added ? I18n.T("Windows 시작 시 자동 실행되는 항목이 새로 등록됨: ") : I18n.T("자동 실행 항목의 명령이 바뀜: ")) + kv.Value + (why.Count > 0 ? " — " + string.Join(" / ", why.ToArray()) : "");
                Fire(ev);
            }
            return now;
        }

        void Raise(string kind, string subject, string message, Verdict v)
        {
            GuardEvent ev = new GuardEvent();
            ev.Kind = kind; ev.Subject = subject; ev.Message = message; ev.Verdict = v;
            Fire(ev);
        }

        void Fire(GuardEvent ev)
        {
            if (ev.Verdict != Verdict.Safe) Interlocked.Increment(ref Alerts);
            Action<GuardEvent> h = Event;
            if (h == null) return;
            try { h(ev); } catch { }
        }
    }
}
