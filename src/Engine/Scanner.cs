// 점검 엔진: 대상에서 파일을 모으고, 파일마다 해시·서명·백신 검사를 한 뒤 점수로 판정합니다.
// 점검은 읽기 전용입니다. 어떤 파일도 고치거나 지우지 않습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.Engine
{
    public class EnvironmentInfo
    {
        public bool IsWindows;
        public bool IsAdmin;
        public string DefenderPath;      // 없으면 null
        public bool AmsiAvailable;
        public string AmsiDetail;
        public List<string> AvProducts = new List<string>();   // 보안 센터에 등록된 백신
        public string DefenderService = I18n.T("확인 불가");

        /// <summary>AMSI 탐지 시험 결과. null = 아직 시험하지 않음.</summary>
        public bool? AmsiCanary;
        public string AmsiCanaryDetail;
        /// <summary>실시간 보호가 켜진 백신이 Windows Defender 하나뿐인가.</summary>
        public bool DefenderRealtime;
        /// <summary>탐지 시험을 하지 않고 AMSI를 믿기로 했는가(Defender가 실시간 보호 중일 때).</summary>
        public bool AmsiCanarySkipped;

        /// <summary>Defender 명령줄 검사를 실제로 쓸 수 있는지: MpCmdRun이 있고 Defender 서비스가 멈춰 있지 않아야 합니다.</summary>
        public bool DefenderUsable
        {
            get { return DefenderPath != null && !DefenderService.StartsWith("Stopped", StringComparison.OrdinalIgnoreCase) && DefenderService != I18n.T("서비스 없음"); }
        }

        /// <summary>AMSI 결과를 판정에 써도 되는지: 탐지 시험을 통과한 경우만.</summary>
        public bool AmsiUsable { get { return AmsiAvailable && AmsiCanary == true; } }

        public string DefenderText
        {
            get
            {
                if (DefenderPath == null) return I18n.T("사용 불가 (MpCmdRun.exe 없음)");
                return DefenderUsable ? I18n.T("사용 가능") : I18n.T("꺼져 있음 (서비스 ") + DefenderService + ")";
            }
        }

        public string AmsiText
        {
            get
            {
                if (!AmsiAvailable) return I18n.T("사용 불가") + (string.IsNullOrEmpty(AmsiDetail) ? "" : " (" + AmsiDetail + ")");
                if (AmsiCanary == null) return I18n.T("연결됨 (탐지 시험 전)");
                if (AmsiCanary == true && AmsiCanarySkipped) return I18n.T("사용 가능 (Defender 실시간 보호 중 — 탐지 시험 생략)");
                return AmsiCanary == true ? I18n.T("사용 가능 (탐지 시험 통과)") : I18n.T("판정에 쓰지 않음 (이 PC의 백신이 시험 문자열을 탐지하지 못함)");
            }
        }

        public string Summary
        {
            get { return I18n.T("Defender 검사: ") + DefenderText + " · AMSI: " + AmsiText + I18n.T(" · 권한: ") + (IsAdmin ? I18n.T("관리자") : I18n.T("일반 사용자")); }
        }

        /// <summary>AMSI 탐지 시험을 실행하고 결과를 기억합니다(메모리에서만 검사, 파일을 만들지 않음).</summary>
        public void TestAmsiCanary()
        {
            AmsiCanarySkipped = false;
            if (!IsWindows || !AmsiAvailable) { AmsiCanary = false; AmsiCanaryDetail = AmsiDetail; return; }
            using (AmsiScanner a = new AmsiScanner())
            {
                if (!a.Available) { AmsiCanary = false; AmsiCanaryDetail = a.Detail; return; }
                string detail;
                AmsiCanary = a.CanaryDetected(out detail);
                AmsiCanaryDetail = detail;
            }
        }

        /// <summary>
        /// AMSI 결과를 판정에 써도 되는지 정합니다(검사·점검이 시작할 때 부름).
        /// Windows Defender가 실시간 보호 중이면 탐지 시험 없이 씁니다. 시험 문자열을 보내면 Defender가 그것을 '위협 발견'으로 기록하고 알림을 띄우기 때문입니다
        /// (Defender는 AMSI로 내용을 검사하는 백신입니다). 다른 백신이면 탐지 시험을 해서, 탐지하지 못하면 AMSI 결과를 쓰지 않습니다.
        /// </summary>
        public void EnsureAmsiTrust()
        {
            if (AmsiCanary != null) return;
            if (IsWindows && AmsiAvailable && DefenderRealtime && DefenderUsable)
            {
                AmsiCanary = true; AmsiCanarySkipped = true;
                AmsiCanaryDetail = I18n.T("Windows Defender가 실시간 보호 중이라 생략했습니다(시험 문자열을 보내면 Windows 보안이 '위협 발견'으로 기록합니다)");
                return;
            }
            TestAmsiCanary();
        }

        public static EnvironmentInfo Detect()
        {
            EnvironmentInfo e = new EnvironmentInfo();
            e.IsWindows = Platform.IsWindows;
            e.IsAdmin = Platform.IsAdmin;
            if (e.IsWindows)
            {
                e.DefenderPath = Defender.FindMpCmdRun();
                e.AvProducts = SecurityCheck.Windows.AvProducts.Registered();
                e.DefenderService = SecurityCheck.Windows.AvProducts.DefenderService();
                e.DefenderRealtime = SecurityCheck.Windows.AvProducts.DefenderRealtimeOn();
                using (AmsiScanner a = new AmsiScanner())
                {
                    e.AmsiAvailable = a.Available;
                    e.AmsiDetail = a.Detail;
                }
            }
            else e.AmsiDetail = I18n.T("Windows가 아님");
            return e;
        }
    }

    public class ScanProgress
    {
        public string Phase;
        public int Done;
        public int Total;
        public string Current;
        public int Danger;
        public int Caution;
    }

    public class Scanner
    {
        public long AmsiMaxBytes = 64L * 1024 * 1024;
        /// <summary>이 크기까지는 파일 전체를 읽어 분석하고, 더 크면 앞부분만 내용 분석을 합니다.</summary>
        public const int FullReadLimit = 32 * 1024 * 1024;
        const int HeadReadLimit = 8 * 1024 * 1024;

        public bool UseDefender = true;
        public bool UseAmsi = true;
        /// <summary>true면 실행 파일·스크립트·바로 가기·ZIP과, 문서 확장자를 단 실행 파일만 검사합니다(드라이브 전체 검사용).</summary>
        public bool ExecutablesOnly;
        /// <summary>false면 안전 판정 결과를 목록에 쌓지 않고 개수만 셉니다(파일이 아주 많은 검사용).</summary>
        public bool KeepSafe = true;
        /// <summary>폴더 대상에서 내려갈 하위 폴더 단계 수. 0이면 끝까지(빠른 검사는 시간을 줄이려고 제한합니다).</summary>
        public int MaxDepth;
        /// <summary>true면 Defender 명령줄 검사를 폴더 대상에만 씁니다(파일 하나마다 Defender를 따로 띄우면 너무 느립니다).</summary>
        public bool DefenderDirectoriesOnly;
        /// <summary>깊이 제한 때문에 들어가지 않은 폴더 수.</summary>
        public int DepthSkipped;
        /// <summary>
        /// 이름이 여기에 있는 폴더는 들어가지 않습니다(빠른 검사용). 개발 도구가 내려받는 라이브러리 폴더는
        /// 스크립트 파일이 수만 개라 빠른 검사를 몇십 분으로 늘립니다. 정밀 검사에서는 비워 두어 모두 검사합니다.
        /// </summary>
        public List<string> SkipDirNames = new List<string>();
        public int NameSkipped;
        public int SafeCount, CautionCount, DangerCount, CheckedCount;
        /// <summary>대상 전체에 관한 알림(예: Defender 검사 실패). 점검이 끝난 뒤 화면에 보여 줍니다.</summary>
        public List<string> Warnings = new List<string>();

        readonly AppConfig config;
        readonly EnvironmentInfo env;
        readonly List<string> suspiciousDirs;
        readonly List<string> excluded = new List<string>();
        readonly Dictionary<string, CacheEntry> cache = new Dictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);

        class CacheEntry
        {
            public long Size;
            public long Ticks;
            public FileCheckResult Result;
        }

        public Scanner(AppConfig config, EnvironmentInfo env)
        {
            this.config = config;
            this.env = env;
            suspiciousDirs = DefaultSuspiciousDirs();
            foreach (string x in config.ExcludePaths) excluded.Add(x);
        }

        /// <summary>검사에서 뺄 폴더를 추가합니다(예: 이 프로그램의 격리 폴더).</summary>
        public void Exclude(string dir)
        {
            if (!string.IsNullOrEmpty(dir)) excluded.Add(dir);
        }

        public static List<string> DefaultSuspiciousDirs()
        {
            List<string> dirs = new List<string>();
            string[] vars = { "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PUBLIC" };
            foreach (string v in vars)
            {
                string d = Environment.GetEnvironmentVariable(v);
                if (!string.IsNullOrEmpty(d)) dirs.Add(d);
            }
            string win = Environment.GetEnvironmentVariable("WINDIR");
            if (!string.IsNullOrEmpty(win)) dirs.Add(Path.Combine(win, "Temp"));
            return dirs;
        }

        /// <summary>ExecutablesOnly일 때 이 파일을 검사 대상에 넣을지.</summary>
        static bool Wanted(string path)
        {
            if (PathRules.IsExecutableType(path)) return true;
            string ext = PathRules.Extension(path);
            if (ext == ".zip") return true;
            if (!PathRules.IsDocumentLike(path)) return false;
            // 문서·그림 확장자인데 내용이 실행 파일(MZ로 시작)인 경우만 넣습니다.
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16))
                    return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z';
            }
            catch { return false; }
        }

        /// <summary>대상(파일·폴더)에 들어 있는 모든 파일. 접근할 수 없는 폴더는 건너뛰고 Warnings에 남깁니다.</summary>
        public List<string> Enumerate(IList<string> targets, Func<bool> cancelled)
        {
            return Enumerate(targets, cancelled, null);
        }

        public List<string> Enumerate(IList<string> targets, Func<bool> cancelled, Action<ScanProgress> report)
        {
            List<string> files = new List<string>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            int denied = 0, dirs = 0;
            DepthSkipped = 0;
            NameSkipped = 0;
            foreach (string t in targets)
            {
                if (File.Exists(t)) { AddOnce(files, seen, t); continue; }
                if (!Directory.Exists(t)) { Warnings.Add(I18n.T("대상을 찾을 수 없음: ") + t); continue; }
                Stack<string> stack = new Stack<string>();
                Stack<int> depths = new Stack<int>();
                stack.Push(t);
                depths.Push(0);
                while (stack.Count > 0)
                {
                    if (cancelled != null && cancelled()) return files;
                    string dir = stack.Pop();
                    int depth = depths.Pop();
                    if (PathRules.IsUnderAny(dir, excluded)) continue;
                    if ((++dirs & 0xFF) == 0) Report(report, I18n.T("파일 목록 만드는 중"), 0, 0, dir);
                    try
                    {
                        foreach (string f in Directory.EnumerateFiles(dir))
                            if (!ExecutablesOnly || Wanted(f)) AddOnce(files, seen, f);
                        foreach (string d in Directory.EnumerateDirectories(dir))
                        {
                            // 다른 위치를 가리키는 연결 폴더는 따라가지 않습니다(무한 반복 방지).
                            if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                            if (MaxDepth > 0 && depth >= MaxDepth) { DepthSkipped++; continue; }
                            if (SkipDirNames.Count > 0 && SkipDirNames.Contains(PathRules.FileName(d).ToLowerInvariant())) { NameSkipped++; continue; }
                            stack.Push(d);
                            depths.Push(depth + 1);
                        }
                    }
                    catch (UnauthorizedAccessException) { denied++; }
                    catch (IOException) { denied++; }
                }
            }
            if (denied > 0) Warnings.Add(I18n.T("접근 권한이 없어 건너뛴 폴더: ") + denied + I18n.T("개"));
            if (DepthSkipped > 0) Warnings.Add(I18n.T("빠른 검사는 하위 ") + MaxDepth + I18n.T("단계까지만 봅니다. 더 깊은 폴더 ") + DepthSkipped + I18n.T("개는 정밀 검사에서 확인됩니다."));
            if (NameSkipped > 0) Warnings.Add(I18n.T("빠른 검사는 개발용 라이브러리 폴더(") + string.Join(", ", SkipDirNames.ToArray()) + ") " + NameSkipped + I18n.T("개를 건너뛰었습니다. 정밀 검사에서 확인됩니다."));
            return files;
        }

        static void AddOnce(List<string> files, Dictionary<string, bool> seen, string f)
        {
            if (seen.ContainsKey(f)) return;
            seen[f] = true;
            files.Add(f);
        }

        class RootScan
        {
            public string Root;
            public AvStatus Status;
            public string Detail;
            public Dictionary<string, string> Threats = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        public List<FileCheckResult> Run(IList<string> targets, Func<bool> cancelled, Action<ScanProgress> report, Action<FileCheckResult> onResult)
        {
            Warnings.Clear();
            SafeCount = CautionCount = DangerCount = CheckedCount = 0;
            List<FileCheckResult> results = new List<FileCheckResult>();
            Report(report, I18n.T("파일 목록 만드는 중"), 0, 0, "");
            List<string> files = Enumerate(targets, cancelled, report);

            // 1) Defender: 대상(파일·폴더)마다 한 번씩 검사하고 탐지 목록을 받아 둡니다.
            List<RootScan> roots = new List<RootScan>();
            if (UseDefender && env.DefenderPath != null && !env.DefenderUsable)
                Warnings.Add(I18n.T("Microsoft Defender가 꺼져 있어 Defender 검사를 하지 않았습니다(서비스 ") + env.DefenderService + I18n.T("). 다른 백신이 대신 동작 중일 수 있습니다."));
            if (UseDefender && env.DefenderUsable)
            {
                int i = 0;
                foreach (string t in targets)
                {
                    if (cancelled != null && cancelled()) break;
                    Report(report, I18n.T("Microsoft Defender 검사 중"), i++, targets.Count, t);
                    if (!File.Exists(t) && !Directory.Exists(t)) continue;
                    if (DefenderDirectoriesOnly && !Directory.Exists(t)) continue;
                    roots.Add(RunDefender(t, cancelled));
                }
            }

            // 2) 파일마다 해시, 서명, 자체 분석, AMSI, 판정.
            if (UseAmsi && env.IsWindows && env.AmsiAvailable && env.AmsiCanary == null) env.EnsureAmsiTrust();
            if (UseAmsi && env.AmsiAvailable && env.AmsiCanary == false)
                Warnings.Add(I18n.T("이 PC의 백신은 AMSI 시험 문자열을 탐지하지 못했습니다. AMSI의 '탐지 없음'을 믿을 수 없어 판정에 쓰지 않았습니다."));
            AmsiScanner amsi = (UseAmsi && env.AmsiUsable) ? new AmsiScanner() : null;
            try
            {
                for (int n = 0; n < files.Count; n++)
                {
                    if (cancelled != null && cancelled()) break;
                    string f = files[n];
                    Report(report, I18n.T("파일 점검 중"), n, files.Count, f);
                    FileCheckResult r = CheckFile(f, amsi, roots);
                    Count(r);
                    if (KeepSafe || r.Verdict != Verdict.Safe) results.Add(r);
                    if (onResult != null && (KeepSafe || r.Verdict != Verdict.Safe)) onResult(r);
                }
            }
            finally { if (amsi != null) amsi.Dispose(); }
            Report(report, I18n.T("완료"), CheckedCount, files.Count, "");
            return results;
        }

        void Count(FileCheckResult r)
        {
            CheckedCount++;
            if (r.Verdict == Verdict.Danger) DangerCount++;
            else if (r.Verdict == Verdict.Caution) CautionCount++;
            else SafeCount++;
        }

        void Report(Action<ScanProgress> report, string phase, int done, int total, string current)
        {
            if (report == null) return;
            ScanProgress p = new ScanProgress();
            p.Phase = phase; p.Done = done; p.Total = total; p.Current = current;
            p.Danger = DangerCount; p.Caution = CautionCount;
            report(p);
        }

        /// <summary>
        /// 파일 하나를 바로 점검합니다(실시간 감시, 자동 실행 항목, 실행 중인 프로세스용).
        /// 같은 파일(경로·크기·수정 시각이 같음)은 앞서 점검한 결과를 다시 씁니다.
        /// withAv가 true면 쓸 수 있는 백신 검사(Defender, AMSI)도 합니다.
        /// </summary>
        public FileCheckResult CheckSingle(string path, bool withAv)
        {
            long size = -1, ticks = 0;
            try
            {
                FileInfo fi = new FileInfo(path);
                size = fi.Length;
                ticks = fi.LastWriteTimeUtc.Ticks;
            }
            catch { }
            string key = (withAv ? "1|" : "0|") + path;
            lock (cache)
            {
                CacheEntry hit;
                if (size >= 0 && cache.TryGetValue(key, out hit) && hit.Size == size && hit.Ticks == ticks) return hit.Result;
            }
            List<RootScan> roots = new List<RootScan>();
            AmsiScanner amsi = null;
            FileCheckResult r;
            try
            {
                if (withAv)
                {
                    if (UseDefender && env.DefenderUsable) roots.Add(RunDefender(path, null));
                    if (UseAmsi && env.IsWindows && env.AmsiAvailable && env.AmsiCanary == null) env.EnsureAmsiTrust();
                    if (UseAmsi && env.AmsiUsable) amsi = new AmsiScanner();
                }
                r = CheckFile(path, amsi, roots);
            }
            finally { if (amsi != null) amsi.Dispose(); }
            if (size >= 0 && r.Error == null)
            {
                lock (cache)
                {
                    if (cache.Count > 20000) cache.Clear();
                    CacheEntry e = new CacheEntry();
                    e.Size = size; e.Ticks = ticks; e.Result = r;
                    cache[key] = e;
                }
            }
            return r;
        }

        RootScan RunDefender(string target, Func<bool> cancelled)
        {
            RootScan rs = new RootScan();
            rs.Root = target;
            DefenderRun run = Defender.Scan(env.DefenderPath, target, cancelled);
            if (run.Cancelled) { rs.Status = AvStatus.NotRun; rs.Detail = I18n.T("취소됨"); }
            else if (!run.Started) { rs.Status = AvStatus.Error; rs.Detail = I18n.T("실행 실패: ") + run.Error; }
            else if (run.ToolFailed)
            {
                rs.Status = AvStatus.Error;
                rs.Detail = I18n.T("검사 실패 ") + (run.FailureCode ?? "");
                string w = I18n.T("Microsoft Defender 명령줄 검사가 실패했습니다(") + (run.FailureCode ?? I18n.T("코드 없음")) + I18n.T("). Defender가 꺼져 있거나 다른 백신이 대신 동작 중일 수 있습니다. 환경 점검 탭을 확인하세요.");
                if (!Warnings.Contains(w)) Warnings.Add(w);
            }
            else if (run.Clean) rs.Status = AvStatus.Clean;
            else if (run.ThreatReported)
            {
                rs.Status = AvStatus.Detected;
                foreach (DefenderDetection d in run.Detections) rs.Threats[d.File] = d.Threat;
                if (rs.Threats.Count == 0)
                    Warnings.Add(I18n.T("Defender가 위협을 보고했지만 어느 파일인지 출력에서 확인하지 못했습니다. Windows 보안 앱의 보호 기록을 확인하세요: ") + target);
            }
            else
            {
                rs.Status = AvStatus.Error;
                rs.Detail = I18n.T("검사 실패(종료 코드 ") + run.ExitCode + ")";
                Warnings.Add(I18n.T("Defender 검사 실패(종료 코드 ") + run.ExitCode + "): " + target);
            }
            return rs;
        }

        FileCheckResult CheckFile(string path, AmsiScanner amsi, List<RootScan> roots)
        {
            FileCheckResult r = new FileCheckResult();
            r.Path = path;
            r.IsExecutableType = PathRules.IsExecutableType(path);
            r.DoubleExtension = PathRules.HasDoubleExtension(path);
            r.SuspiciousLocation = PathRules.IsUnderAny(path, suspiciousDirs);

            // 파일을 한 번만 읽어 해시와 내용 분석에 함께 씁니다.
            byte[] data = null;
            int len = 0;
            bool whole = false;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
                {
                    r.Size = fs.Length;
                    if (r.Size <= FullReadLimit)
                    {
                        data = new byte[(int)r.Size];
                        len = ReadFully(fs, data);
                        whole = len == data.Length;
                        using (SHA256 sha = SHA256.Create()) r.Sha256 = QuarantineStore.ToHex(sha.ComputeHash(data, 0, len));
                    }
                    else
                    {
                        data = new byte[HeadReadLimit];
                        len = ReadFully(fs, data);
                        fs.Position = 0;
                        using (SHA256 sha = SHA256.Create()) r.Sha256 = QuarantineStore.ToHex(sha.ComputeHash(fs));
                    }
                }
            }
            catch (Exception e) { r.Error = e.Message; data = null; len = 0; }

            if (PathRules.IsSignableType(path) && r.Error == null)
            {
                if (env.IsWindows)
                {
                    SignatureResult s = Authenticode.Check(path);
                    r.Signature = s.Status;
                    r.Signer = s.Signer;
                    r.SignatureDetail = s.Detail;
                    r.SignerTrusted = config.IsTrustedSigner(s.Signer);
                }
                else
                {
                    r.Signature = SignatureStatus.Error;
                    r.SignatureDetail = I18n.T("Windows에서만 확인 가능");
                }
            }

            // 자체 분석: 차단 해시, 인터넷 표시, 이름·내용 규칙.
            r.HashBlocked = config.IsBlockedHash(r.Sha256);
            int zone;
            string source;
            if (r.Error == null && Native.ReadZone(path, out zone, out source) && zone >= 3)
            {
                r.FromInternet = true;
                r.InternetSource = source;
            }
            bool sigValid = r.Signature == SignatureStatus.Valid || r.Signature == SignatureStatus.ValidCatalog;
            // 이 프로그램의 설정 폴더(규칙 파일 자체)는 규칙 검사에서 뺍니다.
            bool ownConfig = !string.IsNullOrEmpty(config.ConfigDir) && PathRules.IsUnder(path, config.ConfigDir);
            if (data != null && !ownConfig)
            {
                try
                {
                    r.Heuristics = Heuristics.AnalyzeContent(path, data, len, sigValid, config.DetectRules);
                    if (whole && PathRules.Extension(path) == ".zip")
                        using (MemoryStream ms = new MemoryStream(data, 0, len, false)) r.Heuristics.AddRange(Heuristics.InspectZip(ms));
                }
                catch (Exception e) { r.Heuristics = Heuristics.AnalyzeName(path); r.SignatureDetail = (r.SignatureDetail ?? "") + I18n.T(" 내용 분석 실패: ") + e.GetType().Name; }
            }
            else r.Heuristics = Heuristics.AnalyzeName(path);

            // Defender 결과: 이 파일을 포함하는 대상의 검사 결과를 적용합니다.
            r.Defender = !env.DefenderUsable ? AvStatus.Unavailable : AvStatus.NotRun;
            if (env.DefenderPath != null && !env.DefenderUsable) r.DefenderDetail = I18n.T("Defender 꺼져 있음");
            foreach (RootScan rs in roots)
            {
                if (!PathRules.IsUnder(path, rs.Root)) continue;
                if (rs.Status == AvStatus.Detected)
                {
                    string threat;
                    if (rs.Threats.TryGetValue(path, out threat)) { r.Defender = AvStatus.Detected; r.DefenderDetail = threat; }
                    else if (rs.Threats.Count > 0) r.Defender = AvStatus.Clean;
                    else { r.Defender = AvStatus.Error; r.DefenderDetail = I18n.T("위협 보고됨, 파일 특정 실패"); }
                }
                else { r.Defender = rs.Status; r.DefenderDetail = rs.Detail; }
                if (r.Defender == AvStatus.Detected) break;
            }

            if (amsi == null) { r.Amsi = AvStatus.Unavailable; r.AmsiDetail = env.AmsiCanary == false && env.AmsiAvailable ? I18n.T("탐지 시험 실패") : env.AmsiDetail; }
            else if (r.Error == null)
            {
                string detail;
                if (whole && data != null && len > 0 && len <= AmsiMaxBytes && len == data.Length) r.Amsi = amsi.ScanBuffer(data, path, out detail);
                else r.Amsi = amsi.ScanFile(path, AmsiMaxBytes, out detail);
                r.AmsiDetail = detail;
            }

            Scoring.Apply(r);
            return r;
        }

        static int ReadFully(Stream s, byte[] buf)
        {
            int off = 0;
            while (off < buf.Length)
            {
                int n = s.Read(buf, off, buf.Length - off);
                if (n <= 0) break;
                off += n;
            }
            return off;
        }

        /// <summary>격리해도 되는 파일인지. Windows 폴더의 파일과 Microsoft가 서명한 파일은 격리 대상에서 뺍니다.</summary>
        public static bool CanQuarantine(FileCheckResult r, out string why)
        {
            why = null;
            string win = Environment.GetEnvironmentVariable("WINDIR");
            if (!string.IsNullOrEmpty(win) && PathRules.IsUnder(r.Path, win)) { why = I18n.T("Windows 폴더의 파일은 격리하지 않습니다."); return false; }
            bool valid = r.Signature == SignatureStatus.Valid || r.Signature == SignatureStatus.ValidCatalog;
            if (valid && r.Signer != null && r.Signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase))
            {
                why = I18n.T("Microsoft가 서명한 파일은 격리하지 않습니다.");
                return false;
            }
            return true;
        }
    }
}
