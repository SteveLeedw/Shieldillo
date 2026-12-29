// 한 번에 점검: "빠른 검사"와 "정밀 검사"가 하는 일 전체를 순서대로 실행하고, 발견한 문제를 한 목록으로 모읍니다.
//   빠른 검사: PC 설정, 자동 실행 항목, 브라우저, 실행 중인 프로그램, 그리고 다운로드·바탕 화면·임시 폴더의 실행 파일.
//   정밀 검사: 빠른 검사 + 모든 고정 드라이브의 실행 파일·스크립트·바로 가기·ZIP.
// 점검은 읽기 전용입니다. 격리나 설정 변경은 사용자가 결과를 보고 따로 실행합니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.Engine
{
    public enum ScanMode { Quick = 0, Full = 1 }

    /// <summary>발견한 문제 하나(파일, 자동 실행 항목, PC 설정, 브라우저, 실행 중인 프로그램).</summary>
    public class ThreatItem
    {
        public string Category;
        public Verdict Verdict;          // Danger 또는 Caution
        public string Title;
        public string Detail;
        public string Advice;
        public FileCheckResult File;     // 격리할 수 있는 파일이 있을 때
        public AutorunEntry Autorun;
        public HardeningItem Setting;
        public ProcGroup Proc;
        public BrowserExtension Extension;
        public BrowserFinding Finding;
        public System.Collections.Generic.List<AttackTechnique> Techniques = new System.Collections.Generic.List<AttackTechnique>();
        /// <summary>검사를 다시 해도 같은 항목이면 같은 값(허용 목록·비교에 씀).</summary>
        public string Key;
        /// <summary>조치가 끝났는지. 끝난 항목은 위험·주의 개수와 점수에서 빠집니다.</summary>
        public bool Resolved;
        /// <summary>무엇을 했는지(예: "격리함", "자동 실행 끔").</summary>
        public string Resolution;
    }

    public class AuditResult
    {
        public ScanMode Mode;
        public DateTime Started = DateTime.Now, Finished;
        public bool Cancelled;
        public EnvironmentInfo Env;
        public List<FileCheckResult> Files = new List<FileCheckResult>();   // 위험·주의 판정만
        public int FilesChecked, FilesSafe;
        public List<string> Targets = new List<string>();
        public List<AutorunEntry> Autoruns = new List<AutorunEntry>();
        public int NewAutoruns;
        public bool BaselineCreated;
        public List<HardeningItem> Hardening = new List<HardeningItem>();
        public BrowserAudit Browser = new BrowserAudit();
        public PerfSnapshot Perf;
        public List<ThreatItem> Threats = new List<ThreatItem>();
        /// <summary>사용자가 허용 목록에 넣어 문제로 세지 않은 항목.</summary>
        public List<ThreatItem> Allowed = new List<ThreatItem>();
        public int Score = -1;
        public string Grade = "";
        public List<string> Notes = new List<string>();
        /// <summary>단계별 소요 시간(예: "PC 설정 0.9초").</summary>
        public List<string> Timings = new List<string>();

        public int DangerCount
        {
            get { int n = 0; foreach (ThreatItem t in Threats) if (!t.Resolved && t.Verdict == Verdict.Danger) n++; return n; }
        }

        public int CautionCount
        {
            get { int n = 0; foreach (ThreatItem t in Threats) if (!t.Resolved && t.Verdict == Verdict.Caution) n++; return n; }
        }

        /// <summary>조치해서 해결한 항목 수.</summary>
        public int ResolvedCount
        {
            get { int n = 0; foreach (ThreatItem t in Threats) if (t.Resolved) n++; return n; }
        }

        public string ModeText { get { return Mode == ScanMode.Full ? I18n.T("정밀 검사") : I18n.T("빠른 검사"); } }
    }

    public class Auditor
    {
        readonly AppConfig config;
        readonly EnvironmentInfo env;
        readonly string dataDir;
        readonly string quarantineDir;

        public Auditor(AppConfig config, EnvironmentInfo env, string dataDir, string quarantineDir)
        {
            this.config = config;
            this.env = env;
            this.dataDir = dataDir;
            this.quarantineDir = quarantineDir;
        }

        public string BaselinePath { get { return Path.Combine(dataDir, "autoruns-baseline.txt"); } }

        static void Say(Action<ScanProgress> report, string phase)
        {
            if (report == null) return;
            ScanProgress p = new ScanProgress();
            p.Phase = phase;
            report(p);
        }

        /// <summary>빠른 검사 대상: 실행 중인 프로그램의 파일 + 악성코드가 처음 자리 잡는 폴더들.</summary>
        public static List<string> QuickTargets()
        {
            List<string> t = new List<string>();
            string[] dirs = {
                Native.DownloadsFolder(),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
                Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar),
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                Environment.GetEnvironmentVariable("PUBLIC")
            };
            foreach (string d in dirs)
                if (!string.IsNullOrEmpty(d) && Directory.Exists(d) && !t.Contains(d)) t.Add(d);
            return t;
        }

        public static List<string> FullTargets()
        {
            List<string> t = new List<string>();
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                    if (d.DriveType == DriveType.Fixed && d.IsReady) t.Add(d.Name);
            }
            catch { }
            return t;
        }

        public AuditResult Run(ScanMode mode, Func<bool> cancelled, Action<ScanProgress> report)
        {
            AuditResult a = new AuditResult();
            a.Mode = mode;
            a.Env = env;
            Func<bool> stop = delegate { return cancelled != null && cancelled(); };

            Scanner scanner = new Scanner(config, env);
            scanner.Exclude(quarantineDir);
            scanner.ExecutablesOnly = true;
            scanner.KeepSafe = false;
            scanner.DefenderDirectoriesOnly = true;
            if (mode == ScanMode.Quick)
            {
                scanner.MaxDepth = 4;
                scanner.SkipDirNames.AddRange(new string[] { "node_modules", ".git", "__pycache__", ".venv", "venv", "site-packages" });
            }
            else
            {
                // Windows 구성 요소 저장소는 Windows만 쓸 수 있는 보호된 영역이고 파일이 수십만 개라 정밀 검사에서도 뺍니다.
                string win = Environment.GetEnvironmentVariable("WINDIR");
                if (!string.IsNullOrEmpty(win))
                {
                    scanner.Exclude(Path.Combine(win, "WinSxS"));
                    scanner.Exclude(Path.Combine(win, "servicing"));
                    a.Notes.Add(I18n.T("정밀 검사에서 Windows 구성 요소 저장소(WinSxS, servicing)는 제외했습니다."));
                }
            }

            DateTime mark = DateTime.Now;
            Action<string> lap = delegate(string name)
            {
                a.Timings.Add(name + " " + (DateTime.Now - mark).TotalSeconds.ToString("0.0") + I18n.T("초"));
                mark = DateTime.Now;
            };

            // 1) PC 설정
            Say(report, I18n.T("PC 설정(취약점) 점검 중"));
            List<string> names = null;
            try
            {
                names = new List<string>();
                foreach (InstalledProgram p in Inventory.ListPrograms(config)) names.Add(p.Name);
            }
            catch (Exception e) { names = null; a.Notes.Add(I18n.T("설치된 프로그램 목록을 읽지 못함: ") + e.GetType().Name); }
            try { a.Hardening = Hardening.Run(names, config.DetectRules); }
            catch (Exception e) { a.Notes.Add(I18n.T("PC 설정 점검 실패: ") + e.GetType().Name + " — " + e.Message); }
            lap(I18n.T("PC 설정"));
            if (stop()) return Finish(a, true);

            // 2) 자동 실행 항목
            Say(report, I18n.T("자동 실행 항목 점검 중"));
            try
            {
                List<string> errors = new List<string>();
                a.Autoruns = Autoruns.Collect(scanner, config, delegate(string s) { Say(report, s); }, stop, errors);
                a.Notes.AddRange(errors);
                if (!stop() && a.Autoruns.Count > 0)
                {
                    Dictionary<string, bool> baseline = AutorunRules.LoadBaseline(BaselinePath);
                    if (baseline == null)
                    {
                        AutorunRules.SaveBaseline(BaselinePath, a.Autoruns);
                        a.BaselineCreated = true;
                    }
                    else a.NewAutoruns = AutorunRules.MarkNew(a.Autoruns, baseline);
                }
            }
            catch (Exception e) { a.Notes.Add(I18n.T("자동 실행 항목 점검 실패: ") + e.GetType().Name + " — " + e.Message); }
            lap(I18n.T("자동 실행"));
            if (stop()) return Finish(a, true);

            // 3) 브라우저
            Say(report, I18n.T("브라우저 점검 중"));
            try
            {
                a.Browser = Browsers.Run(Platform.IsWindows && Hardening.IsDomainJoined());
                a.Notes.AddRange(a.Browser.Errors);
            }
            catch (Exception e) { a.Notes.Add(I18n.T("브라우저 점검 실패: ") + e.GetType().Name + " — " + e.Message); }
            lap(I18n.T("브라우저"));
            if (stop()) return Finish(a, true);

            // 4) 실행 중인 프로그램
            Say(report, I18n.T("실행 중인 프로그램 측정 중"));
            try
            {
                int startup = 0, third = 0;
                foreach (AutorunEntry e in a.Autoruns)
                {
                    if (!e.Enabled || (e.Kind != AutorunKind.RunKey && e.Kind != AutorunKind.StartupFolder)) continue;
                    startup++;
                    if (!e.MicrosoftSigned) third++;
                }
                a.Perf = Perf.Measure(1500, scanner, startup, third, stop);
                a.Notes.AddRange(a.Perf.Errors);
            }
            catch (Exception e) { a.Notes.Add(I18n.T("성능 측정 실패: ") + e.GetType().Name + " — " + e.Message); }
            lap(I18n.T("성능 측정"));
            if (stop()) return Finish(a, true);

            // 5) 파일
            List<string> targets = mode == ScanMode.Full ? FullTargets() : QuickTargets();
            try { foreach (string p in Perf.RunningImagePaths()) if (!PathRules.IsUnderAny(p, targets)) targets.Add(p); }
            catch { }
            a.Targets = targets;
            // 백신 검사 방법 고르기. AMSI가 실제로 탐지하는 PC에서는 고른 파일을 AMSI로 백신에 넘기는 것으로 충분하고 훨씬 빠릅니다.
            // Defender 명령줄 검사는 폴더 안의 모든 파일(동영상·설치 파일 포함)을 다시 훑어서 몇 분에서 몇 시간이 걸립니다.
            if (env.IsWindows && env.AmsiAvailable && env.AmsiCanary == null) env.EnsureAmsiTrust();
            if (env.DefenderUsable && env.AmsiUsable)
            {
                scanner.UseDefender = false;
                a.Notes.Add(I18n.T("백신 검사는 AMSI(이 PC의 백신에 파일 내용을 넘겨 검사)로 했습니다. 같은 폴더를 Defender 명령줄로 한 번 더 훑는 검사는 시간이 오래 걸려 생략했습니다."));
            }
            else if (mode == ScanMode.Full && env.DefenderUsable)
            {
                scanner.UseDefender = false;
                a.Notes.Add(I18n.T("정밀 검사에서는 Microsoft Defender 명령줄 검사를 생략했습니다(드라이브 전체는 Windows 보안의 '전체 검사'로 하는 편이 빠릅니다)."));
            }
            try
            {
                a.Files = scanner.Run(targets, stop, report, null);
                a.FilesChecked = scanner.CheckedCount;
                a.FilesSafe = scanner.SafeCount;
                a.Notes.AddRange(scanner.Warnings);
            }
            catch (Exception e) { a.Notes.Add(I18n.T("파일 검사 실패: ") + e.GetType().Name + " — " + e.Message); }
            lap(I18n.T("파일 검사"));
            return Finish(a, stop());
        }

        AuditResult Finish(AuditResult a, bool cancelled)
        {
            a.Cancelled = cancelled;
            a.Finished = DateTime.Now;
            a.Threats = BuildThreats(a);
            AllowList allow = null;
            try { allow = new AllowList(dataDir); }
            catch (Exception e) { a.Notes.Add(I18n.T("허용 목록을 읽지 못했습니다: ") + e.Message); }
            Remedy.ApplyAllowList(a, allow);
            if (a.Allowed.Count > 0) a.Notes.Add(I18n.T("허용 목록에 있어 문제로 세지 않은 항목이 ") + a.Allowed.Count + I18n.T("개 있습니다('허용 목록'에서 확인·취소)."));
            foreach (string stale in Remedy.FindStaleTestFolders())
                a.Notes.Add(I18n.T("이전 버전 자가 진단이 남긴 시험 파일 폴더가 있습니다: ") + stale + I18n.T(" — 이 안의 파일은 시험용이라 위험·주의로 잡힙니다. 프로그램을 시작할 때 묻는 창에서 지울 수 있습니다."));
            Remedy.Rescore(a);
            return a;
        }

        /// <summary>점검 결과에서 사용자가 봐야 할 문제만 뽑아 위험한 것부터 늘어놓습니다.</summary>
        /// <summary>
        /// 이미 올라온 항목(자동 실행·프로세스)과 같은 파일의 검사 결과를 합칩니다.
        /// 전에는 파일 쪽 결과를 그냥 버려서, 파일이 백신에 걸렸어도 항목은 '주의'로 남을 수 있었습니다.
        /// </summary>
        public static void MergeFile(ThreatItem item, FileCheckResult f)
        {
            if (item == null || f == null) return;
            if (f.Verdict > item.Verdict) item.Verdict = f.Verdict;
            foreach (string reason in f.Reasons)
            {
                if (string.IsNullOrEmpty(reason) || (item.Detail ?? "").IndexOf(reason, StringComparison.Ordinal) >= 0) continue;
                item.Detail = string.IsNullOrEmpty(item.Detail) ? reason : item.Detail + " / " + reason;
            }
            // 조치(격리)는 더 무겁게 판정된 쪽의 결과를 근거로 삼습니다.
            if (item.File == null || f.Score > item.File.Score) item.File = f;
            if (f.Verdict == Verdict.Danger && (f.Defender == AvStatus.Detected || f.Amsi == AvStatus.Detected || f.HashBlocked))
                item.Advice = I18n.T("이 파일을 실행하지 마세요. 백신 탐지 근거와, 이 파일을 실행하는 자동 실행 항목을 함께 확인하세요.");
        }

        public static List<ThreatItem> BuildThreats(AuditResult a)
        {
            List<ThreatItem> list = new List<ThreatItem>();
            // 같은 파일이 자동 실행·프로세스 항목으로 이미 올라와 있으면 한 줄로 합칩니다(파일 쪽 판정이 더 무거우면 올리고, 까닭도 덧붙임).
            Dictionary<string, ThreatItem> shown = new Dictionary<string, ThreatItem>(StringComparer.OrdinalIgnoreCase);

            foreach (AutorunEntry e in a.Autoruns)
            {
                if (e.Verdict == Verdict.Safe || !e.Enabled) continue;
                ThreatItem t = new ThreatItem();
                t.Category = I18n.T("자동 실행");
                t.Verdict = e.Verdict;
                t.Title = e.Name + " — " + e.KindText + (e.IsNew ? I18n.T(" (새 항목)") : "");
                t.Detail = I18n.T("위치: ") + e.Location + I18n.T(" · 명령: ") + e.Command + " · " + string.Join(" / ", e.Reasons.ToArray());
                t.Advice = I18n.T("모르는 항목이면 '자동 실행' 화면에서 끄거나, 대상 파일을 격리하세요.");
                t.Autorun = e;
                t.File = e.File;
                list.Add(t);
                if (e.File != null) shown[e.File.Path] = t;
            }
            if (a.Perf != null)
                foreach (ProcGroup g in a.Perf.Groups)
                {
                    if (g.Verdict == Verdict.Safe) continue;
                    ThreatItem t = new ThreatItem();
                    t.Category = I18n.T("실행 중인 프로그램");
                    t.Verdict = g.Verdict;
                    t.Title = g.Name + (g.Count > 1 ? " (" + g.Count + I18n.T("개)") : "");
                    t.Detail = (g.Path.Length > 0 ? g.Path + " · " : "") + g.Note + (g.File != null ? " · " + string.Join(" / ", g.File.Reasons.ToArray()) : "");
                    t.Advice = I18n.T("모르는 프로그램이면 '성능' 화면에서 끝낸 뒤 파일을 격리하세요.");
                    t.Proc = g;
                    t.File = g.File;
                    list.Add(t);
                    if (g.File != null) shown[g.File.Path] = t;
                }
            foreach (FileCheckResult f in a.Files)
            {
                if (f.Verdict == Verdict.Safe) continue;
                ThreatItem same;
                if (shown.TryGetValue(f.Path, out same)) { MergeFile(same, f); continue; }
                ThreatItem t = new ThreatItem();
                t.Category = I18n.T("파일");
                t.Verdict = f.Verdict;
                t.Title = f.Path;
                t.Detail = string.Join(" / ", f.Reasons.ToArray());
                t.Advice = f.Verdict == Verdict.Danger ? I18n.T("직접 받은 믿을 만한 파일이 아니라면 격리하세요.") : I18n.T("출처를 아는 파일인지 확인하세요. 모르는 파일이면 격리하세요.");
                t.File = f;
                list.Add(t);
            }
            foreach (HardeningItem h in a.Hardening)
            {
                if (h.Status != CheckStatus.Bad && h.Status != CheckStatus.Caution) continue;
                ThreatItem t = new ThreatItem();
                t.Category = I18n.T("PC 설정");
                t.Verdict = h.Status == CheckStatus.Bad ? Verdict.Danger : Verdict.Caution;
                t.Title = h.Title;
                t.Detail = h.Detail;
                t.Advice = h.Advice;
                t.Setting = h;
                list.Add(t);
            }
            foreach (BrowserExtension x in a.Browser.Extensions)
            {
                if (x.Verdict == Verdict.Safe) continue;
                ThreatItem t = new ThreatItem();
                t.Category = I18n.T("브라우저 확장");
                t.Verdict = x.Verdict;
                t.Title = x.Name + " — " + x.Browser + " " + x.Profile;
                t.Detail = "ID " + x.Id + " · " + string.Join(" / ", x.Reasons.ToArray());
                t.Advice = I18n.T("직접 설치한 확장이 아니라면 브라우저의 확장 관리 화면에서 제거하세요.");
                t.Extension = x;
                list.Add(t);
            }
            foreach (BrowserFinding f in a.Browser.Findings)
            {
                if (f.Status != CheckStatus.Bad && f.Status != CheckStatus.Caution) continue;
                ThreatItem t = new ThreatItem();
                t.Category = I18n.T("브라우저");
                t.Verdict = f.Status == CheckStatus.Bad ? Verdict.Danger : Verdict.Caution;
                t.Title = f.Title + " — " + f.Browser + (string.IsNullOrEmpty(f.Profile) ? "" : " " + f.Profile);
                t.Detail = f.Detail;
                t.Advice = f.Advice;
                t.Finding = f;
                list.Add(t);
            }
            list.Sort(delegate(ThreatItem x, ThreatItem y)
            {
                int c = ((int)y.Verdict).CompareTo((int)x.Verdict);
                return c != 0 ? c : string.CompareOrdinal(x.Category, y.Category);
            });
            foreach (ThreatItem t in list) TagAttack(t);
            return list;
        }

        /// <summary>발견한 문제 하나를 MITRE ATT&CK 기법에 연결합니다. 깔끔히 맞는 것만 붙입니다.</summary>
        static void TagAttack(ThreatItem t)
        {
            if (t.Autorun != null) Attack.ForAutorun(t.Autorun.Kind, t.Techniques);
            if (t.Setting != null) Attack.ForHardening(t.Setting.Id, t.Techniques);
            if (t.Extension != null) Attack.ForBrowserExtension(t.Techniques);
            if (t.Finding != null) Attack.ForBrowserFinding(t.Title, t.Techniques);
            if (t.File != null) Attack.ForFileDetail(t.Detail, t.Techniques);
        }

        /// <summary>한 항목의 기법들을 "T1547.001 레지스트리…; T1056.001 키로거" 형태로.</summary>
        public static string AttackLine(ThreatItem t)
        {
            if (t.Techniques.Count == 0) return "";
            string[] parts = new string[t.Techniques.Count];
            for (int i = 0; i < t.Techniques.Count; i++) parts[i] = t.Techniques[i].Id + " " + t.Techniques[i].Korean;
            return string.Join("; ", parts);
        }

        // ---------- 보고서 ----------

        public static string Summary(AuditResult a)
        {
            double sec = (a.Finished - a.Started).TotalSeconds;
            if (sec < 0) sec = 0;
            return a.ModeText + (a.Cancelled ? I18n.T(" 취소됨") : I18n.T(" 완료")) + I18n.T(" — 위험 ") + a.DangerCount + I18n.T(" · 주의 ") + a.CautionCount + (a.ResolvedCount > 0 ? I18n.T(" · 해결 ") + a.ResolvedCount : "")
                + I18n.T(" · 검사한 파일 ") + a.FilesChecked.ToString("N0") + I18n.T("개 · 자동 실행 ") + a.Autoruns.Count + I18n.T("개 · 설정 ") + a.Hardening.Count + I18n.T("개")
                + " · " + (sec >= 90 ? (sec / 60).ToString("0.0") + I18n.T("분") : sec.ToString("0") + I18n.T("초"))
                + (a.Cancelled ? I18n.T(" · 도중에 멈춰서 점수는 매기지 않았습니다") : a.Score >= 0 ? I18n.T(" · 종합 ") + a.Score + I18n.T("점(") + a.Grade + ")" : "");
        }

        public static string ToText(AuditResult a)
        {
            StringBuilder sb = new StringBuilder();
            Action<string> L = delegate(string s) { sb.Append(s).Append("\r\n"); };
            L(I18n.T("Shieldillo 보안 점검 결과 — ") + a.Started.ToString("yyyy-MM-dd HH:mm:ss"));
            L(Summary(a));
            if (a.Env != null) L(I18n.T("환경: ") + a.Env.Summary);
            if (a.Timings.Count > 0) L(I18n.T("단계별 소요 시간: ") + string.Join(", ", a.Timings.ToArray()));
            L("");
            L(I18n.T("== 발견한 문제 (") + a.Threats.Count + ") ==");
            if (a.Threats.Count == 0) L(I18n.T("없음"));
            foreach (ThreatItem t in a.Threats)
            {
                L("[" + (t.Resolved ? I18n.T("해결") : Labels.Of(t.Verdict)) + "] " + t.Category + " | " + t.Title);
                L("    " + t.Detail);
                if (t.Resolved) L(I18n.T("    한 조치: ") + t.Resolution + I18n.T(" (조치 전 판정: ") + Labels.Of(t.Verdict) + ")");
                else if (!string.IsNullOrEmpty(t.Advice)) L(I18n.T("    조치: ") + t.Advice);
                if (!t.Resolved) L(I18n.T("    조치 방식: ") + Remedy.RowLabel(t));
                if (t.Setting != null && !string.IsNullOrEmpty(t.Setting.Plain)) L(I18n.T("    쉬운 말 풀이:") + "\r\n      " + t.Setting.Plain.Replace("\r\n", "\r\n      "));
                if (t.Techniques.Count > 0) L("    ATT&CK: " + AttackLine(t));
            }
            L("");
            if (a.Allowed.Count > 0)
            {
                L(I18n.T("== 허용한 항목 (") + a.Allowed.Count + I18n.T(") — 문제로 세지 않음 =="));
                foreach (ThreatItem t in a.Allowed) L("  " + t.Category + " | " + t.Title);
                L("");
            }
            L(I18n.T("== PC 설정 (") + a.Hardening.Count + ") ==");
            foreach (HardeningItem h in a.Hardening)
                L("[" + HardeningItem.StatusText(h.Status) + "] " + h.Area + " | " + h.Title + " — " + h.Detail);
            L("");
            int on = 0, risky = 0;
            foreach (AutorunEntry e in a.Autoruns) { if (e.Enabled) on++; if (e.Verdict != Verdict.Safe) risky++; }
            L(I18n.T("== 자동 실행 항목 (") + a.Autoruns.Count + I18n.T("개, 사용 중 ") + on + I18n.T(", 위험·주의 ") + risky + (a.BaselineCreated ? I18n.T(", 기준 목록을 새로 저장함") : I18n.T(", 새 항목 ") + a.NewAutoruns) + ") ==");
            Dictionary<AutorunKind, int> kinds = new Dictionary<AutorunKind, int>();
            foreach (AutorunEntry e in a.Autoruns) { int n; kinds[e.Kind] = (kinds.TryGetValue(e.Kind, out n) ? n : 0) + 1; }
            foreach (KeyValuePair<AutorunKind, int> kv in kinds)
            {
                AutorunEntry sample = new AutorunEntry();
                sample.Kind = kv.Key;
                L("  " + sample.KindText + ": " + kv.Value + I18n.T("개"));
            }
            foreach (AutorunEntry e in a.Autoruns)
            {
                bool interesting = e.Verdict != Verdict.Safe || e.IsNew || e.Kind == AutorunKind.RunKey || e.Kind == AutorunKind.StartupFolder || e.Kind == AutorunKind.SystemHook
                    || (e.Kind == AutorunKind.ScheduledTask && !e.MicrosoftSigned);
                if (!interesting) continue;
                L("[" + Labels.Of(e.Verdict) + " " + e.Score + "]" + (e.IsNew ? I18n.T("[새 항목]") : "") + (e.Enabled ? "" : I18n.T("[꺼짐]")) + " " + e.KindText + " | " + e.Location + " | " + e.Name);
                L(I18n.T("    명령: ") + e.Command);
                L(I18n.T("    대상: ") + (string.IsNullOrEmpty(e.TargetPath) ? I18n.T("(특정 불가)") : e.TargetPath) + (e.TargetMissing ? I18n.T(" (없음)") : "") + (e.File != null ? I18n.T(" · 서명 ") + Labels.Of(e.File.Signature) + (e.File.Signer == null ? "" : " " + e.File.Signer) : ""));
                if (e.Reasons.Count > 0) L(I18n.T("    근거: ") + string.Join(" / ", e.Reasons.ToArray()));
            }
            L("");
            L(I18n.T("== 브라우저 =="));
            foreach (string p in a.Browser.Profiles) L("  " + p);
            L(I18n.T("확장 ") + a.Browser.Extensions.Count + I18n.T("개"));
            foreach (BrowserExtension x in a.Browser.Extensions)
                L("[" + Labels.Of(x.Verdict) + " " + x.Score + "] " + x.Browser + " " + x.Profile + " | " + x.Name + " " + x.Version + " | " + (x.Enabled == null ? I18n.T("사용 여부 확인 불가") : x.Enabled == true ? I18n.T("사용 중") : I18n.T("꺼짐"))
                    + " | " + ExtensionRisk.LocationText(x.Location) + I18n.T(" | 권한 ") + x.PermissionLevel + (x.Reasons.Count > 0 ? " | " + string.Join(" / ", x.Reasons.ToArray()) : ""));
            foreach (BrowserFinding f in a.Browser.Findings)
                L("[" + HardeningItem.StatusText(f.Status) + "] " + f.Browser + " " + f.Profile + " | " + f.Title + " — " + f.Detail);
            L("");
            if (a.Perf != null)
            {
                SystemPerf s = a.Perf.System;
                L(I18n.T("== 성능 =="));
                L("CPU " + (s.CpuPercent < 0 ? I18n.T("확인 불가") : s.CpuPercent.ToString("0") + "%") + " (" + s.CpuName + I18n.T(", 논리 코어 ") + s.LogicalCores + I18n.T(") · 메모리 ")
                    + (s.MemTotal > 0 ? PerfRules.Size(s.MemUsed) + " / " + PerfRules.Size(s.MemTotal) : I18n.T("확인 불가"))
                    + " · GPU " + (s.GpuPercent < 0 ? I18n.T("확인 불가(") + s.GpuNote + ")" : s.GpuPercent.ToString("0") + "%") + (s.GpuName.Length > 0 ? " (" + s.GpuName + ")" : ""));
                L(I18n.T("측정 방법: ") + s.CpuSource + I18n.T(" · 프로세스 ") + s.ProcessCount + I18n.T("개 · 켠 지 ") + (s.UptimeHours < 0 ? I18n.T("확인 불가") : s.UptimeHours.ToString("0.0") + I18n.T("시간")));
                foreach (string d in s.Drives) L(I18n.T("드라이브 ") + d);
                L(I18n.T("부담이 큰 프로그램:"));
                int shown = 0;
                foreach (ProcGroup g in a.Perf.Groups)
                {
                    if (shown++ >= 15) break;
                    L("  " + g.Name + " ×" + g.Count + " | CPU " + (g.CpuKnown ? g.CpuPercent.ToString("0.0") + "%" : "-") + I18n.T(" | 메모리 ") + PerfRules.Size(g.MemBytes)
                        + " | GPU " + (g.GpuKnown ? g.GpuPercent.ToString("0") + "%" : "-")
                        + " | " + (g.File == null ? (g.Path.Length == 0 ? I18n.T("경로 확인 불가(보호된 프로세스)") : I18n.T("서명 확인 안 함")) : I18n.T("서명 ") + Labels.Of(g.File.Signature) + (g.File.Signer == null ? "" : " " + g.File.Signer))
                        + (g.Note.Length > 0 ? " | " + g.Note : "") + (g.Path.Length > 0 ? " | " + g.Path : ""));
                }
                L(I18n.T("권장:"));
                foreach (string r in a.Perf.Recommendations) L("  · " + r);
                L("");
            }
            L(I18n.T("== 파일 검사 =="));
            L(I18n.T("대상 ") + a.Targets.Count + I18n.T("곳, 검사한 파일 ") + a.FilesChecked.ToString("N0") + I18n.T("개 (안전 ") + a.FilesSafe.ToString("N0") + I18n.T(", 위험·주의 ") + a.Files.Count + ")");
            int listed = 0;
            foreach (string t in a.Targets) { if (listed++ >= 12) { L(I18n.T("  … 외 ") + (a.Targets.Count - 12) + I18n.T("곳")); break; } L("  " + t); }
            foreach (FileCheckResult f in a.Files)
                L("[" + f.VerdictText + " " + f.Score + "] " + f.Path + " — " + string.Join(" / ", f.Reasons.ToArray()));
            if (a.Notes.Count > 0)
            {
                L("");
                L(I18n.T("== 알림(읽지 못한 영역 등) =="));
                foreach (string n in a.Notes) L("  · " + n);
            }
            L("");
            L(Attack.Attribution);
            return sb.ToString();
        }

        public static string ToHtml(AuditResult a)
        {
            StringBuilder sb = new StringBuilder();
            Func<string, string> H = Reports.Html;
            sb.Append(I18n.T("<!DOCTYPE html><html lang=\"ko\"><head><meta charset=\"utf-8\"><title>Shieldillo 보안 점검 결과</title><style>"))
              .Append("body{font-family:'Malgun Gothic',sans-serif;margin:24px;color:#101C30}h1{font-size:20px;color:#071C3C;border-bottom:3px solid #F2B626;padding-bottom:8px}h2{font-size:16px;margin-top:28px}")
              .Append("table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top}")
              .Append("th{background:#071C3C;color:#fff}.d{background:#fde0e0}.c{background:#fff4d6}.s{color:#555}.note{color:#555;font-size:12px}</style></head><body>");
            sb.Append(I18n.T("<h1>Shieldillo 보안 점검 결과 — ")).Append(H(a.Started.ToString("yyyy-MM-dd HH:mm"))).Append("</h1>");
            sb.Append("<p>").Append(H(Summary(a))).Append("</p>");
            if (a.Env != null) sb.Append("<p class=\"note\">").Append(H(a.Env.Summary)).Append("</p>");
            sb.Append(I18n.T("<h2>발견한 문제 (")).Append(a.Threats.Count).Append(")</h2>");
            if (a.Threats.Count == 0) sb.Append(I18n.T("<p>발견한 문제가 없습니다.</p>"));
            else
            {
                sb.Append(I18n.T("<table><tr><th>판정</th><th>구분</th><th>항목</th><th>내용</th><th>조치</th><th>ATT&amp;CK</th></tr>"));
                foreach (ThreatItem t in a.Threats)
                    sb.Append("<tr class=\"").Append(t.Resolved ? "" : t.Verdict == Verdict.Danger ? "d" : "c").Append("\"><td>").Append(H(t.Resolved ? I18n.T("해결") : Labels.Of(t.Verdict))).Append("</td><td>").Append(H(t.Category))
                      .Append("</td><td>").Append(H(t.Title)).Append("</td><td>").Append(H(t.Detail)).Append("</td><td>").Append(H(t.Resolved ? I18n.T("한 조치: ") + t.Resolution : t.Advice ?? "")).Append("</td><td>").Append(H(AttackLine(t))).Append("</td></tr>");
                sb.Append("</table>");
            }
            sb.Append(I18n.T("<h2>PC 설정</h2><table><tr><th>상태</th><th>영역</th><th>항목</th><th>이 PC의 값</th><th>권장 조치</th></tr>"));
            foreach (HardeningItem h in a.Hardening)
                sb.Append("<tr class=\"").Append(h.Status == CheckStatus.Bad ? "d" : h.Status == CheckStatus.Caution ? "c" : "").Append("\"><td>").Append(H(HardeningItem.StatusText(h.Status))).Append("</td><td>").Append(H(h.Area))
                  .Append("</td><td>").Append(H(h.Title)).Append("</td><td>").Append(H(h.Detail)).Append("</td><td>").Append(H(h.Advice ?? "")).Append("</td></tr>");
            sb.Append("</table>");
            if (a.Perf != null)
            {
                sb.Append(I18n.T("<h2>성능</h2><ul>"));
                foreach (string r in a.Perf.Recommendations) sb.Append("<li>").Append(H(r)).Append("</li>");
                sb.Append("</ul>");
            }
            if (a.Notes.Count > 0)
            {
                sb.Append(I18n.T("<h2>알림</h2><ul class=\"note\">"));
                foreach (string n in a.Notes) sb.Append("<li>").Append(H(n)).Append("</li>");
                sb.Append("</ul>");
            }
            sb.Append(I18n.T("<p class=\"note\">이 보고서는 이 PC 안에서만 만들어졌고 어디로도 전송되지 않았습니다. 자체 분석은 악성코드가 흔히 쓰는 수법의 흔적을 찾는 방식이라, 백신의 진단을 대신하지 않습니다.</p><p class=\"note\">")).Append(H(Attack.Attribution)).Append("</p></body></html>");
            return sb.ToString();
        }
    }
}
