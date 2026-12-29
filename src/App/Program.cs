// 시작점. 인수 없이 실행하면 화면이 뜨고, --selftest 로 실행하면 자가 진단 결과를 파일로 남기고 끝납니다.
// --audit quick|full 은 화면 없이 검사만 하고, --guard 는 실시간 감시를 켠 채 트레이로 시작합니다.
using System;
using System.IO;
using System.Text;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    static class Program
    {
        public const string AppName = "Shieldillo";
        /// <summary>개발용 미리 보기(Windows가 아닌 곳에서만): 목록에 보기용 행을 채웁니다.</summary>
        public static bool Demo;
        public const string Version = "0.19.2";

        public static string ExeDir
        {
            get { return AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
        }

        /// <summary>설정 파일 폴더: 실행 파일 옆의 config.</summary>
        public static string ConfigDir { get { return Path.Combine(ExeDir, "config"); } }

        /// <summary>프로그램 데이터 폴더(설정, 자동 실행 기준 목록, 격리함): 사용자별 로컬 데이터 아래.</summary>
        public static string DataDir
        {
            get { return DataDirOverride ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Shieldillo"); }
        }

        /// <summary>
        /// 시험용: "--data 폴더"로 실행하면 설정·기록·격리함을 그 폴더에 둡니다. 평소 쓰는 설정과 기록을 건드리지 않고 이것저것 해 볼 수 있습니다.
        /// </summary>
        public static string DataDirOverride;

        /// <summary>시험용: "--exit-after 초"로 실행하면 그 시간 뒤에 스스로 끝냅니다(트레이에 남지 않음).</summary>
        public static int ExitAfterSeconds;

        /// <summary>
        /// 이름이 바뀌기 전의 데이터 폴더(Svalinn, 그 전에는 SecurityCheck)가 있으면 새 이름으로 한 번 옮깁니다.
        /// 격리함, 허용 목록, 조치 내역, 자동 실행 기준 목록이 그대로 이어집니다.
        /// </summary>
        static void MigrateDataDir()
        {
            try
            {
                if (Directory.Exists(DataDir)) return;
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                foreach (string name in new string[] { "Svalinn", "SecurityCheck" })
                {
                    string old = Path.Combine(local, name);
                    if (!Directory.Exists(old)) continue;
                    try { Directory.Move(old, DataDir); }
                    catch { CopyTree(old, DataDir); }    // 옛 프로그램이 켜져 있어 옮길 수 없으면 복사
                    return;
                }
            }
            catch { }
        }

        static void CopyTree(string from, string to)
        {
            Directory.CreateDirectory(to);
            foreach (string f in Directory.GetFiles(from)) File.Copy(f, Path.Combine(to, Path.GetFileName(f)), false);
            foreach (string d in Directory.GetDirectories(from)) CopyTree(d, Path.Combine(to, Path.GetFileName(d)));
        }

        public static string QuarantineDir { get { return Path.Combine(DataDir, "Quarantine"); } }

        /// <summary>0이 아니면 그 배율인 것처럼 화면을 만듭니다(--scale 1.25).</summary>
        public static float ScaleSim;
        /// <summary>화면을 띄운 뒤 이 폴더를 바로 개인정보 검사합니다(--pii-folder). 폴더 고르기 창을 거치지 않고 화면의 검사 결과를 시험할 때 씁니다.</summary>
        public static string PiiFolder;
        /// <summary>프로그램을 시작한 시각(창이 뜰 때까지 걸린 시간을 재는 데 씀).</summary>
        public static readonly DateTime StartedAt = DateTime.Now;

        /// <summary>
        /// 예기치 않은 오류가 났을 때: PC 안에 기록하고(종류와 코드 자리만), 쓰는 사람에게는 알아들을 수 있는 말로 알립니다.
        /// 화면 쪽 오류는 프로그램을 끝내지 않고 계속 쓸 수 있게 합니다.
        /// </summary>
        static void InstallCrashHandlers()
        {
            CrashLog.Dir = DataDir;
            CrashLog.Version = Version;
            try { Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException); } catch (InvalidOperationException) { }
            Application.ThreadException += delegate(object s, System.Threading.ThreadExceptionEventArgs e)
            {
                CrashEntry c = CrashLog.Record(e.Exception, "ui");
                NoteCrash(c);
                try { MainForm.TellCrash(c, false); } catch (Exception) { }
            };
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e)
            {
                CrashEntry c = CrashLog.Record(e.ExceptionObject as Exception, "background");
                NoteCrash(c);
                if (e.IsTerminating) UsageLog.Flush();
                try { if (e.IsTerminating) MainForm.TellCrash(c, true); } catch (Exception) { }
            };
        }

        /// <summary>예기치 않은 오류를 사용 기록에도 한 줄 남깁니다(오류의 종류와 이 프로그램 코드의 자리만).</summary>
        static void NoteCrash(CrashEntry c)
        {
            try { if (c != null) UsageLog.Add(UsageLog.Crash, c.Type, "repeat=" + (c.Repeated ? 1 : 0) + ";at=" + (c.Site ?? "").Replace(';', ',').Replace('=', '-')); UsageLog.Flush(); }
            catch (Exception) { }
        }

        [STAThread]
        static int Main(string[] args)
        {
            for (int k = 0; k + 1 < args.Length; k++)
                if (args[k] == "--data")
                {
                    try { DataDirOverride = Path.GetFullPath(args[k + 1]); Directory.CreateDirectory(DataDirOverride); } catch { DataDirOverride = null; }
                }
            if (DataDirOverride == null) MigrateDataDir();
            try { Lang.Init(new Settings(Path.Combine(DataDir, "settings.txt")).Get("language", null)); } catch { }
            // 자가 진단은 한글 문구로 결과를 견주므로 언제나 한국어로 돌립니다.
            foreach (string arg in args) if (arg.StartsWith("--selftest", StringComparison.OrdinalIgnoreCase)) Lang.English = false;
            bool selftest = false, eicarFile = false, guard = false;
            string audit = null, piiScan = null, trackTest = null, trackSource = null, placeTest = null, expectPick = null, extra = null;
            bool sendTest = false, readAuditTest = false, inventoryTime = false, actionTest = false, uiCheck = false;
            int hold = 0, clipHold = 0, soak = 0;
            string outPath = null, csvPath = null, htmlPath = null;
            string applyFix = null, undoFix = null, fixData = null, fixResult = null;
            int tab = 0;
            System.Collections.Generic.List<string> scanTargets = new System.Collections.Generic.List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                if (a == "--demo") { Demo = true; continue; }
                if (a == "--fonttest" && i + 1 < args.Length) { FontTest.Run(args[++i]); return 0; }
                if (a == "--selftest") selftest = true;
                else if (a == "--selftest-eicar-file") { selftest = true; eicarFile = true; }
                else if (a == "--out" && i + 1 < args.Length) outPath = args[++i];
                else if (a == "--scan" && i + 1 < args.Length) scanTargets.Add(args[++i]);
                else if (a == "--csv" && i + 1 < args.Length) csvPath = args[++i];
                else if (a == "--html" && i + 1 < args.Length) htmlPath = args[++i];
                else if (a == "--tab" && i + 1 < args.Length) int.TryParse(args[++i], out tab);
                else if (a == "--audit" && i + 1 < args.Length) audit = args[++i].ToLowerInvariant();
                else if (a == "--guard") guard = true;
                else if (a == "--exit-after" && i + 1 < args.Length) int.TryParse(args[++i], out ExitAfterSeconds);
                else if (a == "--restore-point" && i + 1 < args.Length) return SecurityCheck.Windows.Platform.CreateRestorePointHere(args[++i]) ? 0 : 1;   // 관리자 권한으로 다시 띄워졌을 때: 복원 지점만 만들고 끝
                else if (a == "--pii-scan" && i + 1 < args.Length) piiScan = args[++i];
                else if (a == "--pii-folder" && i + 1 < args.Length) { try { PiiFolder = Path.GetFullPath(args[++i]); } catch { PiiFolder = null; } }
                else if (a == "--track-test" && i + 1 < args.Length) trackTest = args[++i];
                else if (a == "--source" && i + 1 < args.Length) trackSource = args[++i];
                else if (a == "--place-test" && i + 1 < args.Length) placeTest = args[++i];
                else if (a == "--send-test") sendTest = true;
                else if (a == "--action-test") actionTest = true;
                else if (a == "--ui-check") uiCheck = true;
                else if (a == "--shots" && i + 1 < args.Length) MainForm.UiShotDir = args[++i];
                else if (a == "--scale" && i + 1 < args.Length)
                {
                    // 화면 배율 흉내(화면 점검용): 시스템 설정을 바꾸지 않고 125%·150%일 때의 크기와 글자로 화면을 만들어 봅니다.
                    float sim;
                    if (float.TryParse(args[++i], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out sim) && sim >= 1f && sim <= 3f) ScaleSim = sim;
                }
                else if (a == "--soak-test" && i + 1 < args.Length) int.TryParse(args[++i], out soak);
                else if (a == "--read-audit-test") readAuditTest = true;
                else if (a == "--inventory-time") inventoryTime = true;
                else if (a == "--clip-hold" && i + 1 < args.Length) int.TryParse(args[++i], out clipHold);
                else if (a == "--hold" && i + 1 < args.Length) int.TryParse(args[++i], out hold);
                else if (a == "--extra" && i + 1 < args.Length) extra = args[++i];
                else if (a == "--expect-pick" && i + 1 < args.Length) expectPick = args[++i];
                else if (a == "--reputation-test" && i + 1 < args.Length) return ReputationProbe.Run(args[++i]);   // 평판 조회 통신 시험(공개 값 2개만 조회)
                else if (a == "--fix-drill" && i + 1 < args.Length) return FixDrillRun.Run(args[++i]);   // Windows Sandbox 안에서만 동작하는 조치 시험
                else if (a == "--apply-fix" && i + 1 < args.Length) applyFix = args[++i];
                else if (a == "--undo-fix" && i + 1 < args.Length) undoFix = args[++i];
                else if (a == "--data" && i + 1 < args.Length) fixData = args[++i];
                else if (a == "--fix-result" && i + 1 < args.Length) fixResult = args[++i];
            }

            if (piiScan != null) return PiiCli.Run(piiScan, outPath ?? Path.Combine(DataDir, "pii-scan.txt"));
            if (actionTest) return ActionCli.Run(outPath ?? Path.Combine(DataDir, "action-test.txt"));
            if (soak > 0) return SoakCli.Run(soak, outPath ?? Path.Combine(Environment.CurrentDirectory, "soak-test-result.txt"), trackSource);
            if (placeTest != null) return PlaceCli.Run(placeTest, trackSource ?? "", outPath ?? Path.Combine(DataDir, "place-test.txt"));
            if (expectPick != null) return SendCli.ExpectPick(expectPick, outPath ?? Path.Combine(DataDir, "expect-pick.txt"));
            if (clipHold > 0) return SendCli.ClipHold(clipHold, trackSource ?? "");
            if (readAuditTest) return ReadAuditCli.Run(trackSource ?? "", outPath ?? Path.Combine(DataDir, "read-audit-test.txt"), hold, extra);
            if (inventoryTime) return ReadAuditCli.InventoryTime(outPath ?? Path.Combine(DataDir, "inventory-time.txt"));
            if (sendTest) return SendCli.Run(trackSource ?? "", outPath ?? Path.Combine(DataDir, "send-test.txt"));
            if (trackTest != null) return TrackCli.Run(trackTest, trackSource ?? "", outPath ?? Path.Combine(DataDir, "track-test.txt"));

            // PC 설정 조치를 관리자 권한으로 실행하는 방식. 화면의 '조치' 버튼이 이 프로그램을 관리자 권한으로 한 번 더 띄울 때 씁니다.
            //   --apply-fix fw,uac,…  --data <데이터 폴더>  --fix-result <결과 파일>
            //   --undo-fix <기록 키>   --data <데이터 폴더>  --fix-result <결과 파일>
            // 고칠 수 있는 항목은 SettingFix에 정해진 것뿐이고, 그 밖의 이름은 거절합니다.
            if (applyFix != null || undoFix != null)
            {
                System.Collections.Generic.List<FixOutcome> results = new System.Collections.Generic.List<FixOutcome>();
                try
                {
                    string dir = string.IsNullOrEmpty(fixData) ? DataDir : fixData;
                    if (applyFix != null)
                    {
                        System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<string, string>> items = new System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<string, string>>();
                        foreach (string id in applyFix.Split(','))
                            if (id.Trim().Length > 0) items.Add(new System.Collections.Generic.KeyValuePair<string, string>(id.Trim(), SettingFixTitles.Of(id.Trim())));
                        results = FixRunner.ApplyHere(items, dir);
                    }
                    else results.Add(FixRunner.UndoHere(undoFix, dir));
                }
                catch (Exception e)
                {
                    FixOutcome o = new FixOutcome();
                    o.Id = applyFix ?? undoFix; o.Ok = false; o.Message = e.Message;
                    results.Add(o);
                }
                try { if (!string.IsNullOrEmpty(fixResult)) FixRunner.WriteResults(fixResult, results); } catch { return 3; }
                foreach (FixOutcome o in results) if (!o.Ok) return 1;
                return 0;
            }

            // 화면 없이 빠른 검사·정밀 검사를 하고 결과를 남기는 방식: --audit quick|full [--out 결과.txt] [--html 결과.html]
            // 종료 코드: 0 = 문제 없음, 1 = 주의 있음, 2 = 위험 있음, 3 = 실행 오류
            if (audit != null)
            {
                try
                {
                    SecurityCheck.Core.AppConfig cfg = SecurityCheck.Core.AppConfig.Load(ConfigDir);
                    SecurityCheck.Engine.EnvironmentInfo env = SecurityCheck.Engine.EnvironmentInfo.Detect();
                    SecurityCheck.Engine.Auditor au = new SecurityCheck.Engine.Auditor(cfg, env, DataDir, QuarantineDir);
                    SecurityCheck.Engine.AuditResult r = au.Run(audit == "full" ? SecurityCheck.Engine.ScanMode.Full : SecurityCheck.Engine.ScanMode.Quick, null, null);
                    if (outPath == null && htmlPath == null) outPath = Path.Combine(Environment.CurrentDirectory, "audit-result.txt");
                    if (outPath != null) File.WriteAllText(outPath, SecurityCheck.Engine.Auditor.ToText(r), new UTF8Encoding(true));
                    if (htmlPath != null) File.WriteAllText(htmlPath, SecurityCheck.Engine.Auditor.ToHtml(r), new UTF8Encoding(true));
                    return r.DangerCount > 0 ? 2 : r.CautionCount > 0 ? 1 : 0;
                }
                catch (Exception e)
                {
                    try { File.WriteAllText(outPath ?? Path.Combine(Environment.CurrentDirectory, "audit-error.txt"), I18n.T("점검 실패: ") + e, new UTF8Encoding(true)); } catch { }
                    return 3;
                }
            }

            // 화면 없이 점검만 하고 보고서를 남기는 방식: --scan <대상> [--scan <대상>…] --csv <파일> 또는 --html <파일>
            // 종료 코드: 0 = 위험·주의 없음, 1 = 주의 있음, 2 = 위험 있음, 3 = 실행 오류
            if (scanTargets.Count > 0)
            {
                try
                {
                    SecurityCheck.Core.AppConfig cfg = SecurityCheck.Core.AppConfig.Load(ConfigDir);
                    SecurityCheck.Engine.EnvironmentInfo env = SecurityCheck.Engine.EnvironmentInfo.Detect();
                    SecurityCheck.Engine.Scanner sc = new SecurityCheck.Engine.Scanner(cfg, env);
                    System.Collections.Generic.List<SecurityCheck.Core.FileCheckResult> rs = sc.Run(scanTargets, null, null, null);
                    string note = env.Summary + (sc.Warnings.Count > 0 ? I18n.T(" · 알림: ") + string.Join(" / ", sc.Warnings.ToArray()) : "");
                    if (csvPath != null) SecurityCheck.Core.Reports.SaveCsv(csvPath, rs);
                    if (htmlPath != null || csvPath == null)
                        SecurityCheck.Core.Reports.SaveHtml(htmlPath ?? Path.Combine(Environment.CurrentDirectory, "scan-report.html"), rs, note);
                    int worst = 0;
                    foreach (SecurityCheck.Core.FileCheckResult r in rs) if ((int)r.Verdict > worst) worst = (int)r.Verdict;
                    return worst;
                }
                catch (Exception e)
                {
                    try { File.WriteAllText(Path.Combine(Environment.CurrentDirectory, "scan-error.txt"), e.ToString(), new UTF8Encoding(true)); } catch { }
                    return 3;
                }
            }

            if (selftest)
            {
                SelfTest t = new SelfTest();
                string log;
                try { log = t.RunAll(eicarFile); }
                catch (Exception e) { log = t.Log + I18n.T("\r\n[실패] 자가 진단이 중단됨: ") + e; t.Failed++; }
                if (outPath == null) outPath = Path.Combine(Environment.CurrentDirectory, "selftest-result.txt");
                try { File.WriteAllText(outPath, log, new UTF8Encoding(true)); }
                catch (Exception e)
                {
                    MessageBox.Show(I18n.T("자가 진단 결과를 저장하지 못했습니다: ") + e.Message, AppName);
                    return 2;
                }
                return t.Failed > 0 ? 1 : 0;
            }

            InstallCrashHandlers();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (uiCheck) return MainForm.UiCheck(outPath ?? Path.Combine(Environment.CurrentDirectory, "ui-check-result.txt"));
            Application.Run(new MainForm(tab, guard));
            return 0;
        }
    }
}
