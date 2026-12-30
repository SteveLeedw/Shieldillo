// 자가 진단: 핵심 로직 단위 시험 + 이 PC에서 Windows 연동이 실제로 동작하는지 확인.
// 결과는 "통과 / 실패 / 건너뜀"으로만 적습니다. 확인하지 못한 것은 건너뜀으로 남깁니다.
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
        readonly StringBuilder log = new StringBuilder();
        public int Passed, Failed, Skipped;

        public string Log { get { return log.ToString(); } }

        void Line(string s) { log.Append(s).Append("\r\n"); }

        void Check(string name, bool ok, string detail)
        {
            if (ok) Passed++; else Failed++;
            Line((ok ? "[통과] " : "[실패] ") + name + (string.IsNullOrEmpty(detail) ? "" : " — " + detail));
        }

        void Skip(string name, string why)
        {
            Skipped++;
            Line("[건너뜀] " + name + " — " + why);
        }

        void Guard(string name, Action body)
        {
            try { body(); }
            catch (Exception e) { Check(name, false, "예외: " + e.GetType().Name + ": " + e.Message); }
        }

        /// <summary>EICAR 표준 시험 문자열. 무해하지만 모든 백신이 탐지하도록 약속된 값입니다.
        /// 소스 파일이 백신에 걸리지 않도록 조각으로 나눠 두었다가 실행 중에만 합칩니다.</summary>
        public static string EicarString() { return TestSamples.Eicar(); }

        /// <summary>Defender가 실시간 보호 중인 PC에서도 AMSI 시험 문자열을 보낼지(EICAR 시험을 골랐을 때만).</summary>
        bool amsiCanaryAllowed;

        public string RunAll(bool eicarFileTest)
        {
            amsiCanaryAllowed = eicarFileTest;
            Line("Shieldillo " + Program.Version + " 자가 진단 — " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            Line("운영체제: " + Environment.OSVersion + (Environment.Is64BitProcess ? " (64비트 프로세스)" : " (32비트 프로세스)"));
            Line("");
            Line("== 1. 핵심 로직 ==");
            Guard("경로 규칙", TestPathRules);
            Guard("점수 판정", TestScoring);
            Guard("제거 명령 해석", TestUninstallParse);
            Guard("Defender 출력 해석", TestDefenderParse);
            Guard("설정 목록 해석", TestConfig);
            Guard("보고서", TestReports);
            Guard("격리·복원", TestQuarantine);
            Guard("서비스 경로 정리", TestImagePath);
            Line("");
            Line("== 1-2. 새 기능의 핵심 로직 (0.2.0) ==");
            RunNewLogicTests();
            Line("");
            Line("== 2. 이 PC의 Windows 연동 ==");
            if (!Platform.IsWindows)
            {
                Skip("Windows 연동 전체", "Windows가 아닌 환경에서 실행됨");
            }
            else
            {
                EnvironmentInfo env = EnvironmentInfo.Detect();
                Line("환경: " + env.Summary);
                if (env.DefenderPath != null) Line("MpCmdRun: " + env.DefenderPath);
                Line("Defender 서비스: " + env.DefenderService);
                foreach (string av in env.AvProducts) Line("등록된 백신: " + av);
                Guard("설치된 프로그램 목록", TestInventory);
                Guard("서명 확인", TestSignatures);
                Guard("AMSI", delegate { TestAmsi(env); });
                Guard("Defender 명령줄 검사", delegate { TestDefender(env, eicarFileTest); });
                Guard("전체 점검 흐름", delegate { TestScanFlow(env); });
                Line("");
                Line("== 2-2. 새 기능의 Windows 연동 (0.2.0) ==");
                RunNewWindowsTests(env);
            }
            Line("");
            Line("결과: 통과 " + Passed + " · 실패 " + Failed + " · 건너뜀 " + Skipped);
            return Log;
        }

        // ---------- 1. 핵심 로직 ----------

        void TestPathRules()
        {
            Check("확장자 인식", PathRules.Extension(@"C:\a\b\Setup.EXE") == ".exe" && PathRules.Extension(@"C:\a.b\noext") == "", null);
            Check("실행 파일 분류", PathRules.IsExecutableType(@"C:\x\a.dll") && PathRules.IsExecutableType("a.ps1") && !PathRules.IsExecutableType(@"C:\x\a.txt"), null);
            Check("서명 대상 분류", PathRules.IsSignableType("a.sys") && !PathRules.IsSignableType("a.bat"), null);
            Check("이중 확장자 탐지", PathRules.HasDoubleExtension(@"C:\Users\u\Downloads\견적서.pdf.exe") && !PathRules.HasDoubleExtension(@"C:\x\setup.v2.exe") && !PathRules.HasDoubleExtension(@"C:\x\a.pdf"), null);
            Check("폴더 포함 판단", PathRules.IsUnder(@"C:\Windows\System32\a.dll", @"c:\windows\") && !PathRules.IsUnder(@"C:\WindowsOld\a.dll", @"C:\Windows") && PathRules.IsUnder(@"C:/Temp/x/a.exe", @"C:\Temp"), null);
        }

        static FileCheckResult Sample(SignatureStatus sig, bool exe)
        {
            FileCheckResult r = new FileCheckResult();
            r.Path = @"C:\x\a.exe";
            r.IsExecutableType = exe;
            r.Signature = sig;
            r.Defender = AvStatus.Clean;
            r.Amsi = AvStatus.Clean;
            return r;
        }

        void TestScoring()
        {
            FileCheckResult r = Sample(SignatureStatus.Unsigned, true);
            Scoring.Apply(r);
            Check("서명 없음 하나만으로는 안전", r.Verdict == Verdict.Safe && r.Score == 15, "점수 " + r.Score);

            r = Sample(SignatureStatus.Unsigned, true);
            r.SuspiciousLocation = true;
            Scoring.Apply(r);
            Check("서명 없음 + 주의 위치 = 주의", r.Verdict == Verdict.Caution && r.Score == 35, "점수 " + r.Score);

            r = Sample(SignatureStatus.Tampered, true);
            Scoring.Apply(r);
            Check("서명 손상 하나만으로는 주의", r.Verdict == Verdict.Caution, "점수 " + r.Score);

            r = Sample(SignatureStatus.Tampered, true);
            r.SuspiciousLocation = true;
            Scoring.Apply(r);
            Check("서명 손상 + 주의 위치 = 위험", r.Verdict == Verdict.Danger, "점수 " + r.Score);

            r = Sample(SignatureStatus.Valid, true);
            r.Signer = "Microsoft Corporation"; r.SignerTrusted = true;
            r.Amsi = AvStatus.Detected;
            Scoring.Apply(r);
            Check("백신 탐지는 신뢰 서명이 있어도 위험", r.Verdict == Verdict.Danger, "점수 " + r.Score);

            r = Sample(SignatureStatus.Unsigned, true);
            r.Defender = AvStatus.Detected; r.DefenderDetail = "Test";
            Scoring.Apply(r);
            Check("백신 탐지 = 위험", r.Verdict == Verdict.Danger, "점수 " + r.Score);

            r = Sample(SignatureStatus.Valid, true);
            r.Signer = "Microsoft Corporation"; r.SignerTrusted = true;
            Scoring.Apply(r);
            Check("신뢰 서명 + 탐지 없음 = 안전", r.Verdict == Verdict.Safe && r.Score == 0, null);

            r = Sample(SignatureStatus.NotChecked, false);
            r.Defender = AvStatus.Unavailable; r.Amsi = AvStatus.Unavailable;
            Scoring.Apply(r);
            Check("백신을 못 쓰면 안전에 '백신 미검사' 표시", r.VerdictText.IndexOf("백신 미검사") >= 0 && !r.AvChecked, r.VerdictText);
        }

        void TestUninstallParse()
        {
            CommandSpec c = UninstallCommand.Parse("\"C:\\Program Files\\A B\\unins000.exe\" /SILENT");
            Check("따옴표 있는 경로", c != null && c.File == @"C:\Program Files\A B\unins000.exe" && c.Arguments == "/SILENT", null);
            c = UninstallCommand.Parse(@"C:\Program Files (x86)\A B\uninst.exe /S _?=C:\x");
            Check("따옴표 없는 경로", c != null && c.File == @"C:\Program Files (x86)\A B\uninst.exe" && c.Arguments == @"/S _?=C:\x", c == null ? null : c.File);
            c = UninstallCommand.Parse("MsiExec.exe /I{11111111-2222-3333-4444-555555555555}");
            Check("MSI 설치 명령을 제거 명령으로", c != null && c.File == "MsiExec.exe" && c.Arguments == "/X{11111111-2222-3333-4444-555555555555}", c == null ? null : c.Arguments);
            Check("빈 값", UninstallCommand.Parse("  ") == null && UninstallCommand.Parse(null) == null, null);
            Check("날짜 형식", RegistryDate.Format("20240315") == "2024-03-15" && RegistryDate.Format("3/15/2024") == "확인 불가" && RegistryDate.Format("") == "확인 불가", null);
        }

        void TestDefenderParse()
        {
            string output = "Scan starting...\r\nScan finished.\r\nScanning C:\\t found 2 threats.\r\n\r\n<===========================LIST OF DETECTED THREATS==========================>\r\n"
                + "----------------------------- Threat information ------------------------------\r\n"
                + "Threat                  : Virus:DOS/EICAR_Test_File\r\nResources               : 2 total\r\n"
                + "    file                : C:\\t\\a.com\r\n    file                : C:\\t\\b.zip->inner.com\r\n"
                + "-------------------------------------------------------------------------------\r\n";
            List<DefenderDetection> d = DefenderOutput.Parse(output);
            Check("탐지 목록 추출", d.Count == 2 && d[0].Threat == "Virus:DOS/EICAR_Test_File" && d[0].File == @"C:\t\a.com", "항목 " + d.Count);
            Check("압축 파일 안 항목은 바깥 파일로", d.Count == 2 && d[1].File == @"C:\t\b.zip", null);
            Check("탐지 없는 출력", DefenderOutput.Parse("Scan starting...\r\nScan finished.\r\nScanning C:\\t found no threats.\r\n").Count == 0, null);

            DefenderRun failed = new DefenderRun();
            failed.Started = true; failed.ExitCode = 2;
            failed.Output = "CmdTool: Failed with hr = 0x80004005. Check C:\\Temp\\MpCmdRun.log for more information\r\n";
            Check("검사 실패(종료 코드 2)를 위협 발견으로 오해하지 않음", failed.ToolFailed && !failed.ThreatReported && !failed.Clean && failed.FailureCode == "0x80004005", failed.FailureCode);
            DefenderRun hit = new DefenderRun();
            hit.Started = true; hit.ExitCode = 2; hit.Output = output; hit.Detections = d;
            Check("탐지 목록이 있는 종료 코드 2는 위협 발견", hit.ThreatReported && !hit.ToolFailed, null);
            DefenderRun odd = new DefenderRun();
            odd.Started = true; odd.ExitCode = 2; odd.Output = "";
            Check("탐지 내용이 없는 종료 코드 2는 위협 발견으로 보지 않음", !odd.ThreatReported && !odd.Clean, null);
        }

        void TestConfig()
        {
            List<string> list = AppConfig.ParseList(new string[] { "# 주석", "", "  Microsoft Corporation  ", "nProtect" });
            Check("주석·빈 줄 제외", list.Count == 2 && list[0] == "Microsoft Corporation", null);
            AppConfig c = new AppConfig();
            c.TrustedSigners = list;
            c.SecurityKeywords = new List<string>(new string[] { "nprotect", "라온시큐어" });
            Check("신뢰 서명자 일치(대소문자 무시)", c.IsTrustedSigner("microsoft corporation") && !c.IsTrustedSigner("Microsoft") && !c.IsTrustedSigner(null), null);
            Check("보안 프로그램 분류", c.IsSecurityProgram("nProtect Online Security", "INCA") && c.IsSecurityProgram("TouchEn nxKey", "(주)라온시큐어") && !c.IsSecurityProgram("7-Zip", "Igor Pavlov"), null);
        }

        void TestReports()
        {
            FileCheckResult r = Sample(SignatureStatus.Unsigned, true);
            r.Path = "C:\\x\\a,\"b\".exe";
            r.Signer = "<script>";
            Scoring.Apply(r);
            List<FileCheckResult> list = new List<FileCheckResult>();
            list.Add(r);
            string csv = Reports.ToCsv(list);
            Check("CSV 쉼표·따옴표 처리", csv.IndexOf("\"C:\\x\\a,\"\"b\"\".exe\"") >= 0, null);
            Check("CSV 수식 실행 방지", Reports.CsvField("=cmd|' /C calc'!A0").StartsWith("'=") && Reports.CsvField("-1") == "'-1" && Reports.CsvField("-") == "-", null);
            string html = Reports.ToHtml(list, "환경", new DateTime(2026, 1, 2, 3, 4, 5));
            Check("HTML 태그 이스케이프", html.IndexOf("<script>") < 0 && html.IndexOf("&lt;script&gt;") >= 0, null);
        }

        void TestQuarantine()
        {
            string baseDir = Path.Combine(Path.GetTempPath(), "Shieldillo-selftest-" + Guid.NewGuid().ToString("N"));
            string work = Path.Combine(baseDir, "work");
            Directory.CreateDirectory(work);
            try
            {
                string file = Path.Combine(work, "sample.bin");
                byte[] data = new byte[200000];
                new Random(7).NextBytes(data);
                File.WriteAllBytes(file, data);
                string hash = QuarantineStore.Sha256Of(file);
                QuarantineStore store = new QuarantineStore(Path.Combine(baseDir, "q"));
                QuarantineItem it = store.Add(file, "자가 진단");
                Check("격리 후 원본이 사라짐", !File.Exists(file), null);
                string stored = Path.Combine(store.Directory, it.Id + ".quar");
                Check("보관본은 원본과 다른 내용(실행 불가 형태)", File.Exists(stored) && QuarantineStore.Sha256Of(stored) != hash, null);
                Check("격리 기록에 원래 경로·해시 저장", store.List().Count == 1 && store.List()[0].OriginalPath == Path.GetFullPath(file) && store.List()[0].Sha256 == hash, null);
                store.Restore(it.Id);
                Check("복원 후 내용이 원본과 동일", File.Exists(file) && QuarantineStore.Sha256Of(file) == hash, null);
                Check("복원 후 격리 기록·보관본 정리", store.List().Count == 0 && !File.Exists(stored), null);

                QuarantineItem it2 = store.Add(file, "자가 진단 2");
                File.WriteAllText(file, "다른 파일");
                bool refused = false;
                try { store.Restore(it2.Id); } catch (IOException) { refused = true; }
                Check("원래 자리에 다른 파일이 있으면 덮어쓰지 않음", refused && File.ReadAllText(file) == "다른 파일" && store.List().Count == 1, null);
            }
            finally
            {
                try { Remedy.DeleteFolder(baseDir); } catch { }
            }
        }

        void TestImagePath()
        {
            Check("\\SystemRoot\\ 경로", Inventory.NormalizeImagePath(@"\SystemRoot\System32\drivers\abc.sys", @"C:\Windows") == @"C:\Windows\System32\drivers\abc.sys", Inventory.NormalizeImagePath(@"\SystemRoot\System32\drivers\abc.sys", @"C:\Windows"));
            Check("\\??\\ 경로와 공백", Inventory.NormalizeImagePath(@"\??\C:\Program Files\A B\drv.sys", @"C:\Windows") == @"C:\Program Files\A B\drv.sys", null);
            Check("따옴표와 인수", Inventory.NormalizeImagePath("\"C:\\Program Files\\A B\\svc.exe\" -k run", @"C:\Windows") == @"C:\Program Files\A B\svc.exe", null);
            Check("상대 경로", Inventory.NormalizeImagePath(@"system32\drivers\x.sys", @"C:\Windows") == @"C:\Windows\system32\drivers\x.sys", null);
        }

        // ---------- 2. Windows 연동 ----------

        void TestInventory()
        {
            AppConfig cfg = new AppConfig();
            cfg.SecurityKeywords = AppConfig.ParseList(new string[] { "nProtect", "TouchEn", "AhnLab", "Veraport" });
            List<InstalledProgram> list = Inventory.ListPrograms(cfg);
            int withLoc = 0, sec = 0, svc = 0;
            foreach (InstalledProgram p in list)
            {
                if (!string.IsNullOrEmpty(p.InstallLocation)) withLoc++;
                if (p.IsSecurityProgram) sec++;
                svc += p.Services.Count;
            }
            Check("레지스트리에서 프로그램 목록 읽기", list.Count > 0, "프로그램 " + list.Count + "개, 설치 경로 있음 " + withLoc + "개, 보안 프로그램 분류 " + sec + "개, 연결된 서비스·드라이버 " + svc + "개");
            Check("서비스 목록 읽기", Inventory.ListServices().Count > 0, "항목 " + Inventory.ListServices().Count + "개");
        }

        void TestSignatures()
        {
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string notepad = Path.Combine(sys, "notepad.exe");
            if (File.Exists(notepad))
            {
                SignatureResult s = Authenticode.Check(notepad);
                Check("notepad.exe 서명이 유효로 나옴", s.Status == SignatureStatus.Valid || s.Status == SignatureStatus.ValidCatalog,
                    Labels.Of(s.Status) + ", 서명자 " + (s.Signer ?? "확인 불가") + (s.Detail == null ? "" : ", " + s.Detail));
                Check("notepad.exe 서명자가 Microsoft", s.Signer != null && s.Signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase), s.Signer);
            }
            else Skip("notepad.exe 서명", "파일이 없음: " + notepad);

            string kernel = Path.Combine(sys, "kernel32.dll");
            if (File.Exists(kernel))
            {
                SignatureResult s = Authenticode.Check(kernel);
                Check("kernel32.dll 서명이 유효로 나옴", s.Status == SignatureStatus.Valid || s.Status == SignatureStatus.ValidCatalog, Labels.Of(s.Status) + ", 서명자 " + (s.Signer ?? "확인 불가"));
            }

            // 서명 없는 파일과, 서명 뒤 내용이 바뀐 파일.
            string dir = Path.Combine(Path.GetTempPath(), "Shieldillo-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string plain = Path.Combine(dir, "plain.exe");
                File.WriteAllBytes(plain, new byte[] { 0x4D, 0x5A, 0, 0, 0, 0, 0, 0 });
                SignatureResult u = Authenticode.Check(plain);
                Check("서명 없는 파일이 '없음'으로 나옴", u.Status == SignatureStatus.Unsigned, Labels.Of(u.Status) + (u.Detail == null ? "" : ", " + u.Detail));

                string signedSource = FindEmbeddedSignedFile();
                if (signedSource == null) Skip("서명 손상 탐지", "파일 자체에 서명이 들어 있는 시험용 파일을 찾지 못함");
                else
                {
                    string copy = Path.Combine(dir, "tampered.exe");
                    byte[] bytes = File.ReadAllBytes(signedSource);
                    int at = 0x200 + (bytes.Length - 0x200) / 3;   // 코드 영역 어딘가의 한 바이트를 바꿉니다
                    bytes[at] ^= 0xFF;
                    File.WriteAllBytes(copy, bytes);
                    SignatureResult t = Authenticode.Check(copy);
                    Check("서명 뒤 내용이 바뀐 파일이 '손상'으로 나옴", t.Status == SignatureStatus.Tampered,
                        Labels.Of(t.Status) + (t.Detail == null ? "" : ", " + t.Detail) + " (원본: " + signedSource + ")");
                }
            }
            finally { try { Remedy.DeleteFolder(dir); } catch { } }
        }

        /// <summary>파일 안에 서명이 들어 있는(카탈로그 서명이 아닌) Microsoft 파일 하나를 찾습니다.</summary>
        static string FindEmbeddedSignedFile()
        {
            List<string> candidates = new List<string>();
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string pf = Environment.GetEnvironmentVariable("ProgramFiles");
            string pf86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)");
            candidates.Add(Path.Combine(sys, "MRT.exe"));
            if (pf != null) candidates.Add(Path.Combine(pf, @"Windows Defender\MpCmdRun.exe"));
            if (pf86 != null) candidates.Add(Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"));
            if (pf != null) candidates.Add(Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe"));
            string mp = Defender.FindMpCmdRun();
            if (mp != null) candidates.Add(mp);
            foreach (string c in candidates)
            {
                try
                {
                    if (!File.Exists(c) || new FileInfo(c).Length > 50 * 1024 * 1024) continue;
                    if (Authenticode.Check(c).Status == SignatureStatus.Valid) return c;
                }
                catch { }
            }
            return null;
        }

        void TestAmsi(EnvironmentInfo env)
        {
            if (!env.AmsiAvailable) { Skip("AMSI 탐지 시험", "이 PC에서 AMSI를 쓸 수 없음 (" + env.AmsiDetail + ")"); return; }
            using (AmsiScanner a = new AmsiScanner())
            {
                string detail;
                AvStatus clean = a.ScanBuffer(Encoding.ASCII.GetBytes("hello, this is a harmless text"), "selftest-clean.txt", out detail);
                // 백신의 실시간 보호가 꺼진 PC(서버·가상 PC 등)에서는 AMSI가 검사 요청 자체를 받지 않고 오류를 돌려줍니다(예: 0x80070015 준비 안 됨).
                // 이 프로그램의 잘못이 아니라 이 PC의 상태이므로 실패가 아니라 건너뜀으로 적습니다. 실제 검사에서도 이 경우 AMSI 결과를 판정에 쓰지 않습니다.
                if (clean == AvStatus.Error)
                {
                    Skip("AMSI 탐지 시험", "이 PC의 AMSI가 검사 요청을 받지 않음(백신 실시간 보호가 꺼져 있을 때 나타남) — " + (detail ?? Labels.Of(clean)));
                    return;
                }
                Check("AMSI: 무해한 내용은 탐지 없음", clean == AvStatus.Clean, Labels.Of(clean) + (detail == null ? "" : ", " + detail));
                // Defender가 실시간 보호 중이면 시험 문자열을 보내는 것만으로 Windows 보안에 '위협 발견' 기록과 알림이 생깁니다.
                // 그래서 EICAR 시험을 고른 경우에만 보냅니다.
                if (env.DefenderRealtime && env.DefenderUsable && !amsiCanaryAllowed)
                {
                    Skip("AMSI: 시험 문자열 탐지", "Windows Defender가 실시간 보호 중이라 보내지 않음(보내면 Windows 보안이 '위협 발견'으로 기록하고 알림을 띄움). 'EICAR 시험'을 고르면 실행");
                    return;
                }
                string all;
                bool detected = a.CanaryDetected(out all);
                if (detected) Check("AMSI: 시험 문자열 탐지(메모리에서만 검사, 파일을 만들지 않음)", true, all);
                else if (!env.DefenderUsable)
                    Skip("AMSI: 시험 문자열 탐지", "Defender가 꺼져 있고, 이 PC의 백신은 AMSI로 시험 문자열을 탐지하지 않음 → 이 PC에서는 AMSI 결과를 판정에 쓰지 않음. " + all);
                else Check("AMSI: 시험 문자열 탐지(메모리에서만 검사, 파일을 만들지 않음)", false, all);
            }
        }

        void TestDefender(EnvironmentInfo env, bool eicarFileTest)
        {
            if (env.DefenderPath == null) { Skip("Defender 명령줄 검사", "MpCmdRun.exe를 찾지 못함"); return; }
            if (!env.DefenderUsable) { Skip("Defender 명령줄 검사", "이 PC는 Defender가 꺼져 있음(서비스 " + env.DefenderService + "). 다른 백신이 대신 동작 중"); return; }
            string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
            DefenderRun run = Defender.Scan(env.DefenderPath, notepad, null);
            if (!run.Started) { Check("Defender로 notepad.exe 검사", false, "실행 실패: " + run.Error); return; }
            if (run.ToolFailed || (run.ExitCode != 0 && !run.ThreatReported))
            {
                Skip("Defender로 notepad.exe 검사", "이 PC에서 Defender 명령줄 검사가 실패함(종료 코드 " + run.ExitCode + ", " + (run.FailureCode ?? "코드 없음") + "). 출력: " + OneLine(run.Output));
                Line("  MpCmdRun.log 끝부분: " + LogTail());
                return;
            }
            Check("Defender로 notepad.exe 검사: 위협 없음", run.Clean, "종료 코드 " + run.ExitCode + (run.Clean ? "" : ". 출력: " + OneLine(run.Output)));

            if (!eicarFileTest) { Skip("Defender: EICAR 시험 파일 탐지", "파일을 만드는 시험이라 선택했을 때만 실행(--selftest-eicar-file). Windows 보안 알림이 뜰 수 있음"); return; }
            string dir = Path.Combine(Path.GetTempPath(), "Shieldillo-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string f = Path.Combine(dir, "eicar-test.com");
                try { File.WriteAllText(f, EicarString(), Encoding.ASCII); }
                catch (Exception e) { Skip("Defender: EICAR 시험 파일 탐지", "실시간 보호가 파일 생성을 먼저 막음 (" + e.GetType().Name + ")"); return; }
                DefenderRun r2 = Defender.Scan(env.DefenderPath, dir, null);
                if (!File.Exists(f) && !r2.ThreatReported) { Skip("Defender: EICAR 시험 파일 탐지", "검사 전에 실시간 보호가 시험 파일을 먼저 치움(종료 코드 " + r2.ExitCode + ")"); return; }
                Check("Defender: EICAR 시험 파일을 위협으로 보고", r2.ThreatReported, "종료 코드 " + r2.ExitCode);
                bool listed = false;
                foreach (DefenderDetection d in r2.Detections) if (string.Equals(d.File, f, StringComparison.OrdinalIgnoreCase)) listed = true;
                Check("Defender 출력에서 탐지된 파일 경로 확인", listed, "탐지 항목 " + r2.Detections.Count + "개. 출력: " + OneLine(r2.Output));
            }
            finally { try { Remedy.DeleteFolder(dir); } catch { } }
        }

        void TestScanFlow(EnvironmentInfo env)
        {
            AppConfig cfg = new AppConfig();
            cfg.TrustedSigners = AppConfig.ParseList(new string[] { "Microsoft Corporation", "Microsoft Windows", "Microsoft Windows Publisher" });
            Scanner sc = new Scanner(cfg, env);
            string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
            List<FileCheckResult> rs = sc.Run(new string[] { notepad }, null, null, null);
            if (rs.Count != 1) { Check("notepad.exe 전체 점검", false, "결과 " + rs.Count + "개"); return; }
            FileCheckResult r = rs[0];
            Check("notepad.exe가 안전으로 판정", r.Verdict == Verdict.Safe, r.VerdictText + ", 점수 " + r.Score + " — " + string.Join(" / ", r.Reasons.ToArray()));
            Check("백신 검사를 못 한 경우 '백신 미검사'로 표시(검사한 척하지 않음)", r.AvChecked == (env.DefenderUsable || env.AmsiUsable), "Defender " + Labels.Of(r.Defender) + ", AMSI " + Labels.Of(r.Amsi));
            Check("notepad.exe의 SHA-256 계산", r.Sha256 != null && r.Sha256.Length == 64, r.Sha256);
            string why;
            Check("Windows 폴더 파일은 격리 대상에서 제외", !Scanner.CanQuarantine(r, out why), why);
            foreach (string w in sc.Warnings) Line("  알림: " + w);
        }

        /// <summary>진단용: %TEMP%\MpCmdRun.log 의 마지막 부분.</summary>
        static string LogTail()
        {
            try
            {
                string log = Path.Combine(Path.GetTempPath(), "MpCmdRun.log");
                if (!File.Exists(log)) return "로그 파일 없음";
                string text;
                using (FileStream fs = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (StreamReader r = new StreamReader(fs, Encoding.Unicode, true))
                    text = r.ReadToEnd();
                text = text.Replace("\r", " ").Replace("\n", " | ");
                return text.Length > 900 ? "…" + text.Substring(text.Length - 900) : text;
            }
            catch (Exception e) { return "읽기 실패: " + e.GetType().Name; }
        }

        static string OneLine(string s)
        {
            string t = (s ?? "").Replace("\r", " ").Replace("\n", " ").Trim();
            return t.Length > 300 ? t.Substring(0, 300) + "…" : t;
        }
    }
}
