// 자가 진단: 사용 기록(이 PC에만 남기는, 화면·버튼 이름과 개수·시간의 기록)
using System;
using System.Text;
using System.Collections.Generic;
using System.IO;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.App
{
    partial class SelfTest
    {
        void TestUsageLog()
        {
            bool wasEnglish = I18n.English;
            string dir = NewTempDir();
            try
            {
                I18n.English = false;
                DateTime t0 = new DateTime(2026, 12, 28, 10, 0, 0);

                // 1. 이름: 프로그램에 들어 있는 글만 적음
                string quick = I18n.T("빠른 검사");
                string gone = I18n.T("파일이 지금은 없습니다(이미 지워졌거나 격리됨): ");
                Check("사용 기록: 화면에 보이는 글 가운데 번역 표에 있는 문구만 이름으로 적음 — 한글이든 영어든 같은 이름, 끝의 개수는 뗌, 표에 없는 글(파일 이름 등)은 적지 않음",
                    UsageLog.Name(quick) == quick && UsageLog.Name(I18n.En(quick)) == quick
                    && UsageLog.Name(string.Format(I18n.T("다시 읽어 보기 ({0})"), 12)) == I18n.T("다시 읽어 보기 ({0})")
                    && UsageLog.Name(I18n.T("다 확인하지 못한 문서") + " (3)") == I18n.T("다 확인하지 못한 문서")
                    && UsageLog.Name(gone + @"C:\Users\kim\Desktop\급여명세서.xlsx") == gone
                    && UsageLog.Name("급여명세서_김철수.xlsx") == null && UsageLog.Name(@"C:\Users\kim\Desktop") == null && UsageLog.Name("") == null
                    && UsageLog.Name("English") == "English" && UsageLog.Name("한국어") == "한국어",
                    UsageLog.Name(I18n.En(quick)) + " / " + UsageLog.Name(gone + @"C:\x.txt"));

                // 2. 마지막 거름: 경로·주소 모양은 통째로 가리고, 칸 나눔 글자와 줄바꿈은 바꿈
                string longText = new string('가', 200);
                Check("사용 기록: 경로·메일 주소·인터넷 주소 모양의 글은 적지 않고, 칸을 나누는 글자와 줄바꿈은 바꿔 적으며, 긴 글은 앞부분만 적음",
                    UsageLog.Clean(@"C:\Users\kim\a.txt") == UsageLog.Other && UsageLog.Clean("kim@example.com") == UsageLog.Other && UsageLog.Clean("https://example.com/x") == UsageLog.Other
                    && UsageLog.Clean("c:/users/kim") == UsageLog.Other && UsageLog.Clean("a|b\r\nc") == "a/b  c" && UsageLog.Clean("") == "-" && UsageLog.Clean(null) == "-"
                    && UsageLog.Clean(longText).Length == 81 && UsageLog.Clean("sec=12;risk=1") == "sec=12;risk=1",
                    UsageLog.Clean("a|b\r\nc") + " / " + UsageLog.Clean(longText).Length);

                // 3. 꺼 두면 아무것도 만들지 않음
                UsageLog.Begin(dir, false, t0, "ver=9.9.9");
                UsageLog.Add(UsageLog.Click, quick, null, t0);
                UsageLog.End(t0);
                bool noneWhenOff = !File.Exists(Path.Combine(dir, UsageLog.FileName)) && UsageLog.Read().Count == 0 && !UsageLog.On;

                // 4. 적고, 파일에 쓰고, 다시 읽기. 두 번째로 켜면 순번이 올라감
                UsageLog.Begin(dir, true, t0, "ver=9.9.9;scale=150;lang=ko;admin=0;test=1");
                int first = UsageLog.Session;
                UsageLog.Add(UsageLog.Ready, "-", "ms=1500", t0.AddSeconds(1));
                UsageLog.AddShown(UsageLog.Page, I18n.T("점검"), null);
                UsageLog.Add(UsageLog.Page, I18n.T("점검"), null, t0.AddSeconds(2));
                UsageLog.Add(UsageLog.Click, quick, null, t0.AddSeconds(5));
                UsageLog.AddShown(UsageLog.Click, string.Format(I18n.T("다시 읽어 보기 ({0})"), 2), null);
                UsageLog.Add(UsageLog.Scan, "quick", "sec=95;score=71;risk=1;caution=4;files=523;cancel=0", t0.AddSeconds(100));
                UsageLog.Add(UsageLog.Page, I18n.T("개인정보"), null, t0.AddSeconds(130));
                UsageLog.Add(UsageLog.Pii, "default", "sec=12;docs=1284;found=6;sensitive=2;partial=2;unread=2;big=1;cloud=1;cancel=0", t0.AddSeconds(150));
                UsageLog.Add(UsageLog.NotPii, ".txt", "n=1;sensitive=0", t0.AddSeconds(160));
                UsageLog.Add(UsageLog.WarnBox, gone + @"C:\Users\kim\Desktop\급여명세서.xlsx", null, t0.AddSeconds(170));     // 실수로 경로가 섞인 글을 그대로 넘긴 경우
                UsageLog.AddShown(UsageLog.WarnBox, gone + @"C:\Users\kim\Desktop\급여명세서.xlsx", null);
                UsageLog.Add(UsageLog.AskBox, UsageLog.Other, "yes=1", t0.AddSeconds(175));
                UsageLog.Add(UsageLog.Fix, "rdp", "ok=1;denied=0", t0.AddSeconds(180));
                UsageLog.Add(UsageLog.Fix, "fw", "ok=0;denied=1", t0.AddSeconds(181));
                UsageLog.Add(UsageLog.Remedy, "checked", "done=2;failed=1;manual=1;score=80", t0.AddSeconds(182));
                UsageLog.NoteMemory(60);
                UsageLog.NoteMemory(70);        // 조금 오른 것은 적지 않음
                UsageLog.NoteMemory(300);
                UsageLog.End(t0.AddSeconds(200));
                List<UsageEvent> one = UsageLog.Read();
                string raw = File.ReadAllText(Path.Combine(dir, UsageLog.FileName));
                UsageLog.Begin(dir, true, t0.AddHours(1), "ver=9.9.9");
                int second = UsageLog.Session;
                UsageLog.Add(UsageLog.Page, I18n.T("환경"), null, t0.AddHours(1).AddSeconds(3));
                UsageLog.End(t0.AddHours(1).AddSeconds(30));
                List<UsageEvent> two = UsageLog.Read();
                int mem = 0;
                foreach (UsageEvent e in one) if (e.Kind == UsageLog.Memory) mem++;
                UsageEvent scan = one.Find(delegate(UsageEvent e) { return e.Kind == UsageLog.Scan; });
                UsageEvent stop = one.Find(delegate(UsageEvent e) { return e.Kind == UsageLog.Stop; });
                Check("사용 기록: 꺼 두면 파일도 만들지 않음. 켜면 한 줄씩 적어 파일에 쓰고 다시 읽히며, 켤 때마다 순번이 오르고 끝날 때 켜 둔 시간과 메모리 최고치를 적음",
                    noneWhenOff && first == 1 && second == 2 && one.Count >= 17 && two.Count == one.Count + 3 && scan != null && scan.Num("sec", -1) == 95 && scan.Num("risk", -1) == 1 && scan.Num("none", -7) == -7
                    && stop != null && stop.Num("sec", -1) == 200 && stop.Num("peak", -1) == 300 && mem == 2 && raw.StartsWith("# Shieldillo " + UsageLog.Format),
                    "첫 " + first + " · 둘째 " + second + " · 줄 " + one.Count + "/" + two.Count + " · 메모리 줄 " + mem);
                Check("사용 기록: 경로가 섞인 글을 실수로 넘겨도 파일에는 경로·파일 이름이 남지 않음",
                    Feedback.Leak(raw, "kim", "급여명세서") == null && raw.Contains("warn|" + UsageLog.Other) && raw.Contains("warn|" + UsageLog.Clean(gone)),
                    Feedback.Leak(raw, "kim", "급여명세서") ?? I18n.T("없음"));

                // 5. 의견 글에 싣는 부분
                string report = UsageLog.Report(two, t0.AddHours(2));
                I18n.English = true;
                string reportEn = UsageLog.Report(two, t0.AddHours(2));
                I18n.English = false;
                Check("사용 기록: 의견 글에 싣는 요약 — 화면별 연 횟수와 머문 시간, 누른 버튼, 점검·개인정보 검사·조치의 횟수와 결과, 뜬 창, 메모리 최고치, 그리고 최근 기록 그대로",
                    report.Contains(I18n.T("점검") + " 2 · ") && report.Contains(quick + " 1") && report.Contains("rdp 1/0") && report.Contains("fw 0/1")
                    && report.Contains(string.Format(I18n.T("점검 {0}번(빠른 {1} · 정밀 {2}) · 중간에 멈춤 {3} · 오류 {4} · 한 번에 평균 {5}초"), 1, 1, 0, 0, 0, 95))
                    && report.Contains(string.Format(I18n.T("메모리 최고 {0}MB · 창이 뜰 때까지 {1}"), 300, string.Format(I18n.T("{0}초"), "1.5")))
                    && report.Contains("|scan|quick|sec=95;") && report.Contains(UsageLog.Format) && Feedback.Leak(report, "kim", "급여명세서") == null
                    && report.Contains("|click|" + I18n.T("다시 읽어 보기 ({0})").Replace(" ({0})", "") + "|") && !report.Contains("{0}"),
                    report.Length + "자");
                // 끝났다는 줄이 없는 실행(갑자기 꺼짐, 아직 켜져 있음)도 마지막 기록까지를 마지막 화면에 머문 시간으로 셈
                List<UsageEvent> open = new List<UsageEvent>();
                foreach (string line in new string[] {
                    "2026-12-01 10:00:00|5|start|-|ver=9.9.9", "2026-12-01 10:00:01|5|page|" + I18n.T("개인정보") + "|-", "2026-12-01 10:00:41|5|click|" + quick + "|-",
                    "2026-12-01 11:00:00|6|start|-|ver=9.9.9", "2026-12-01 11:00:02|6|page|" + I18n.T("환경") + "|-", "2026-12-01 11:00:32|6|click|" + quick + "|-" })
                    open.Add(UsageLog.Parse(line));
                string reportOpen = UsageLog.Report(open, t0);
                Check("사용 기록: 끝났다는 줄이 없는 실행도 마지막 기록까지를 마지막 화면에 머문 시간으로 셈(갑자기 꺼진 실행, 의견을 만드는 지금 실행)",
                    reportOpen.Contains(I18n.T("개인정보") + " 1 · " + string.Format(I18n.T("{0}초"), 40)) && reportOpen.Contains(I18n.T("환경") + " 1 · " + string.Format(I18n.T("{0}초"), 30)),
                    FirstLineWith(reportOpen, I18n.T("환경")));
                // 의견 페이지에 붙여 넣을 글: 한도를 넘으면 오래된 기록 줄부터 덜어 냄
                StringBuilder pasteText = new StringBuilder("Shieldillo feedback\r\n----- 1.\r\n\r\n----- usage\r\nsummary line\r\n\r\nLast records\r\n");
                for (int i = 0; i < 600; i++) pasteText.Append("12-28 15:42:41|1|click|").Append(quick).Append("|n=").Append(i).Append("\r\n");
                int cutLines;
                string fitted = Feedback.FitForPaste(pasteText.ToString(), 5000, out cutLines);
                int cutNone;
                string same = Feedback.FitForPaste("short\r\n12-28 15:42:41|1|page|x|-\r\n", 5000, out cutNone);
                Check("의견 페이지에 붙여 넣을 글: 한도를 넘으면 오래된 기록 줄부터 덜어 한도 안에 맞추고 뺀 줄 수를 적음. 요약과 가장 최근 기록은 남고, 짧은 글은 그대로",
                    fitted.Length <= 5000 && fitted.Length > 4000 && cutLines > 0 && fitted.Contains("summary line") && fitted.Contains("|n=599") && !fitted.Contains("|n=0\r\n")
                    && fitted.Contains(string.Format(I18n.T("(붙여 넣을 수 있는 길이에 맞추느라 오래된 기록 {0}줄을 뺐습니다. 전부 보내려면 [파일로 저장]으로 만든 파일을 보내 주세요.)"), cutLines))
                    && cutNone == 0 && same == "short\r\n12-28 15:42:41|1|page|x|-\r\n" && Feedback.FitForPaste(new string('x', 9000), 5000, out cutNone).Length <= 5000,
                    fitted.Length + "자 · 뺀 줄 " + cutLines);
                Check("사용 기록: 영어 화면에서는 요약과 이름이 영어로 나옴(쓰는 사람이 보내기 전에 읽을 수 있게). 한글이 남지 않음",
                    reportEn.Contains(I18n.En(quick) + " 1") && reportEn.Contains("|page|" + I18n.En(I18n.T("개인정보")) + "|") && FirstHangulLine(reportEn).Length == 0,
                    FirstHangulLine(reportEn));
                Check("사용 기록: 기록이 없으면 '없음' 한 줄", UsageLog.Report(new List<UsageEvent>(), t0).Trim() == I18n.T("사용 기록: 없음(기록을 꺼 두었거나 아직 쌓이지 않음)"), "");

                // 6. 의견 글 전체에 들어감 / 꺼 두면 꺼 둠으로 나옴
                FeedbackInfo f = new FeedbackInfo();
                f.Version = "9.9.9"; f.Usage = report;
                string text = Feedback.Build(f, t0);
                FeedbackInfo off = new FeedbackInfo();
                off.Version = "9.9.9";
                string textOff = Feedback.Build(off, t0);
                Check("사용 기록: 의견 글의 끝에 '사용 기록' 부분으로 실리고, 꺼 두었으면 '꺼 둠' 한 줄만 나옴",
                    text.Contains(Feedback.Mark + I18n.T("사용 기록 (프로그램이 채움 · 이 PC에만 있던 기록 · 화면과 버튼 이름, 개수, 시간만)")) && text.Contains("|scan|quick|") && text.IndexOf("|scan|quick|", StringComparison.Ordinal) > text.IndexOf(I18n.T("환경 (프로그램이 채움)"), StringComparison.Ordinal)
                    && textOff.Contains(I18n.T("사용 기록: 꺼 둠('환경' 화면의 '사용 기록 남기기')")) && !textOff.Contains("|page|"), "");

                // 7. 끄면 쌓인 기록도 지움
                UsageLog.Begin(dir, true, t0.AddHours(3), "ver=9.9.9");
                UsageLog.Add(UsageLog.Click, quick, null, t0.AddHours(3));
                UsageLog.Flush();
                bool had = File.Exists(Path.Combine(dir, UsageLog.FileName));
                UsageLog.SetEnabled(false, t0.AddHours(3), "ver=9.9.9");
                bool goneNow = !File.Exists(Path.Combine(dir, UsageLog.FileName)) && !UsageLog.On;
                UsageLog.Add(UsageLog.Click, quick, null, t0.AddHours(3));
                UsageLog.Flush();
                bool stillGone = !File.Exists(Path.Combine(dir, UsageLog.FileName));
                UsageLog.SetEnabled(true, t0.AddHours(4), "ver=9.9.9");
                UsageLog.Flush();
                Check("사용 기록: '사용 기록 남기기'를 끄면 그만 적고 쌓인 기록 파일도 지움. 다시 켜면 1번부터 새로 적음",
                    had && goneNow && stillGone && UsageLog.On && UsageLog.Session == 1 && UsageLog.Read().Count == 1, "순번 " + UsageLog.Session + " · 줄 " + UsageLog.Read().Count);

                // 8. 줄 수가 넘치면 오래된 것부터 버림
                UsageLog.Begin(dir, true, t0.AddHours(5), "ver=9.9.9");
                for (int i = 0; i < UsageLog.MaxLines + 300; i++) UsageLog.Add(UsageLog.Click, quick, "i=" + i, t0.AddHours(5).AddSeconds(i));
                UsageLog.Flush();
                List<UsageEvent> many = UsageLog.Read();
                Check("사용 기록: 줄이 " + UsageLog.MaxLines + "줄을 넘으면 오래된 것부터 버려 파일이 끝없이 커지지 않음(가장 새 줄은 남음)",
                    many.Count <= UsageLog.MaxLines && many.Count >= UsageLog.TrimTo && many[many.Count - 1].Num("i", -1) == UsageLog.MaxLines + 299, many.Count + "줄");

                // 9. 감시의 '알아 두기 시작/끝' 알림 문구를 알아봄(걸린 시간을 적는 데 씀)
                string startKey = UsageLog.Name(I18n.T("개인정보 파일 알아 두기 시작 — 처음에는 문서가 많으면 오래 걸릴 수 있습니다. 낮은 우선순위로 천천히 하고, 다음부터는 바뀐 파일만 봅니다."));
                string endKey = UsageLog.Name(I18n.T("개인정보 파일 알아 두기 끝 — 확인한 문서 ") + 17391 + I18n.T("개"));
                Check("사용 기록: 감시가 보내는 '알아 두기 시작'과 '알아 두기 끝' 알림을 문구로 알아봄(처음 훑는 데 걸린 시간을 적으려고)",
                    startKey != null && startKey.StartsWith(MainForm.InventoryStartHead, StringComparison.Ordinal) && endKey != null && endKey.StartsWith(MainForm.InventoryEndHead, StringComparison.Ordinal),
                    startKey + " / " + endKey);
                Check("사용 기록: 확장자는 글자·숫자로 된 짧은 것만 적음", MainForm.UsageExt(@"C:\a\b.XLSX") == ".xlsx" && MainForm.UsageExt(@"C:\a\b.김철수") == "-" && MainForm.UsageExt(@"C:\a\noext") == "-" && MainForm.UsageExt(null) == "-" && MainForm.UsageExt(@"C:\a\b.verylongext1") == "-", "");
            }
            finally
            {
                UsageLog.Begin(null, false, DateTime.Now, null);
                I18n.English = wasEnglish;
                Remedy.DeleteFolder(dir);
            }
        }

        static string FirstLineWith(string text, string what)
        {
            foreach (string line in text.Replace("\r", "").Split('\n')) if (line.Contains(what)) return line;
            return "";
        }

        static string FirstHangulLine(string s)
        {
            foreach (string line in s.Split('\n'))
                foreach (char c in line)
                    if (c >= 0xAC00 && c <= 0xD7A3) return line.Trim();
            return "";
        }
    }
}
