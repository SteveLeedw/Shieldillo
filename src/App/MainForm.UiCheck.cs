// 화면 점검: 한국어와 영어로 화면을 각각 만들어 보고, 글자가 잘리거나 번역이 빠진 곳을 찾아 적습니다.
//   Shieldillo.exe --ui-check --data <임시 폴더> [--out 결과.txt]
// 창을 화면 밖에 잠깐 만들었다 닫습니다. 검사·조치는 하지 않습니다.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.App
{
    public partial class MainForm
    {
        /// <summary>화면 점검 중에는 처음 실행 안내 같은 창을 띄우지 않습니다.</summary>
        internal static bool UiChecking;
        /// <summary>화면 점검 때 만든 화면을 그림 파일로도 남길 폴더(--shots). 지어낸 검사 결과가 든 첫 화면과 '하나씩 살펴보기' 창만 남깁니다.</summary>
        internal static string UiShotDir;

        /// <summary>화면 점검 중에는 화면 밖에 만드는 창이 쓰는 사람의 창에서 초점을 가져가지 않게 합니다.</summary>
        protected override bool ShowWithoutActivation { get { return UiChecking || base.ShowWithoutActivation; } }

        /// <summary>창을 그림 파일(PNG)로 남깁니다. 실패해도 점검은 이어 갑니다.</summary>
        static void Shot(Control c, string name)
        {
            if (string.IsNullOrEmpty(UiShotDir)) return;
            try
            {
                Directory.CreateDirectory(UiShotDir);
                using (Bitmap bmp = new Bitmap(Math.Max(1, c.Width), Math.Max(1, c.Height)))
                {
                    c.DrawToBitmap(bmp, new Rectangle(0, 0, bmp.Width, bmp.Height));
                    bmp.Save(Path.Combine(UiShotDir, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);
                }
            }
            catch { }
        }

        internal static int UiCheck(string outPath)
        {
            StringBuilder log = new StringBuilder();
            int problems = 0;
            UiChecking = true;
            bool was = Lang.English;
            try
            {
                log.Append("Shieldillo ").Append(Program.Version).Append(" 화면 점검 · ").Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")).Append("\r\n");
                log.Append("한국어·영어 화면을 기본 창 크기로 만들어, 잘린 글자·번역이 빠진 글자·버튼 줄이 너무 많은 화면을 찾습니다.\r\n");
                foreach (bool english in new bool[] { false, true })
                {
                    Lang.English = english;
                    List<string> issues = new List<string>();
                    string facts;
                    using (MainForm f = new MainForm(0, false))
                    {
                        f.StartPosition = FormStartPosition.Manual;
                        f.Location = new Point(-30000, -30000);
                        f.ShowInTaskbar = false;
                        f.Show();
                        Application.DoEvents();
                        // 지어낸 검사 결과를 채워, 결과가 있을 때의 첫 화면(개수가 붙은 버튼, 아래 한 줄 요약)과 '하나씩 살펴보기' 창도 봅니다.
                        AuditResult sample = f.DemoAudit();
                        f.ShowAudit(sample);
                        Application.DoEvents();
                        facts = f.CheckLayout(issues, english);
                        Application.DoEvents();
                        // 검사 결과가 있을 때 첫 화면의 점수 고리가 보여야 합니다(제목이 길면 고리를 빼던 것을 0.19.2에서 고침).
                        if (f.scoreRing == null || !f.scoreRing.Visible) issues.Add(I18n.T("점검: 점수 고리가 보이지 않음(제목이 고리 자리를 넘음)"));
                        else if (f.scoreLabel.Right > f.scoreRing.Left) issues.Add(I18n.T("점검: 제목이 점수 고리와 겹침"));
                        facts += "  " + (english ? "Overview headline" : "점검 제목") + ": " + f.scoreLabel.Text + "\r\n";
                        Shot(f, (english ? "en" : "ko") + "-home");
                        facts += f.CheckReview(sample, issues, english);
                        facts += f.CheckPiiIncomplete(issues, english);
                        facts += f.CheckFeedbackDialog(issues, english);
                        f.exiting = true;
                        f.Close();
                    }
                    Application.DoEvents();
                    log.Append("\r\n== ").Append(english ? "English" : "한국어").Append(" ==\r\n").Append(facts);
                    if (issues.Count == 0) log.Append("[통과] 문제를 찾지 못했습니다.\r\n");
                    foreach (string s in issues) { log.Append("[문제] ").Append(s).Append("\r\n"); problems++; }
                }
            }
            catch (Exception e) { log.Append("[실패] 화면 점검이 중단됨: ").Append(e).Append("\r\n"); problems++; }
            finally { Lang.English = was; UiChecking = false; }
            log.Append("\r\n결과: ").Append(problems == 0 ? "통과" : "문제 " + problems).Append("\r\n");
            try { File.WriteAllText(outPath, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return problems == 0 ? 0 : 1;
        }

        static bool HasHangul(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            foreach (char c in s) if (c >= 0xAC00 && c <= 0xD7A3) return true;
            return false;
        }

        /// <summary>화면마다 돌며 문제를 issues에 넣고, 화면별 치수 요약을 돌려줍니다.</summary>
        string CheckLayout(List<string> issues, bool english)
        {
            StringBuilder facts = new StringBuilder();
            facts.Append("창 ").Append(Width).Append("x").Append(Height).Append(" · 배율 ").Append((int)Math.Round(Dpi * 100)).Append("% · 글꼴 ").Append(Font.Name).Append(' ').Append(Font.SizeInPoints.ToString("0.#")).Append("pt\r\n");
            // 왼쪽 메뉴와 아래 줄
            foreach (Control c in Controls) if (!(c is TabControl)) WalkControl(c, english ? "sidebar" : "왼쪽 메뉴", issues, english, null);
            foreach (Control c in Controls) if (!(c is TabControl)) Overlaps(c, english ? "sidebar" : "왼쪽 메뉴", issues);
            for (int i = 0; i < tabs.TabPages.Count; i++)
            {
                tabs.SelectedIndex = i;
                Application.DoEvents();
                TabPage page = tabs.TabPages[i];
                string name = page.Text;
                int[] m = new int[3];   // [버튼 줄 높이 합, 목록 높이, 버튼 수]
                WalkControl(page, name, issues, english, m);
                CheckUsageNames(page, name, issues);
                if (UsageLog.Name(name) == null) issues.Add(name + ": 사용 기록에 화면 이름이 안 적힘");
                int rows = 0;
                foreach (Control c in page.Controls)
                {
                    FlowLayoutPanel bar = c as FlowLayoutPanel;
                    if (bar == null || !bar.Visible) continue;
                    // 버튼 줄이 몇 줄로 접혔는지: 세로로 겹치는 것끼리 한 줄로 셉니다(여백이 달라 Top이 조금씩 다름).
                    List<Control> items = new List<Control>();
                    foreach (Control b in bar.Controls) if (b.Visible && !(b is Label)) items.Add(b);
                    items.Sort(delegate(Control x, Control y) { return x.Top.CompareTo(y.Top); });
                    int count = 0, bottom = int.MinValue;
                    foreach (Control b in items)
                    {
                        if (b.Top + b.Height / 2 > bottom) { count++; bottom = b.Bottom; }
                        else if (b.Bottom > bottom) bottom = b.Bottom;
                    }
                    rows = Math.Max(rows, count);
                }
                facts.Append("  ").Append(name.PadRight(16)).Append(" 버튼 줄 ").Append(rows).Append("줄 · 버튼 영역 ").Append(m[0]).Append("px · 가장 큰 목록 ").Append(m[1]).Append("px (화면 ").Append(page.ClientSize.Height).Append("px)\r\n");
                if (rows >= 4) issues.Add(name + ": 버튼 줄이 " + rows + "줄로 접힘(기본 창 크기)");
                if (m[1] > 0 && m[1] < page.ClientSize.Height * 0.25) issues.Add(name + ": 목록이 화면의 25%도 안 됨(" + m[1] + "px / " + page.ClientSize.Height + "px)");
            }
            tabs.SelectedIndex = 0;
            return facts.ToString();
        }

        /// <summary>'하나씩 살펴보기' 창을 항목마다 화면 밖에 만들어, 버튼이 한 줄에 들어가는지와 번역이 빠진 글이 없는지 봅니다.</summary>
        string CheckReview(AuditResult a, List<string> issues, bool english)
        {
            int made = 0, total = 0;
            foreach (ThreatItem t in a.Threats) if (!t.Resolved) total++;
            foreach (ThreatItem t in a.Threats)
            {
                if (t.Resolved) continue;
                made++;
                string where = (english ? "Review: " : "살펴보기: ") + Remedy.RowLabel(t);
                using (Form d = BuildReview(t, made, total))
                {
                    d.StartPosition = FormStartPosition.Manual;
                    d.Location = new Point(-30000, -30000);
                    d.Show();
                    Application.DoEvents();
                    WalkControl(d, where, issues, english, null);
                    foreach (Control c in d.Controls)
                    {
                        TextBox box = c as TextBox;
                        if (box != null && english && HasHangul(box.Text)) issues.Add(where + ": 번역 안 됨(본문) — \"" + Short(FirstHangulLine(box.Text)) + "\"");
                        FlowLayoutPanel bar = c as FlowLayoutPanel;
                        if (bar == null) continue;
                        int top = int.MinValue; bool wrapped = false;
                        foreach (Control b in bar.Controls) { if (top == int.MinValue) top = b.Top; else if (b.Top > top + b.Height / 2) wrapped = true; }
                        if (wrapped) issues.Add(where + ": 버튼이 한 줄에 들어가지 않음");
                    }
                    Shot(d, (english ? "en" : "ko") + "-review-" + made);
                    d.Close();
                }
                Application.DoEvents();
            }
            return "  " + (english ? "Review dialog" : "살펴보기 창").PadRight(16) + " " + made + "개 항목의 창을 만들어 봄(자동·직접·확인만)\r\n";
        }

        /// <summary>지어낸 검사 결과로 '다 확인하지 못한 문서'가 있을 때의 개인정보 화면과 목록 창을 만들어 봅니다(경로도 지어낸 것).</summary>
        string CheckPiiIncomplete(List<string> issues, bool english)
        {
            string where = english ? "Personal data (not fully checked)" : "개인정보(다 확인하지 못한 문서)";
            int rowsNow = 0;
            PiiScanResult r = new PiiScanResult();
            r.Scanned = 1284; r.Seconds = 12.4;
            r.Unreadable = 2; r.Partial = 2; r.TooBig = 1; r.CloudOnly = 1;
            r.AddIncomplete(@"C:\Users\user\Documents\계약\임대차계약서.pdf", PiiIncomplete.Unreadable, "암호가 걸린 PDF라 읽지 못함");
            r.AddIncomplete(@"C:\Users\user\Documents\2019\보고서_최종.docx", PiiIncomplete.Unreadable, "손상됐거나 형식이 맞지 않는 문서");
            r.AddIncomplete(@"C:\Users\user\Documents\옛자료\명단.doc", PiiIncomplete.Partial, "옛 형식 문서라 글자 조각만 읽음");
            r.AddIncomplete(@"C:\Users\user\Downloads\자료모음.zip", PiiIncomplete.Partial, "압축 파일 안의 압축 파일은 풀지 않음");
            r.AddIncomplete(@"C:\Users\user\Documents\스캔\전체스캔본.pdf", PiiIncomplete.TooBig, "");
            r.AddIncomplete(@"C:\Users\user\OneDrive\문서\세금.xlsx", PiiIncomplete.Cloud, "");
            lastPii = r;
            ShowPii(r);
            for (int i = 0; i < tabs.TabPages.Count; i++) if (tabs.TabPages[i].Controls.Contains(piiList) || Holds(tabs.TabPages[i], piiIncomplete)) tabs.SelectedIndex = i;
            Application.DoEvents();
            TabPage page = tabs.SelectedTab;
            WalkControl(page, where, issues, english, null);
            {
                // 링크가 하나 더 보여도 버튼 줄이 4줄로 늘지 않는지 봅니다.
                int tops = 0, last = int.MinValue;
                List<Control> items = new List<Control>();
                foreach (Control b in piiIncomplete.Parent.Controls) if (b.Visible && !(b is Label)) items.Add(b);
                items.Sort(delegate(Control x, Control y) { return x.Top.CompareTo(y.Top); });
                foreach (Control b in items) { if (b.Top >= last) { tops++; last = b.Bottom - b.Height / 2; } }
                if (tops >= 4) issues.Add(where + ": 버튼 줄이 " + tops + "줄로 접힘");
                rowsNow = tops;
            }
            if (!piiIncomplete.Visible) issues.Add(where + ": [다 확인하지 못한 문서] 버튼이 나오지 않음");
            else if (piiIncomplete.Parent != null && (piiIncomplete.Right > piiIncomplete.Parent.ClientSize.Width || piiIncomplete.Bottom > piiIncomplete.Parent.ClientSize.Height))
                issues.Add(where + ": [다 확인하지 못한 문서] 버튼이 버튼 줄 밖으로 나감");
            if (piiSummary.Text.IndexOf(r.IncompleteCount.ToString(), StringComparison.Ordinal) < 0) issues.Add(where + ": 요약 줄에 개수가 없음");
            Shot(this, (english ? "en" : "ko") + "-pii-incomplete");
            string text = IncompleteText(r);
            if (english && HasHangul(StripPaths(text))) issues.Add(where + ": 번역 안 됨(목록 창) — \"" + Short(FirstHangulLine(StripPaths(text))) + "\"");
            using (Form d = BuildPiiIncomplete(r))
            {
                d.StartPosition = FormStartPosition.Manual;
                d.Location = new Point(-30000, -30000);
                d.Show();
                Application.DoEvents();
                WalkControl(d, where, issues, english, null);
                foreach (Control c in d.Controls)
                {
                    TextBox box = c as TextBox;
                    if (box != null && english && HasHangul(StripPaths(box.Text))) issues.Add(where + ": 번역 안 됨(목록 창) — \"" + Short(FirstHangulLine(StripPaths(box.Text))) + "\"");
                    FlowLayoutPanel foot = c as FlowLayoutPanel;
                    if (foot != null && (foot.Controls.Count != 2 || foot.Height < 20 || foot.Bottom > d.ClientSize.Height)) issues.Add(where + ": [다시 읽어 보기] 단추 줄이 보이지 않음");
                }
                Shot(d, (english ? "en" : "ko") + "-pii-incomplete-list");
                d.Close();
            }
            Application.DoEvents();
            tabs.SelectedIndex = 0;
            return "  " + where.PadRight(16) + " 버튼 줄 " + rowsNow + "줄 · 요약 줄 " + piiSummary.Text.Length + "자 · 목록 창 " + text.Split('\n').Length + "줄\r\n";
        }

        /// <summary>[의견 보내기]의 미리 보기 창(받을 곳이 정해진 경우: 단추 셋)과 오류 알림 글을 만들어 봅니다.</summary>
        string CheckFeedbackDialog(List<string> issues, bool english)
        {
            string where = english ? "Feedback preview" : "의견 미리 보기";
            FeedbackInfo info = CollectFeedback();
            info.CrashTotal = 2;
            info.Crashes.Add("NullReferenceException @ MainForm.ShowPii · x2 · 2026-12-21 · " + Program.Version + " · ui · MainForm.ShowPii < MainForm.RunPiiScan");
            info.Usage = UsageLog.Report(SampleUsage(), DateTime.Now);      // 사용 기록 부분도 꾸며 낸 기록으로 채워 봅니다
            if (Feedback.Leak(info.Usage, Environment.UserName, Environment.MachineName) != null) issues.Add(where + ": 사용 기록에 경로나 이름이 섞임");
            string text = Feedback.Build(info, DateTime.Now);
            if (english && HasHangul(text)) issues.Add(where + ": 번역 안 됨 — \"" + Short(FirstHangulLine(text)) + "\"");
            int buttons = 0;
            foreach (string to in new string[] { "mailto:feedback@example.com", "https://example.com/feedback", null })
                using (Form d = BuildFeedback(text, to))
                {
                    d.StartPosition = FormStartPosition.Manual;
                    d.Location = new Point(-30000, -30000);
                    d.Show();
                    Application.DoEvents();
                    WalkControl(d, where, issues, english, null);
                    CheckUsageNames(d, where, issues);
                    foreach (Control c in d.Controls)
                    {
                        FlowLayoutPanel foot = c as FlowLayoutPanel;
                        if (foot == null) continue;
                        buttons = foot.Controls.Count;
                        int want = to == null ? 2 : 3;
                        if (foot.Controls.Count != want) issues.Add(where + ": 단추 수가 " + foot.Controls.Count + "개(" + want + "개여야 함)");
                        int top = int.MinValue;
                        foreach (Control b in foot.Controls) { if (top == int.MinValue) top = b.Top; else if (Math.Abs(b.Top - top) > 2) issues.Add(where + ": 단추가 두 줄로 접힘"); if (b.Right > foot.ClientSize.Width + 1 || b.Left < 0) issues.Add(where + ": 단추가 창 밖으로 나감 — " + b.Text); }
                    }
                    if (to != null && to.StartsWith("mailto:")) Shot(d, (english ? "en" : "ko") + "-feedback-preview");
                    d.Close();
                }
            CrashEntry sample = new CrashEntry();
            sample.Type = "NullReferenceException"; sample.Site = "MainForm.ShowPii";
            foreach (bool ending in new bool[] { false, true })
                if (english && HasHangul(CrashText(sample, ending))) issues.Add(where + ": 번역 안 됨(오류 알림) — \"" + Short(FirstHangulLine(CrashText(sample, ending))) + "\"");
            Application.DoEvents();
            return "  " + where.PadRight(16) + " 내용 " + text.Split('\n').Length + "줄 · 단추 " + buttons + "개(받을 곳 없음)\r\n";
        }

        /// <summary>화면 점검에 쓰는 꾸며 낸 사용 기록: 요약의 모든 줄이 나오게 종류를 고루 넣습니다. 이름은 실제 화면·버튼의 문구입니다.</summary>
        static List<UsageEvent> SampleUsage()
        {
            List<UsageEvent> list = new List<UsageEvent>();
            DateTime t = new DateTime(2026, 12, 28, 20, 0, 0);
            string[][] rows = {
                new string[] { UsageLog.Start, "-", "ver=" + Program.Version + ";scale=100;lang=ko;admin=0;test=0" },
                new string[] { UsageLog.Ready, "-", "ms=1240" },
                new string[] { UsageLog.Page, "점검", "-" },
                new string[] { UsageLog.InfoBox, UsageLog.Clean(WelcomeText()), "-" },
                new string[] { UsageLog.Click, "빠른 검사", "-" },
                new string[] { UsageLog.Scan, "quick", "sec=96;score=71;risk=1;caution=4;files=523;cancel=0" },
                new string[] { "found", "PC 설정", "risk=0;caution=2" },
                new string[] { UsageLog.Click, "하나씩 살펴보기", "-" },
                new string[] { UsageLog.Fix, "rdp", "ok=1;denied=0" },
                new string[] { UsageLog.Fix, "fw", "ok=0;denied=1" },
                new string[] { UsageLog.Remedy, "checked", "done=2;failed=1;manual=1;score=83" },
                new string[] { UsageLog.Allow, "review", "n=1;risk=0" },
                new string[] { UsageLog.Page, "개인정보", "-" },
                new string[] { UsageLog.Click, "개인정보 검사", "-" },
                new string[] { UsageLog.Pii, "default", "sec=12;docs=1284;found=6;sensitive=2;partial=2;unread=2;big=1;cloud=1;cancel=0" },
                new string[] { "pii-kind", "주민등록번호", "files=2" },
                new string[] { "pii-ext", ".xlsx", "files=3" },
                new string[] { UsageLog.Click, "다 확인하지 못한 문서", "-" },
                new string[] { UsageLog.Dialog, "다 확인하지 못한 문서", "-" },
                new string[] { UsageLog.PiiRetry, "-", "before=2;after=1;new=1" },
                new string[] { UsageLog.Click, "개인정보 아님으로 표시", "-" },
                new string[] { UsageLog.AskBox, UsageLog.Other, "yes=1" },
                new string[] { UsageLog.NotPii, ".txt", "n=1;sensitive=0" },
                new string[] { "not-pii-kind", "휴대폰 번호", "count=3" },
                new string[] { UsageLog.Page, "실시간 감시", "-" },
                new string[] { UsageLog.Click, "감시 시작", "-" },
                new string[] { UsageLog.Guard, "on", "files=1;procs=1;autoruns=1;usb=1;cloud=1;track=1;send=0;read=0;folders=0;autoq=0;autokill=0" },
                new string[] { UsageLog.Inventory, "-", "sec=1176" },
                new string[] { UsageLog.Notice, "자동 실행", "verdict=1;auto=0" },
                new string[] { UsageLog.Memory, "-", "mb=444" },
                new string[] { UsageLog.Page, "조치·복구", "-" },
                new string[] { UsageLog.Undo, "-", "done=1;failed=0;reopened=1" },
                new string[] { UsageLog.WarnBox, UsageLog.Clean("다른 점검이 진행 중입니다. 끝난 뒤에 다시 시도하세요."), "-" },
                new string[] { UsageLog.Page, "환경", "-" },
                new string[] { UsageLog.Click, "의견 보내기", "-" },
                new string[] { UsageLog.Feedback, "preview", "to=0;chars=3120" },
                new string[] { UsageLog.Crash, "NullReferenceException", "repeat=0;at=MainForm.ShowPii" },
                new string[] { UsageLog.Stop, "-", "sec=1900;peak=444" } };
            int at = 0;
            foreach (string[] r in rows)
            {
                UsageEvent e = new UsageEvent();
                e.When = t.AddSeconds(at); at += 47;
                e.Session = 1; e.Kind = r[0]; e.Name = r[1]; e.Detail = r[2];
                list.Add(e);
            }
            return list;
        }

        /// <summary>
        /// 그 화면(또는 창)의 버튼과 체크 상자가 사용 기록에 이름으로 적히는지 봅니다. 이름을 못 찾는 글자가 있으면 그 버튼은 "(그 밖)"으로만 남아
        /// 무엇을 눌렀는지 알 수 없게 됩니다. 언어 버튼(한국어/English)은 따로 적으므로 봐줍니다.
        /// </summary>
        void CheckUsageNames(Control root, string where, List<string> issues)
        {
            foreach (Control c in root.Controls)
            {
                if ((c is Button || c is CheckBox) && c.Text.Trim().Length > 0 && c.Text != "한국어" && c.Text != "English" && UsageLog.Name(c.Text) == null)
                    issues.Add(where + ": 사용 기록에 이름이 안 적히는 버튼 — \"" + Short(c.Text) + "\"");
                if (c.Controls.Count > 0) CheckUsageNames(c, where, issues);
            }
        }

        static bool Holds(Control parent, Control child)
        {
            for (Control c = child; c != null; c = c.Parent) if (c == parent) return true;
            return false;
        }

        /// <summary>목록 창의 글에서 경로(· 로 시작하는 줄의 경로 부분)를 뺍니다: 경로의 한글은 번역할 것이 아닙니다.</summary>
        static string StripPaths(string text)
        {
            StringBuilder sb = new StringBuilder();
            foreach (string line in (text ?? "").Split('\n'))
            {
                string l = line;
                if (l.TrimStart().StartsWith("·"))
                {
                    int dash = l.IndexOf("  — ", StringComparison.Ordinal);
                    l = dash >= 0 ? l.Substring(dash) : "";
                }
                sb.Append(l).Append('\n');
            }
            return sb.ToString();
        }

        static string FirstHangulLine(string text)
        {
            foreach (string line in (text ?? "").Split('\n')) if (HasHangul(line)) return line.Trim();
            return "";
        }

        /// <summary>한 판 안에서 글자 칸끼리 겹치는 곳을 찾습니다(예: 버전 글자가 언어 바꾸기 밑으로 들어감).</summary>
        void Overlaps(Control panel, string where, List<string> issues)
        {
            List<Label> labels = new List<Label>();
            foreach (Control c in panel.Controls) { Label l = c as Label; if (l != null && l.Visible && (l.Text ?? "").Length > 0) labels.Add(l); }
            for (int i = 0; i < labels.Count; i++)
                for (int j = i + 1; j < labels.Count; j++)
                {
                    Rectangle x = TextArea(labels[i]), y = TextArea(labels[j]);
                    if (x.IntersectsWith(y)) issues.Add(where + ": 글자가 겹침 — \"" + Short(labels[i].Text) + "\" / \"" + Short(labels[j].Text) + "\"");
                }
        }

        /// <summary>글자 칸에서 글자가 실제로 놓이는 자리(오른쪽 맞춤이면 오른쪽 끝에서부터).</summary>
        static Rectangle TextArea(Label l)
        {
            int w = TextRenderer.MeasureText(l.Text, l.Font, new Size(int.MaxValue, l.Font.Height), TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix).Width;
            bool right = l.TextAlign == ContentAlignment.MiddleRight || l.TextAlign == ContentAlignment.TopRight || l.TextAlign == ContentAlignment.BottomRight;
            if (l.AutoSize) return new Rectangle(l.Left, l.Top, Math.Max(l.Width, w), l.Height);
            w = Math.Min(w, l.Width);
            return new Rectangle(right ? l.Right - w : l.Left, l.Top, w, l.Height);
        }

        void WalkControl(Control c, string where, List<string> issues, bool english, int[] m)
        {
            if (c == null || !c.Visible) return;
            string text = c.Text ?? "";
            bool skipText = c is TextBoxBase || c is TabPage || c is TabControl || c is Form;
            if (english && !skipText && HasHangul(text) && text != "한국어") issues.Add(where + ": 번역 안 됨 — \"" + Short(text) + "\"");

            PageHeader head = c as PageHeader;
            if (head != null)
            {
                if (english && HasHangul(head.Description)) issues.Add(where + ": 번역 안 됨(화면 설명) — \"" + Short(head.Description) + "\"");
                if (head.DescriptionCut()) issues.Add(where + ": 화면 설명이 두 줄에도 다 들어가지 않음 — \"" + Short(head.Description) + "\"");
            }
            SList list = c as SList;
            if (list != null)
            {
                if (m != null && list.Height > m[1]) m[1] = list.Height;
                if (english && (HasHangul(list.EmptyTitle) || HasHangul(list.EmptyHint))) issues.Add(where + ": 번역 안 됨(빈 목록 안내) — \"" + Short(list.EmptyTitle + " / " + list.EmptyHint) + "\"");
                foreach (ColumnHeader col in list.Columns)
                {
                    if (english && HasHangul(col.Text)) issues.Add(where + ": 번역 안 됨(목록 머리글) — \"" + col.Text + "\"");
                    if (list.View == View.Details && list.HeaderStyle != ColumnHeaderStyle.None && col.Width > 0)
                    {
                        int need = TextRenderer.MeasureText(col.Text, list.Font, new Size(int.MaxValue, list.Font.Height), TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix).Width;
                        if (need > col.Width + S(2)) issues.Add(where + ": 목록 머리글이 칸보다 김 — \"" + col.Text + "\" (" + need + "px > " + col.Width + "px)");
                    }
                }
            }
            FlowLayoutPanel bar = c as FlowLayoutPanel;
            if (bar != null)
            {
                if (m != null) { m[0] += bar.Height; foreach (Control b in bar.Controls) if (b.Visible && b is Button) m[2]++; }
                foreach (Control b in bar.Controls)
                    if (b.Visible && (b.Right > bar.ClientSize.Width + 1 || b.Bottom > bar.ClientSize.Height + 1))
                        issues.Add(where + ": 줄 밖으로 나가 잘림 — \"" + Short(b.Text) + "\"");
            }
            // 크기가 글자에 맞춰지지 않는 글자 칸: 글자가 칸보다 길면 잘립니다.
            if ((c is ButtonBase || c is Label) && !c.AutoSize && text.Length > 0 && c.Width > 0)
            {
                int pad = c.Padding.Horizontal + (c is CheckBox || c is RadioButton ? S(20) : c is ButtonBase ? S(10) : 0);
                Label lbl = c as Label;
                bool ellipsis = lbl != null && lbl.AutoEllipsis;     // 상태 줄처럼 일부러 줄여 보여 주는 칸은 넘어갑니다
                if (!ellipsis)
                {
                    int avail = Math.Max(1, c.ClientSize.Width - pad);
                    Size need = TextRenderer.MeasureText(text, c.Font, new Size(avail, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                    Size one = TextRenderer.MeasureText(text, c.Font, new Size(int.MaxValue, c.Font.Height), TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
                    bool multi = c.Height >= c.Font.Height * 2;
                    if (multi ? need.Height > c.Height + S(4) : one.Width > avail + S(2)) issues.Add(where + ": 글자가 칸보다 김 — \"" + Short(text) + "\" (" + (multi ? need.Height + "px 높이 > " + c.Height : one.Width + "px > " + avail) + "px)");
                }
            }
            NavButton nav = c as NavButton;
            if (nav != null && text.Length > 0)
            {
                int need = TextRenderer.MeasureText(text, nav.Font, new Size(int.MaxValue, nav.Font.Height), TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix).Width;
                if (need > nav.Width - S(46)) issues.Add(where + ": 메뉴 이름이 칸보다 김 — \"" + text + "\" (" + need + "px > " + (nav.Width - S(46)) + "px)");
            }
            foreach (Control child in c.Controls) WalkControl(child, where, issues, english, m);
        }

        static string Short(string s)
        {
            s = (s ?? "").Replace("\r", " ").Replace("\n", " ");
            return s.Length > 70 ? s.Substring(0, 70) + "…" : s;
        }
    }
}
