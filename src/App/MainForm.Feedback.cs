// '의견 보내기'(환경 화면), 처음 실행 안내, 버전 날짜 안내.
// 의견 파일은 글 파일 하나를 만들어 메모장으로 열어 줄 뿐이고, 프로그램이 어디로 보내지는 않습니다.
using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        DateTime builtAt = DateTime.MinValue;

        /// <summary>실행 파일이 만들어진 날. 못 읽으면 DateTime.MinValue.</summary>
        DateTime BuiltAt()
        {
            if (builtAt == DateTime.MinValue)
            {
                try { builtAt = BuildInfo.Read(Application.ExecutablePath, DateTime.Now); } catch { }
            }
            return builtAt;
        }

        /// <summary>지금 화면에 있는 결과에서 개수만 모읍니다. 이름·경로·번호는 넣지 않습니다.</summary>
        FeedbackInfo CollectFeedback()
        {
            FeedbackInfo f = new FeedbackInfo();
            f.Version = Program.Version;
            DateTime built = BuiltAt();
            f.Built = built == DateTime.MinValue ? "" : built.ToString("yyyy-MM-dd");
            f.Os = Environment.OSVersion.VersionString;
            f.Is64 = Environment.Is64BitOperatingSystem;
            f.Language = Lang.English ? "English" : "한국어";
            f.Admin = env != null && env.IsAdmin;
            f.ScalePercent = (int)Math.Round(Dpi * 100);
            try { Rectangle b = Screen.FromControl(this).Bounds; f.ScreenSize = b.Width + "x" + b.Height; } catch { }
            if (env != null)
            {
                // Windows 보안 센터에 등록된 백신 제품의 이름(공개된 제품 이름)
                List<string> av = new List<string>();
                foreach (string a in env.AvProducts) { string t = (a ?? "").Trim(); if (t.Length > 0 && Feedback.Leak(t) == null) av.Add(t); }
                f.Antivirus = string.Join(" / ", av.ToArray());
                f.Amsi = env.AmsiAvailable ? (env.AmsiCanarySkipped ? I18n.T("사용 가능(탐지 시험은 생략)") : env.AmsiCanary == true ? I18n.T("사용 가능(탐지 시험 통과)") : I18n.T("사용 가능")) : I18n.T("사용 불가");
            }
            f.GuardOn = guard != null && guard.Running;
            f.ReadAuditOn = guard != null && guard.WatchRead;
            AuditResult a2 = lastAudit;
            if (a2 != null && a2.Score >= 0)
            {
                f.Score = a2.Score; f.Danger = a2.DangerCount; f.Caution = a2.CautionCount; f.FilesChecked = a2.FilesChecked;
                f.Mode = a2.Mode == ScanMode.Full ? I18n.T("정밀 검사") : I18n.T("빠른 검사");
                f.AuditSeconds = Math.Max(0, (a2.Finished - a2.Started).TotalSeconds);
                foreach (ThreatItem t in a2.Threats)
                {
                    if (t.Resolved) continue;
                    string cat = string.IsNullOrEmpty(t.Category) ? "-" : t.Category;
                    int[] n;
                    if (!f.ByCategory.TryGetValue(cat, out n)) f.ByCategory[cat] = n = new int[2];
                    if (t.Verdict == Verdict.Danger) n[0]++; else n[1]++;
                    if (t.Setting != null && !string.IsNullOrEmpty(t.Setting.Id) && !f.SettingIds.Contains(t.Setting.Id)) f.SettingIds.Add(t.Setting.Id);
                }
            }
            PiiScanResult p = lastPii;
            if (p != null)
            {
                f.PiiScanned = p.Scanned; f.PiiFiles = p.Files.Count; f.PiiConfirmed = p.Confirmed; f.PiiSeconds = p.Seconds;
                foreach (PiiFile file in p.Files)
                {
                    string ext = Path.GetExtension(file.Path).ToLowerInvariant();
                    int have;
                    f.PiiByExt.TryGetValue(ext, out have);
                    f.PiiByExt[ext] = have + 1;
                    for (int i = 0; i < PiiRules.KindCount; i++)
                    {
                        if (file.Found.Counts[i] == 0) continue;
                        string kind = PiiRules.Name((PiiKind)i);
                        f.PiiByKind.TryGetValue(kind, out have);
                        f.PiiByKind[kind] = have + 1;
                    }
                }
            }
            try
            {
                string problem;
                foreach (ActionRow r in CollectActions(out problem))
                {
                    string kind = ActionCenter.KindText(r.Kind);
                    int have;
                    f.Actions.TryGetValue(kind, out have);
                    f.Actions[kind] = have + 1;
                }
            }
            catch { }
            f.PiiOkCount = PiiOk.Shared != null ? PiiOk.Shared.Count : 0;
            List<CrashEntry> crashes = CrashLog.Read();
            f.CrashTotal = crashes.Count;
            f.Crashes.AddRange(CrashLog.Summary(crashes, 5));
            if (usageOn && UsageLog.On)
            {
                NoteUsageMemory();
                UsageLog.Flush();
                f.Usage = UsageLog.Report(UsageLog.Read(), DateTime.Now);
            }
            return f;
        }

        void SendFeedback()
        {
            string text;
            try { text = Feedback.Build(CollectFeedback(), DateTime.Now); }
            catch (Exception e) { Warn(I18n.T("의견 파일을 만들지 못했습니다: ") + e.Message); return; }
            // 넣지 않기로 한 것(경로, 사용자 이름, PC 이름)이 섞였으면 만들지 않습니다.
            string leak = Feedback.Leak(text, Environment.UserName, Environment.MachineName);
            if (leak != null) { Warn(I18n.T("의견 파일에 경로나 이름이 섞여 만들지 않았습니다. 이 화면을 찍어 만든 사람에게 알려 주세요.") + " (" + leak + ")"); return; }
            string to = FeedbackTo.Read(Program.ConfigDir);
            UsageLog.Add(UsageLog.Feedback, "preview", "to=" + (to == null ? 0 : FeedbackTo.IsMailTarget(to) ? 1 : 2) + ";chars=" + text.Length);
            using (Form f = BuildFeedback(text, to)) f.ShowDialog(this);
        }

        /// <summary>
        /// 보낼 내용을 먼저 보여 주는 창. 받을 곳(config\feedback-to.txt)이 정해져 있으면 [메일로 보내기]나 [의견 페이지 열기]가 함께 나옵니다.
        /// 어느 쪽이든 이 프로그램이 스스로 보내지는 않습니다: 내용을 복사해 두고 메일 쓰기 창이나 그 페이지를 열 뿐입니다.
        /// </summary>
        Form BuildFeedback(string text, string to)
        {
            string title = I18n.T("의견 보내기 — 보낼 내용 미리 보기");
            if (to == null) return BuildText(title, text, I18n.T("파일로 저장"), delegate { SaveFeedbackFile(text); });
            return BuildText(title, text, FeedbackTo.IsMailTarget(to) ? I18n.T("메일로 보내기") : I18n.T("의견 페이지 열기"), delegate { OpenFeedbackTarget(to, text); },
                I18n.T("파일로 저장"), delegate { SaveFeedbackFile(text); });
        }

        void OpenFeedbackTarget(string to, string text)
        {
            bool copied = false;
            // 의견 페이지의 글 칸에는 길이 한도가 있습니다: 넘으면 오래된 기록 줄부터 덜어 맞춥니다(파일로 저장하는 글은 그대로).
            int cut = 0;
            if (!FeedbackTo.IsMailTarget(to)) text = Feedback.FitForPaste(text, Feedback.PasteLimit, out cut);
            try { Clipboard.SetText(text); copied = true; } catch (Exception) { }
            string link = FeedbackTo.IsMailTarget(to)
                ? FeedbackTo.MailLink(to, "Shieldillo " + Program.Version + " feedback", I18n.T("(복사해 둔 의견을 여기에 붙여 넣으세요: Ctrl+V)"))
                : to;
            bool opened = false;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(link);
                psi.UseShellExecute = true;
                Process.Start(psi);
                opened = true;
            }
            catch (Exception) { }
            UsageLog.Add(UsageLog.Feedback, FeedbackTo.IsMailTarget(to) ? "mail" : "page", "opened=" + (opened ? 1 : 0) + ";copied=" + (copied ? 1 : 0) + ";chars=" + text.Length + ";cut=" + cut);
            if (opened && copied && !FeedbackTo.IsMailTarget(to))
                Info(I18n.T("보낼 내용을 복사해 두었습니다.\r\n\r\n1. 열린 페이지에서 붙여 넣기 칸을 누르고 붙여 넣으세요(Ctrl+V).\r\n2. 나머지 질문에 답하고 제출을 누르세요.\r\n\r\n이 프로그램이 대신 보내지는 않습니다. 페이지가 열리지 않았다면 [의견 보내기]를 다시 눌러 [파일로 저장]으로 만든 파일을 보내 주세요."));
            else if (opened && copied)
                Info(I18n.T("보낼 내용을 복사해 두었습니다.\r\n\r\n1. 열린 창에 붙여 넣으세요(Ctrl+V).\r\n2. 맨 위 1~3번에 불편했던 점을 적으세요.\r\n3. 보내기를 누르세요.\r\n\r\n이 프로그램이 대신 보내지는 않습니다. 창이 열리지 않았다면 [의견 보내기]를 다시 눌러 [파일로 저장]으로 만든 파일을 보내 주세요."));
            else
            {
                Warn(I18n.T("보내는 창을 열지 못했습니다. 파일로 저장하니, 그 파일을 보내 주세요."));
                SaveFeedbackFile(text);
            }
        }

        void SaveFeedbackFile(string text)
        {
            using (SaveFileDialog d = new SaveFileDialog())
            {
                d.Title = I18n.T("의견 파일을 저장할 곳");
                d.Filter = I18n.T("글 파일 (*.txt)|*.txt");
                d.FileName = "Shieldillo-feedback-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".txt";
                try { d.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory); } catch { }
                if (d.ShowDialog(this) != DialogResult.OK) return;
                try { File.WriteAllText(d.FileName, text, new UTF8Encoding(true)); }
                catch (Exception e) { Warn(I18n.T("저장하지 못했습니다: ") + e.Message); return; }
                status.Text = I18n.T("의견 파일을 만들었습니다: ") + d.FileName;
                UsageLog.Add(UsageLog.Feedback, "file", null);
                // 바로 적을 수 있게 메모장으로 엽니다.
                try { if (Theme.OnWindows) Process.Start("notepad.exe", "\"" + d.FileName + "\""); } catch { }
                Info(I18n.T("의견 파일을 만들었습니다.\r\n\r\n1. 메모장에서 맨 위 1~3번에 불편했던 점을 적고 저장하세요.\r\n2. 그 파일을 프로그램을 건네준 사람에게 보내 주세요.\r\n\r\n이 프로그램이 대신 보내지는 않습니다. 파일에는 개수와 종류만 들어 있고, 파일 이름·폴더·번호는 없습니다."));
            }
        }

        static readonly HashSet<string> crashTold = new HashSet<string>(StringComparer.Ordinal);

        /// <summary>
        /// 예기치 않은 오류를 쓰는 사람에게 알립니다. 같은 오류는 한 번만, 한 번 켠 동안 세 가지까지만 알립니다(창이 줄줄이 뜨지 않게).
        /// ending: 프로그램이 이 오류로 끝나는 경우.
        /// </summary>
        internal static void TellCrash(CrashEntry c, bool ending)
        {
            if (c == null || c.Repeated || UiChecking) return;
            lock (crashTold)
            {
                if (!ending && (crashTold.Contains(c.Signature) || crashTold.Count >= 3)) return;
                crashTold.Add(c.Signature);
            }
            MessageBox.Show(CrashText(c, ending), Program.AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        internal static string CrashText(CrashEntry c, bool ending)
        {
            return (ending
                    ? I18n.T("예기치 않은 오류가 나서 프로그램을 끝냅니다. 다시 실행하면 쓸 수 있습니다.")
                    : I18n.T("예기치 않은 오류가 났습니다. 방금 하던 일은 끝나지 않았을 수 있습니다. 프로그램은 계속 쓸 수 있습니다."))
                + "\r\n\r\n" + string.Format(I18n.T("오류의 종류와 자리: {0}"), c.Signature)
                + "\r\n\r\n" + I18n.T("이 PC 안에 기록해 두었습니다(오류의 종류와 프로그램 코드의 자리만. 파일 이름이나 경로는 적지 않습니다). '환경' 화면의 [의견 보내기]로 알려 주시면 고치는 데 씁니다.");
        }

        /// <summary>처음 실행했을 때 한 번: 무엇을 하는 프로그램인지, 무엇부터 누르면 되는지.</summary>
        static string WelcomeText()
        {
            return I18n.T("Shieldillo를 처음 실행하셨습니다.\r\n\r\n· 백신이 아니라 백신과 함께 쓰는 점검 도구입니다. PC 설정, 자동 실행, 브라우저, 개인정보 문서를 살펴봅니다.\r\n· 검사는 읽기만 합니다. 무언가를 바꾸는 것은 직접 [조치]를 눌렀을 때뿐이고, 바꾼 것은 '조치·복구' 화면에서 되돌릴 수 있습니다.\r\n· 인터넷으로 아무것도 보내지 않습니다.\r\n· 어느 화면과 버튼을 썼는지는 이 PC에만 적어 둡니다(파일 이름·찾은 번호는 적지 않음). [의견 보내기]로 글을 만들 때 그 글에 실리고, '환경' 화면에서 끌 수 있습니다.\r\n\r\n처음에는 이 화면의 [빠른 검사]를 눌러 보세요. 1~3분 걸립니다.\r\n불편한 점은 '환경' 화면의 [의견 보내기]로 알려 주세요.");
        }

        void OfferWelcome()
        {
            if (Program.Demo || Program.ExitAfterSeconds > 0 || UiChecking) return;
            if (settings.GetBool("welcomed", false)) return;
            settings.SetBool("welcomed", true);
            try { settings.Save(); } catch { }
            Info(WelcomeText());
        }

        /// <summary>왼쪽 아래 버전 줄에 덧붙일 날짜와, 오래된 버전일 때의 안내.</summary>
        string VersionLine(bool withDate)
        {
            DateTime built = BuiltAt();
            return (Lang.English ? "Version " : I18n.T("버전 ")) + Program.Version + (!withDate || built == DateTime.MinValue ? "" : " · " + built.ToString("yyyy-MM-dd"));
        }

        string StaleNote()
        {
            DateTime built = BuiltAt();
            if (!BuildInfo.IsStale(built, DateTime.Now)) return null;
            return I18n.T("이 버전은 ") + BuildInfo.AgeDays(built, DateTime.Now) + I18n.T("일 전에 만든 것입니다. 받은 곳에 새 버전이 있는지 확인해 보세요.");
        }
    }
}
