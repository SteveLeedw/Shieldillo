// 첫 화면 "점검": 빠른 검사 / 정밀 검사 버튼 하나로 전체를 점검하고, 발견한 문제만 한 목록으로 보여 줍니다.
// 파일을 하나씩 고를 필요가 없습니다. 격리는 목록에서 한 번에 할 수 있고, 확인 창에서 동의한 뒤에만 실행합니다.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class MainForm
    {
        Button quickButton, fullButton, auditCancel;
        Label scoreLabel, auditStatus, auditSummary;
        ShieldBar auditProgress;
        ScoreRing scoreRing;
        // 제목을 긴 것부터 짧은 것 순으로. 점수 고리 옆에 들어가는 가장 긴 것을 씁니다(고리가 점수를 보여 주므로 "종합 N점"은 뺄 수 있습니다).
        string[] scoreTexts;
        ListView threatList;
        BackgroundWorker auditWorker;
        AuditResult lastAudit;

        TabPage BuildHomeTab()
        {
            TabPage page = new TabPage("점검");

            // 머리 영역: 방패 그림, 지금 상태, 검사 버튼.
            GradientPanel hero = new GradientPanel();
            hero.Dock = DockStyle.Top;
            hero.Height = S(158);
            hero.ColorTop = Theme.NavyLight;
            hero.ColorBottom = Theme.NavyDeep;
            hero.GoldLine = Math.Max(2, S(3));
            hero.Radius = S(12);
            hero.Rim = true;
            hero.Sheen = true;
            hero.Bands = GradientPanel.BandsRight;
            hero.BandInset = S(24) + S(116) / 2;
            hero.BandStart = S(116) / 2 + S(12);
            hero.BandWidth = S(15);
            hero.BandGap = S(6);

            int logoSize = S(108);
            PictureBox logo = new PictureBox();
            logo.BackColor = Color.Transparent;
            logo.SizeMode = PictureBoxSizeMode.CenterImage;
            logo.Image = Assets.Logo(logoSize);
            logo.SetBounds(S(22), S(22), logoSize, logoSize);
            hero.Controls.Add(logo);

            int left = S(150);
            scoreLabel = new Label();
            scoreLabel.Font = new Font(Font.FontFamily, Font.Size + 8f * Theme.FontSim, FontStyle.Bold);
            scoreLabel.ForeColor = Color.White;
            scoreLabel.BackColor = Color.Transparent;
            scoreLabel.AutoSize = true;
            scoreLabel.Location = new Point(left, S(18));
            scoreLabel.Text = I18n.T("아직 검사하지 않았습니다");
            hero.Controls.Add(scoreLabel);

            Label hint = new Label();
            hint.AutoSize = true;
            hint.ForeColor = Theme.Silver;
            hint.BackColor = Color.Transparent;
            hint.Location = new Point(left + S(2), S(56));
            // 창이 좁으면 짧은 설명으로 바꿔 점수 고리 자리를 남깁니다.
            string hintLong = I18n.T("빠른 검사: 실행 중인 프로그램·자동 실행·다운로드·바탕 화면·임시 폴더·PC 설정·브라우저 (보통 1~3분)\r\n정밀 검사: 빠른 검사 + 모든 드라이브의 실행 파일·스크립트·압축 파일 (수십 분 이상)");
            string hintShort = I18n.T("빠른 검사: 주요 위치만 살핌 (보통 1~3분)\r\n정밀 검사: 모든 드라이브까지 (수십 분 이상)");
            hint.Text = hintLong;
            hero.Controls.Add(hint);

            Font big = new Font(Font.FontFamily, Font.Size + 2f * Theme.FontSim, FontStyle.Bold);
            quickButton = new SButton();
            quickButton.Text = I18n.T("빠른 검사");
            quickButton.Font = big;
            quickButton.SetBounds(left + S(2), S(102), S(150), S(38));
            Theme.Primary(quickButton);
            ((SButton)quickButton).OnDark = true;
            quickButton.Click += delegate { UsageLog.AddShown(UsageLog.Click, quickButton.Text, null); StartAudit(ScanMode.Quick); };
            fullButton = new SButton();
            fullButton.Text = I18n.T("정밀 검사");
            fullButton.Font = big;
            fullButton.SetBounds(left + S(162), S(102), S(150), S(38));
            Theme.OnNavy(fullButton);
            fullButton.Click += delegate { UsageLog.AddShown(UsageLog.Click, fullButton.Text, null); StartAudit(ScanMode.Full); };
            auditCancel = new SButton();
            auditCancel.Text = I18n.T("취소");
            auditCancel.Enabled = false;
            auditCancel.SetBounds(left + S(322), S(102), S(80), S(38));
            Theme.OnNavy(auditCancel);
            auditCancel.Click += delegate { UsageLog.AddShown(UsageLog.Click, auditCancel.Text, null); if (auditWorker != null && auditWorker.IsBusy) { auditWorker.CancelAsync(); auditStatus.Text = I18n.T("취소하는 중…"); } };
            // 오른쪽의 점수 고리. 창이 좁아 설명 글과 겹칠 때는 숨깁니다.
            scoreRing = new ScoreRing();
            scoreRing.Font = Font;
            int ringSize = S(116);
            bool placing = false;
            EventHandler placeRing = delegate
            {
                if (placing) return;
                placing = true;
                try
                {
                    // 좁은 창에서는 왼쪽의 큰 방패 그림을 빼고(왼쪽 메뉴에 이미 있음) 글과 버튼을 왼쪽으로 붙여 점수 고리 자리를 만듭니다.
                    bool roomy = hero.Width >= S(150) + S(402) + S(6) + ringSize + S(24);
                    int x = roomy ? S(150) : S(24);
                    logo.Visible = roomy;
                    if (scoreLabel.Left != x)
                    {
                        scoreLabel.Left = x; hint.Left = x + S(2);
                        quickButton.Left = x + S(2); fullButton.Left = x + S(162); auditCancel.Left = x + S(322);
                    }
                    scoreRing.SetBounds(hero.Width - ringSize - S(24), (hero.Height - ringSize) / 2 - S(1), ringSize, ringSize);
                    // 글 너비는 그때그때 잽니다. 화면이 만들어지는 도중에는 글꼴이 아직 정해지지 않아 미리 재 둔 값이 틀립니다.
                    int hintLongWidth = TextRenderer.MeasureText(hintLong, hint.Font).Width, hintShortWidth = TextRenderer.MeasureText(hintShort, hint.Font).Width;
                    int room = scoreRing.Left - S(14);      // 글이 넘어오면 안 되는 오른쪽 끝(버튼은 고리 바로 앞까지 허용)
                    bool longFits = hint.Left + hintLongWidth <= room;
                    string want = longFits ? hintLong : hintShort;
                    if (hint.Text != want) hint.Text = want;
                    // 제목이 길어 고리 자리를 넘으면(영어 화면, '해결' 개수가 붙을 때) 글자를 조금 줄여 고리 앞에 넣고,
                    // 그래도 안 들어가면 제목을 한 단계씩 짧게 씁니다(고리가 점수를 보여 주므로 "종합 N점"부터 뺍니다).
                    // 가장 짧은 제목도 안 들어갈 만큼 좁을 때만 고리를 빼고 판 너비에 맞춥니다.
                    string[] texts = scoreTexts != null && Array.IndexOf(scoreTexts, scoreLabel.Text) >= 0 ? scoreTexts : new string[] { scoreLabel.Text };
                    float size = Font.Size + 8f * Theme.FontSim;
                    string text = texts[0];
                    bool beside = false;
                    for (int v = 0; v < texts.Length && !beside; v++)
                    {
                        float least = Font.Size + 5f * Theme.FontSim;
                        for (size = Font.Size + 8f * Theme.FontSim; size >= least; size -= 1f)
                        {
                            using (Font probe = new Font(Font.FontFamily, size, FontStyle.Bold))
                                if (scoreLabel.Left + TextRenderer.MeasureText(texts[v], probe).Width <= room) { beside = true; text = texts[v]; break; }
                        }
                    }
                    if (!beside)
                    {
                        text = texts[0];
                        float least = Font.Size + 3f * Theme.FontSim;
                        for (size = Font.Size + 8f * Theme.FontSim; size >= least; size -= 1f)
                        {
                            using (Font probe = new Font(Font.FontFamily, size, FontStyle.Bold))
                                if (scoreLabel.Left + TextRenderer.MeasureText(text, probe).Width <= hero.Width - S(20)) break;
                        }
                        if (size < least) size = least;
                    }
                    if (scoreLabel.Text != text) scoreLabel.Text = text;
                    if (Math.Abs(scoreLabel.Font.Size - size) > 0.1f) scoreLabel.Font = new Font(Font.FontFamily, size, FontStyle.Bold);
                    scoreRing.Visible = hint.Left + (longFits ? hintLongWidth : hintShortWidth) <= room
                        && scoreLabel.Left + scoreLabel.PreferredWidth <= room
                        && auditCancel.Right <= scoreRing.Left - S(6);
                }
                finally { placing = false; }
            };
            hero.Resize += placeRing;
            scoreLabel.TextChanged += placeRing;
            hint.FontChanged += placeRing;
            hero.ParentChanged += placeRing;
            hero.Controls.Add(scoreRing);
            placeRing(hero, EventArgs.Empty);
            hero.Controls.Add(quickButton);
            hero.Controls.Add(fullButton);
            hero.Controls.Add(auditCancel);

            Panel prog = new Panel();
            prog.Dock = DockStyle.Top;
            prog.Height = S(44);
            prog.Padding = new Padding(0, 10, 0, 2);
            auditProgress = new ShieldBar();
            auditProgress.Dock = DockStyle.Top;
            auditProgress.Height = S(6);
            auditStatus = new Label();
            auditStatus.Dock = DockStyle.Fill;
            auditStatus.AutoEllipsis = true;
            auditStatus.TextAlign = ContentAlignment.MiddleLeft;
            auditStatus.ForeColor = Theme.InkSoft;
            auditStatus.Text = I18n.T("빠른 검사나 정밀 검사를 누르세요. 검사는 읽기만 하고, 격리나 설정 변경은 직접 누를 때만 실행됩니다.");
            prog.Controls.Add(auditStatus);
            prog.Controls.Add(auditProgress);

            threatList = Grid(true, I18n.T("판정"), 82, I18n.T("구분"), 110, I18n.T("조치"), 150, I18n.T("항목"), 300, I18n.T("내용"), 430, "ATT&CK", 92, I18n.T("안내"), 300);
            threatList.DoubleClick += delegate { ShowThreatDetail(); };
            Cards(threatList, I18n.T("아직 검사하지 않았습니다"), I18n.T("위의 '빠른 검사'를 누르면 1~3분 뒤 결과가 여기에 나옵니다. 백신이 아니라, 백신과 함께 쓰는 점검 도구입니다."), 0, 3, new int[] { 1, 4 }, new int[] { 2, 5 }, -1);

            FlowLayoutPanel bottom = Bar(DockStyle.Bottom);
            // 무엇부터 할지 모르는 사람은 [하나씩 살펴보기] 하나만 누르면 됩니다. 나머지는 여러 줄을 한꺼번에 처리할 때.
            reviewButton = BtnMain(I18n.T("하나씩 살펴보기"), delegate { ReviewThreats(); });
            reviewButton.Enabled = false;
            bottom.Controls.Add(reviewButton);
            dangerButton = Btn(I18n.T("위험 항목 모두 조치"), delegate { RemediateThreats(true); });
            bottom.Controls.Add(dangerButton);
            bottom.Controls.Add(Btn(I18n.T("체크한 항목 조치"), delegate { RemediateThreats(false); }));
            bottom.Controls.Add(Btn(I18n.T("체크한 항목 허용"), delegate { AllowChecked(); }));
            bottom.Controls.Add(Gap());
            bottom.Controls.Add(BtnLink(I18n.T("허용 목록"), delegate { ShowAllowList(); }));
            bottom.Controls.Add(BtnLink(I18n.T("전체 결과"), delegate { if (lastAudit == null) Info(I18n.T("먼저 검사를 실행하세요.")); else ShowText(I18n.T("전체 결과"), Auditor.ToText(lastAudit)); }));
            bottom.Controls.Add(BtnLink(I18n.T("보고서 저장"), delegate { SaveAuditReport(); }));
            // 평판 조회는 '환경' 화면에서 켠 사람에게만 보입니다(기본은 꺼짐: 이 프로그램은 켜기 전에는 인터넷으로 아무것도 보내지 않습니다).
            reputationLink = BtnLink(I18n.T("평판 조회"), delegate { LookupReputation(); });
            reputationLink.Visible = settings.GetBool("reputation", false);
            bottom.Controls.Add(reputationLink);
            // 조치 방식별 개수는 링크 줄 오른쪽에 이어 적습니다(자리가 모자라면 다음 줄로 내려감).
            auditSummary = Lbl("");
            bottom.Controls.Add(auditSummary);

            page.Controls.Add(threatList);
            page.Controls.Add(prog);
            page.Controls.Add(hero);
            page.Controls.Add(bottom);
            return page;
        }

        void StartAudit(ScanMode mode)
        {
            if (busy || (worker != null && worker.IsBusy) || (auditWorker != null && auditWorker.IsBusy)) { Info(I18n.T("다른 점검이 진행 중입니다. 끝난 뒤에 다시 시도하세요.")); return; }
            if (mode == ScanMode.Full && !Ask(I18n.T("정밀 검사는 모든 드라이브의 실행 파일·스크립트·압축 파일을 검사합니다.\r\nPC에 따라 수십 분에서 몇 시간이 걸릴 수 있고, 그동안 디스크를 많이 씁니다. 도중에 취소할 수 있습니다.\r\n\r\n시작할까요?"))) return;

            config = AppConfig.Load(Program.ConfigDir);
            Auditor auditor = new Auditor(config, env, Program.DataDir, Program.QuarantineDir);
            threatList.Items.Clear();
            // 지난 검사의 "발견한 문제가 없습니다"가 검사 도중에 그대로 보이지 않게 합니다.
            Empty(threatList, I18n.T("검사하는 중입니다"), I18n.T("끝나면 발견한 문제가 여기에 나옵니다."));
            auditSummary.Text = "";
            scoreLabel.Text = Lang.T((mode == ScanMode.Full ? I18n.T("정밀 검사") : I18n.T("빠른 검사")) + I18n.T(" 중…"));
            scoreLabel.ForeColor = Color.White;
            quickButton.Enabled = fullButton.Enabled = false;
            // 검사하는 동안에는 지난 결과의 개수가 붙은 조치 버튼을 누를 수 없게 합니다(목록이 비어 있어 누를 것이 없음).
            if (reviewButton != null) { reviewButton.Text = I18n.T("하나씩 살펴보기"); reviewButton.Enabled = false; dangerButton.Text = I18n.T("위험 항목 모두 조치"); dangerButton.Enabled = false; }
            auditCancel.Enabled = true;
            auditProgress.Marquee = true;
            scoreRing.Spinning = true;

            auditWorker = new BackgroundWorker();
            auditWorker.WorkerReportsProgress = true;
            auditWorker.WorkerSupportsCancellation = true;
            BackgroundWorker w = auditWorker;
            DateTime lastUi = DateTime.MinValue;
            string lastPhase = null;
            w.DoWork += delegate(object s, DoWorkEventArgs e)
            {
                e.Result = auditor.Run(mode,
                    delegate { return w.CancellationPending; },
                    delegate(ScanProgress p)
                    {
                        // 화면 갱신은 0.1초에 한 번이면 충분합니다(단계가 바뀔 때는 바로).
                        if (p.Phase != lastPhase || (DateTime.Now - lastUi).TotalMilliseconds > 100) { lastUi = DateTime.Now; lastPhase = p.Phase; w.ReportProgress(0, p); }
                    });
            };
            w.ProgressChanged += delegate(object s, ProgressChangedEventArgs e)
            {
                ScanProgress p = e.UserState as ScanProgress;
                if (p == null) return;
                if (p.Total > 0)
                {
                    auditProgress.Marquee = false;
                    auditProgress.Maximum = p.Total;
                    auditProgress.Value = Math.Min(p.Total, Math.Max(0, p.Done));
                }
                else auditProgress.Marquee = true;
                auditStatus.Text = p.Phase + (p.Total > 0 ? " (" + p.Done.ToString("N0") + "/" + p.Total.ToString("N0") + I18n.T(", 위험 ") + p.Danger + I18n.T(" · 주의 ") + p.Caution + ")" : "")
                    + (string.IsNullOrEmpty(p.Current) ? "" : " — " + p.Current);
            };
            w.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
            {
                quickButton.Enabled = fullButton.Enabled = true;
                auditCancel.Enabled = false;
                auditProgress.Marquee = false;
                scoreRing.Spinning = false;
                auditProgress.Maximum = 1;
                if (IsDisposed) return;
                if (e.Error != null)
                {
                    UsageLog.Add(UsageLog.ScanError, e.Error.GetType().Name, "mode=" + (mode == ScanMode.Full ? "full" : "quick"));
                    auditProgress.Value = 0;
                    scoreRing.Show(-1, Theme.Silver);
                    scoreLabel.Text = I18n.T("검사 실패");
                    scoreLabel.ForeColor = Theme.BadOnNavy;
                    auditStatus.Text = I18n.T("검사 중 오류: ") + e.Error.Message;
                    Warn(I18n.T("검사 중 오류가 났습니다.\r\n\r\n") + e.Error.GetType().Name + ": " + e.Error.Message);
                    return;
                }
                auditProgress.Value = 1;
                NoteAudit((AuditResult)e.Result);
                ShowAudit((AuditResult)e.Result);
            };
            w.RunWorkerAsync();
        }

        /// <summary>끝난 점검을 사용 기록에 적습니다: 종류, 걸린 시간, 점수, 개수(종류별). 항목의 이름은 적지 않습니다.</summary>
        void NoteAudit(AuditResult a)
        {
            if (a == null || !UsageLog.On) return;
            StringBuilder d = new StringBuilder();
            d.Append("sec=").Append((long)Math.Max(0, (a.Finished - a.Started).TotalSeconds)).Append(";score=").Append(a.Score).Append(";risk=").Append(a.DangerCount)
             .Append(";caution=").Append(a.CautionCount).Append(";files=").Append(a.FilesChecked).Append(";cancel=").Append(a.Cancelled ? 1 : 0);
            UsageLog.Add(UsageLog.Scan, a.Mode == ScanMode.Full ? "full" : "quick", d.ToString());
            // 종류별 개수(파일, 자동 실행, PC 설정 …): 종류 이름은 이 프로그램의 낱말
            SortedDictionary<string, int[]> by = new SortedDictionary<string, int[]>(StringComparer.Ordinal);
            foreach (ThreatItem t in a.Threats)
            {
                if (t.Resolved) continue;
                string cat = UsageLog.Name(t.Category) ?? UsageLog.Other;
                int[] n;
                if (!by.TryGetValue(cat, out n)) by[cat] = n = new int[2];
                if (t.Verdict == Verdict.Danger) n[0]++; else n[1]++;
            }
            foreach (KeyValuePair<string, int[]> kv in by) UsageLog.Add("found", kv.Key, "risk=" + kv.Value[0] + ";caution=" + kv.Value[1]);
        }

        void ShowAudit(AuditResult a)
        {
            lastAudit = a;
            FillThreatList(a);

            // 다른 탭에도 같은 결과를 채워 둡니다(다시 점검하지 않아도 자세히 볼 수 있게).
            ShowAutoruns(a.Autoruns, a.BaselineCreated, a.NewAutoruns);
            ShowHardening(a.Hardening);
            ShowBrowser(a.Browser);
            if (a.Perf != null) ShowPerf(a.Perf);
            RefreshEnvironment();
            // 검사에서 읽은 이벤트 기록으로 사건도 다시 엮어 둡니다(왼쪽 메뉴에 미조치 건수 표시).
            if (!a.Cancelled && EventLogs.LastSignals != null && Theme.OnWindows) { eventSignals = new List<Signal>(EventLogs.LastSignals); eventSignalsAt = DateTime.Now; AddStateSignals(eventSignals, a.Hardening); RebuildIncidents(); }
        }

        /// <summary>첫 화면의 문제 목록과 점수·개수를 결과대로 다시 그립니다(조치를 되돌린 뒤에도 씀).</summary>
        void FillThreatList(AuditResult a)
        {
            threatList.BeginUpdate();
            threatList.Items.Clear();
            foreach (ThreatItem t in a.Threats)
            {
                ListViewItem it = new ListViewItem("");
                for (int k = 0; k < 6; k++) it.SubItems.Add("");
                it.Tag = t;
                FillThreatRow(it);
                threatList.Items.Add(it);
            }
            threatList.EndUpdate();
            if (a.Cancelled) Empty(threatList, I18n.T("검사를 도중에 멈췄습니다"), I18n.T("멈추기 전까지 발견한 문제는 없습니다. 다시 검사하면 처음부터 확인합니다."));
            else Empty(threatList, I18n.T("발견한 문제가 없습니다"), I18n.T("위험·주의 판정이 하나도 없습니다. 양호한 항목까지 보려면 '전체 결과'를 누르세요."));
            RefreshAuditHeader();
            RefreshRemedyBar();
        }

        /// <summary>검사 결과에서 '지금 상태' 신호를 뽑습니다(백신 꺼짐, 원격 데스크톱 켜짐).</summary>
        static void AddStateSignals(List<Signal> list, IList<HardeningItem> items)
        {
            if (items == null) return;
            foreach (HardeningItem h in items)
            {
                Signal s = null;
                if (h.Id == "av" && h.Status == CheckStatus.Bad) s = new Signal(SignalKind.ProtectionOff, DateTime.Now, "av", I18n.T("실시간 보호가 켜진 백신 없음"));
                else if (h.Id == "rdp" && (h.Status == CheckStatus.Bad || h.Status == CheckStatus.Caution)) s = new Signal(SignalKind.RemoteOpen, DateTime.Now, "rdp", I18n.T("원격 데스크톱 켜져 있음"));
                if (s == null) continue;
                s.State = true;
                list.Add(s);
            }
        }

        ThreatItem SelectedThreat()
        {
            return threatList.SelectedItems.Count == 0 ? null : (ThreatItem)threatList.SelectedItems[0].Tag;
        }

        void ShowThreatDetail()
        {
            ThreatItem t = SelectedThreat();
            if (t == null) return;
            UsageLog.Add("detail", UsageLog.Name(t.Category) ?? UsageLog.Other, "verdict=" + (t.Verdict == Verdict.Danger ? 2 : 1));
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("판정: ")).Append(Labels.Of(t.Verdict)).Append(I18n.T("\r\n구분: ")).Append(t.Category).Append(I18n.T("\r\n항목: ")).Append(t.Title).Append(I18n.T("\r\n\r\n내용:\r\n"));
            foreach (string part in (t.Detail ?? "").Split(new string[] { " / " }, StringSplitOptions.RemoveEmptyEntries)) sb.Append("  · ").Append(part.Trim()).Append("\r\n");
            if (!string.IsNullOrEmpty(t.Advice)) sb.Append(I18n.T("\r\n권장 조치:\r\n  ")).Append(t.Advice).Append("\r\n");
            if (t.Setting != null && !string.IsNullOrEmpty(t.Setting.Plain)) sb.Append("\r\n").Append(I18n.T("쉬운 말 풀이\r\n")).Append("  ").Append(t.Setting.Plain.Replace("\r\n", "\r\n  ")).Append("\r\n");
            if (!t.Resolved) sb.Append("\r\n").Append(I18n.T("조치 방식: ")).Append(Remedy.RowLabel(t)).Append("\r\n");
            if (t.Techniques.Count > 0)
            {
                sb.Append(I18n.T("\r\n악용 수법(MITRE ATT&CK):\r\n"));
                foreach (AttackTechnique tech in t.Techniques)
                    sb.Append("  · ").Append(tech.Id).Append(" — ").Append(tech.Korean).Append(" [").Append(tech.Tactic).Append("]\r\n    ").Append(tech.Url).Append("\r\n");
            }
            if (t.File != null)
            {
                FileCheckResult r = t.File;
                sb.Append(I18n.T("\r\n파일: ")).Append(r.Path).Append(I18n.T("\r\n크기: ")).Append(r.Size.ToString("N0")).Append(I18n.T(" 바이트\r\nSHA-256: ")).Append(r.Sha256 ?? I18n.T("확인 불가"))
                  .Append(I18n.T("\r\n서명: ")).Append(Labels.Of(r.Signature)).Append(r.Signer == null ? "" : " — " + r.Signer)
                  .Append("\r\nDefender: ").Append(Labels.Of(r.Defender)).Append(" · AMSI: ").Append(Labels.Of(r.Amsi)).Append("\r\n");
                if (r.FromInternet) sb.Append(I18n.T("출처: 인터넷에서 받은 파일")).Append(string.IsNullOrEmpty(r.InternetSource) ? "" : " — " + r.InternetSource).Append("\r\n");
            }
            ShowText(I18n.T("상세 내용"), sb.ToString());
        }

        void OpenThreatAction()
        {
            ThreatItem t = SelectedThreat();
            if (t == null) { Info(I18n.T("목록에서 항목을 먼저 고르세요.")); return; }
            try
            {
                if (t.Setting != null)
                {
                    if (string.IsNullOrEmpty(t.Setting.OpenCommand)) tabs.SelectedTab = hardeningPage;
                    else Hardening.Open(t.Setting.OpenCommand);
                }
                else if (t.Autorun != null) tabs.SelectedTab = autorunPage;
                else if (t.Proc != null) tabs.SelectedTab = perfPage;
                else if (t.File != null) OpenInExplorer(t.File.Path);
                else tabs.SelectedTab = browserPage;
            }
            catch (Exception e) { Warn(I18n.T("열지 못했습니다: ") + e.Message); }
        }

        /// <summary>발견 항목 한 행의 글자와 색을 지금 상태(해결 여부)에 맞춥니다.</summary>
        void FillThreatRow(ListViewItem it)
        {
            ThreatItem t = (ThreatItem)it.Tag;
            it.Text = t.Resolved ? I18n.T("해결") : Labels.Of(t.Verdict);
            it.SubItems[1].Text = t.Category;
            it.SubItems[2].Text = t.Resolved ? "✔ " + t.Resolution : Remedy.RowLabel(t);
            it.SubItems[3].Text = t.Title;
            it.SubItems[4].Text = t.Detail;
            // 칸이 좁으니 번호만 보여 줍니다. 뜻은 행을 두 번 눌러 여는 상세 창에 있습니다.
            it.SubItems[5].Text = t.Techniques.Count == 0 ? "" : string.Join(", ", t.Techniques.ConvertAll(delegate(AttackTechnique at) { return at.Id; }).ToArray());
            it.SubItems[6].Text = t.Advice ?? "";
            it.BackColor = t.Resolved ? Theme.Card : RowColor(t.Verdict);
            it.ForeColor = t.Resolved ? Theme.InkSoft : Theme.Ink;
            if (t.Resolved) it.Checked = false;
        }

        /// <summary>첫 화면 위쪽(점수·개수·요약)을 지금의 검사 결과에 맞춥니다. 조치로 항목이 해결되면 다시 부릅니다.</summary>
        void RefreshAuditHeader()
        {
            AuditResult a = lastAudit;
            if (a == null) return;
            Color tone = a.Cancelled ? Theme.Silver : a.DangerCount > 0 ? Theme.BadOnNavy : a.CautionCount > 0 ? Theme.Gold : Theme.GoodOnNavy;
            if (a.Cancelled) { scoreTexts = null; scoreLabel.Text = Lang.T("검사를 취소했습니다(중간 결과)"); }
            else
            {
                string head, counts, resolved;
                if (Lang.English)
                {
                    head = "Score " + a.Score + " — ";
                    counts = Lang.T(a.Grade) + " · Danger " + a.DangerCount + " · Caution " + a.CautionCount;
                    resolved = a.ResolvedCount > 0 ? " · Resolved " + a.ResolvedCount : "";
                }
                else
                {
                    head = I18n.T("종합 ") + a.Score + I18n.T("점 — ");
                    counts = a.Grade + I18n.T(" · 위험 ") + a.DangerCount + I18n.T(" · 주의 ") + a.CautionCount;
                    resolved = a.ResolvedCount > 0 ? I18n.T(" · 해결 ") + a.ResolvedCount : "";
                }
                List<string> texts = new List<string>();
                texts.Add(head + counts + resolved);
                texts.Add(counts + resolved);
                if (resolved.Length > 0) texts.Add(counts);
                scoreTexts = texts.ToArray();
                // 같은 글이면 TextChanged가 일어나지 않으므로, 자리를 다시 잡도록 한 번 비웠다가 넣습니다.
                if (scoreLabel.Text == scoreTexts[0]) scoreLabel.Text = "";
                scoreLabel.Text = scoreTexts[0];
            }
            scoreLabel.ForeColor = tone;
            scoreRing.Show(a.Cancelled ? -1 : a.Score, tone);
            auditStatus.Text = SummaryLine(a);
            RefreshRemedyBar();
        }

        /// <summary>검사 결과 한 줄 요약. 영어 화면에서는 같은 내용을 영어로 씁니다.</summary>
        static string SummaryLine(AuditResult a)
        {
            if (!Lang.English) return Auditor.Summary(a);
            double sec = Math.Max(0, (a.Finished - a.Started).TotalSeconds);
            return Lang.T(a.ModeText) + (a.Cancelled ? " cancelled" : " done") + " — Danger " + a.DangerCount + " · Caution " + a.CautionCount + (a.ResolvedCount > 0 ? " · Resolved " + a.ResolvedCount : "")
                + " · " + a.FilesChecked.ToString("N0") + " files · " + a.Autoruns.Count + " startup entries · " + a.Hardening.Count + " settings"
                + " · " + (sec >= 90 ? (sec / 60).ToString("0.0") + " min" : sec.ToString("0") + " s")
                + (a.Cancelled ? " · stopped early, so no score" : a.Score >= 0 ? " · Score " + a.Score + " (" + Lang.T(a.Grade) + ")" : "");
        }

        AllowList allowList;
        AllowList Allow { get { return allowList ?? (allowList = new AllowList(Program.DataDir)); } }

        /// <summary>
        /// 발견한 문제를 조치합니다. allDanger면 위험 판정 전부, 아니면 체크한 항목.
        /// 파일은 격리, 자동 실행은 끄기, 실행 중인 프로그램은 끝내고 격리. 설정·브라우저는 바꿀 화면을 열어 줍니다.
        /// </summary>
        void RemediateThreats(bool allDanger)
        {
            if (lastAudit == null) { Info(I18n.T("먼저 검사를 실행하세요.")); return; }
            List<ListViewItem> auto = new List<ListViewItem>(), manual = new List<ListViewItem>();
            List<string> choice = new List<string>();     // 쓰는 방식에 따라 그대로 둘 수도 있어 '모두 조치'에서 뺀 항목
            foreach (ListViewItem it in threatList.Items)
            {
                ThreatItem t = (ThreatItem)it.Tag;
                if (t.Resolved) continue;
                if (!(allDanger ? t.Verdict == Verdict.Danger : it.Checked)) continue;
                if (allDanger && Remedy.IsUsageChoice(t)) { choice.Add(t.Title); continue; }
                if (Remedy.IsAutomatic(Remedy.KindOf(t))) auto.Add(it); else manual.Add(it);
            }
            string choiceNote = choice.Count == 0 ? "" : I18n.T("\r\n쓰는 방식에 따라 그대로 두는 것이 맞을 수 있는 ") + choice.Count + I18n.T("개 항목은 뺐습니다. 조치하려면 그 항목을 직접 체크하고 '체크한 항목 조치'를 누르세요.\r\n  · ") + string.Join("\r\n  · ", choice.ToArray());
            if (auto.Count == 0 && manual.Count == 0)
            {
                if (choice.Count > 0) { Info(I18n.T("한꺼번에 조치할 위험 판정 항목이 없습니다.") + choiceNote); return; }
                Info(allDanger ? I18n.T("조치할 위험 판정 항목이 없습니다.\r\n주의 항목은 직접 확인한 뒤 체크해서 '체크한 항목 조치'나 '체크한 항목 허용'을 누르세요.")
                               : I18n.T("조치할 항목을 먼저 체크하세요."));
                return;
            }
            if (auto.Count == 0) { OpenManual(manual); return; }

            StringBuilder plan = new StringBuilder();
            int shown = 0;
            bool needAdmin = false;
            foreach (ListViewItem it in auto)
            {
                ThreatItem st = (ThreatItem)it.Tag;
                if (Remedy.KindOf(st) == RemedyKind.FixSetting && SettingFix.NeedsAdmin(st.Setting.Id) && !env.IsAdmin) needAdmin = true;
            }
            foreach (ListViewItem it in auto)
            {
                ThreatItem t = (ThreatItem)it.Tag;
                if (shown++ < 15)
                {
                    plan.Append("  · ").Append(Remedy.Describe(Remedy.KindOf(t))).Append(": ").Append(t.Title).Append("\r\n");
                    if (Remedy.KindOf(t) == RemedyKind.FixSetting) plan.Append("      ").Append(SettingFix.Describe(t.Setting.Id)).Append("\r\n");
                    string effect = Remedy.Effect(t);
                    if (effect.Length > 0) plan.Append("      ").Append(effect).Append("\r\n");
                }
            }
            if (auto.Count > 15) plan.Append(I18n.T("  … 외 ")).Append(auto.Count - 15).Append(I18n.T("개\r\n"));
            // '하나씩 살펴보기'에서는 그 창이 이미 무엇이 달라지는지 보여 주고 [조치하기]를 눌렀으므로 다시 묻지 않습니다.
            if (!reviewing && !Ask(I18n.T("아래 ") + auto.Count + I18n.T("개 항목을 조치합니다.\r\n\r\n") + plan
                + I18n.T("\r\n조치한 뒤 불편해지면 왼쪽 메뉴 '조치·복구'에서 한꺼번에 되돌릴 수 있습니다.")
                + choiceNote
                + (needAdmin ? I18n.T("\r\nPC 설정을 바꾸는 데 관리자 권한이 필요해 Windows 승인 창이 한 번 뜹니다.") : "")
                + (manual.Count > 0 ? I18n.T("\r\n직접 바꿔야 하는 항목 ") + manual.Count + I18n.T("개(PC 설정·브라우저)는 이 조치에 포함되지 않습니다.") : "")
                + I18n.T("\r\n\r\n계속할까요?"))) return;

            StringBuilder failed = new StringBuilder();
            int done = 0;
            DateTime began = DateTime.Now.AddSeconds(-1);
            List<ListViewItem> settingRows = new List<ListViewItem>();
            Cursor = Cursors.WaitCursor;
            threatList.BeginUpdate();
            try
            {
                Dictionary<string, string> handled = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);   // 같은 파일이 두 행에 있을 때
                foreach (ListViewItem it in auto)
                {
                    ThreatItem t = (ThreatItem)it.Tag;
                    if (Remedy.KindOf(t) == RemedyKind.FixSetting) { settingRows.Add(it); continue; }    // PC 설정은 아래에서 한꺼번에
                    string msg;
                    string path = t.File == null ? null : t.File.Path;
                    if (path != null && handled.ContainsKey(path) && Remedy.KindOf(t) == RemedyKind.Quarantine)
                    {
                        t.Resolved = true; t.Resolution = handled[path];
                        FillThreatRow(it); done++;
                        continue;
                    }
                    RemedyKind kind = Remedy.KindOf(t);
                    if (Remedy.Apply(t, quarantine, out msg))
                    {
                        if (kind == RemedyKind.DisableAutorun || kind == RemedyKind.DisableAndQuarantine) NoteAutorun(t.Autorun, false);
                        if (path != null) handled[path] = t.Resolution;
                        FillThreatRow(it);
                        done++;
                    }
                    else failed.Append("  · ").Append(t.Title).Append(" — ").Append(msg).Append("\r\n");
                }
            }
            finally { threatList.EndUpdate(); Cursor = Cursors.Default; }

            if (settingRows.Count > 0)
            {
                List<HardeningItem> targets = new List<HardeningItem>();
                foreach (ListViewItem it in settingRows) targets.Add(((ThreatItem)it.Tag).Setting);
                Dictionary<string, FixOutcome> fixedNow = RunSettingFixes(targets);     // 다시 점검해 해결 표시와 점수까지 맞춤
                foreach (HardeningItem h in targets)
                {
                    FixOutcome o;
                    if (fixedNow.TryGetValue(h.Id, out o) && o.Ok) done++;
                    else failed.Append("  · ").Append(h.Title).Append(" — ").Append(o == null ? I18n.T("결과 없음") : o.Message).Append("\r\n");
                }
            }

            Remedy.Rescore(lastAudit);
            RefreshAuditHeader();
            MarkRecentActions(began);          // 방금 조치한 것을 '조치·복구' 목록에 미리 체크해 둠
            ShowAutoruns(lastAudit.Autoruns, false, lastAudit.NewAutoruns);

            UsageLog.Add(UsageLog.Remedy, allDanger ? "all-risk" : "checked", "done=" + done + ";failed=" + CountLines(failed) + ";manual=" + manual.Count + ";score=" + lastAudit.Score);
            string result = I18n.T("조치 완료 ") + done + I18n.T("개 · 종합 ") + lastAudit.Score + I18n.T("점(") + lastAudit.Grade + ")"
                + (failed.Length > 0 ? I18n.T("\r\n\r\n조치하지 못한 항목:\r\n") + failed : "")
                + (manual.Count > 0 ? I18n.T("\r\n\r\n직접 바꿔야 하는 항목이 ") + manual.Count + I18n.T("개 남았습니다. 그 항목을 체크하고 '체크한 항목 조치'를 누르면 바꿀 화면을 엽니다.") : "")
                + (done > 0 ? I18n.T("\r\n\r\n불편해지면 왼쪽 메뉴 '조치·복구'로 가세요. 방금 조치한 것을 미리 체크해 두었으니 [체크한 항목 되돌리기]만 누르면 됩니다.") : "");
            if (reviewing && failed.Length == 0) { status.Text = I18n.T("조치 완료 ") + done + I18n.T("개 · 종합 ") + lastAudit.Score + I18n.T("점(") + lastAudit.Grade + ")"; return; }
            if (result.Length > 700) ShowText(I18n.T("조치 결과"), result); else Info(result);
        }

        static int CountLines(StringBuilder sb)
        {
            int n = 0;
            for (int i = 0; i < sb.Length; i++) if (sb[i] == '\n') n++;
            return n;
        }

        /// <summary>이 프로그램이 대신 바꾸지 않는 항목(PC 설정·브라우저 등): 바꿀 화면을 열어 줍니다.</summary>
        void OpenManual(List<ListViewItem> manual)
        {
            ThreatItem first = (ThreatItem)manual[0].Tag;
            if (Remedy.WayOf(first) == Remedy.Way.Review)
            {
                // 바꿀 설정이 없는 기록 항목: 풀이를 보여 줍니다.
                threatList.SelectedItems.Clear();
                manual[0].Selected = true;
                ShowThreatDetail();
                return;
            }
            string note = manual.Count > 1 ? I18n.T("\r\n\r\n직접 바꿔야 하는 항목이 ") + manual.Count + I18n.T("개입니다. 한 번에 하나씩 엽니다. 지금은 첫 항목을 엽니다.") : "";
            if (!Ask("'" + first.Title + I18n.T("'은(는) 이 프로그램이 대신 바꾸지 않습니다. 바꿀 화면을 열까요?\r\n\r\n안내: ") + (first.Advice ?? "")
                + I18n.T("\r\n\r\n바꾼 뒤 검사를 다시 하면 해결로 바뀝니다. 알고 그대로 둘 항목이면 '체크한 항목 허용'을 쓰세요.") + note)) return;
            threatList.SelectedItems.Clear();
            manual[0].Selected = true;
            OpenThreatAction();
        }

        Button reputationLink;
        /// <summary>시험할 때 가짜 조회기로 바꿔 끼울 수 있게 둔 자리. 평소에는 null이고 실제 통신을 씁니다.</summary>
        internal IHashLookup ReputationSource { get; set; }

        /// <summary>
        /// 주의·위험 파일의 SHA-256을 공개 평판 서비스에 조회합니다(선택 기능). 보내기 전에 무엇을 어디로 보내는지 보여 주고 승인을 받습니다.
        /// 조회 결과는 항목의 내용에 덧붙이기만 하고 판정은 바꾸지 않습니다. 알려진 파일로 나온 항목을 허용할지는 사용자가 정합니다.
        /// </summary>
        void LookupReputation()
        {
            if (lastAudit == null) { Info(I18n.T("먼저 검사를 실행하세요.")); return; }
            List<ThreatItem> targets = new List<ThreatItem>();
            foreach (ThreatItem t in lastAudit.Threats)
                if (!t.Resolved && t.File != null && Reputation.IsSha256(t.File.Sha256) && targets.Count < 50) targets.Add(t);
            if (targets.Count == 0) { Info(I18n.T("평판을 조회할 파일 항목이 없습니다. (주의·위험으로 나온 파일만 조회합니다.)")); return; }
            if (!Ask(I18n.T("주의·위험 파일 ") + targets.Count + I18n.T("개의 SHA-256 값을 ") + Reputation.Host + "(" + Reputation.Service + I18n.T(")로 보내 알려진 파일인지 조회합니다.\r\n\r\n")
                + I18n.T("보내는 것은 해시 값뿐입니다. 파일 내용, 파일 이름, 경로는 보내지 않습니다.\r\n계속할까요?"))) return;
            IHashLookup source = ReputationSource ?? new HttpHashLookup();
            RunBusy(I18n.T("평판 조회"), delegate
            {
                List<HashInfo> found = new List<HashInfo>();
                foreach (ThreatItem t in targets) found.Add(source.Lookup(t.File.Sha256));
                return found;
            }, delegate(object r)
            {
                List<HashInfo> found = (List<HashInfo>)r;
                int known = 0, unknown = 0, failed = 0;
                string firstError = null;
                List<ThreatItem> candidates = new List<ThreatItem>();
                for (int i = 0; i < targets.Count && i < found.Count; i++)
                {
                    HashInfo info = found[i];
                    ThreatItem t = targets[i];
                    if (info.Error != null) { failed++; if (firstError == null) firstError = info.Error; continue; }
                    string note = Reputation.Describe(info);
                    if ((t.Detail ?? "").IndexOf(note, StringComparison.Ordinal) < 0) t.Detail = (string.IsNullOrEmpty(t.Detail) ? "" : t.Detail + " / ") + note;
                    if (!info.Known) { unknown++; continue; }
                    known++;
                    string why;
                    if (Reputation.LooksKnownGood(info) && t.Verdict != Verdict.Danger && Remedy.CanAllow(t, out why)) candidates.Add(t);
                }
                ShowAudit(lastAudit);
                string summary = I18n.T("조회 ") + targets.Count + I18n.T("개: 알려진 파일 목록에 있음 ") + known + I18n.T("개, 없음 ") + unknown + I18n.T("개") + (failed > 0 ? I18n.T(", 실패 ") + failed + I18n.T("개 (") + firstError + ")" : "") + ".\r\n"
                    + I18n.T("목록에 있다는 것은 널리 배포된 파일이라는 뜻이고, 안전하다는 보증은 아닙니다. 목록에 없다고 해서 위험하다는 뜻도 아닙니다.");
                if (candidates.Count == 0) { Info(summary); return; }
                if (!Ask(summary + I18n.T("\r\n\r\n주의 항목 가운데 알려진 파일로 나온 ") + candidates.Count + I18n.T("개를 허용 목록에 넣을까요? (다음 검사부터 문제로 세지 않습니다. 허용 목록에서 언제든 취소할 수 있습니다.)"))) return;
                try
                {
                    foreach (ThreatItem t in candidates)
                    {
                        if (string.IsNullOrEmpty(t.Key)) t.Key = Remedy.KeyOf(t);
                        Allow.Add(t.Key, I18n.Canon(t.Category) + " | " + I18n.Canon(t.Title));
                        lastAudit.Threats.Remove(t);
                        lastAudit.Allowed.Add(t);
                    }
                }
                catch (Exception e) { Warn(I18n.T("허용 목록에 저장하지 못했습니다: ") + e.Message); }
                Remedy.Rescore(lastAudit);
                ShowAudit(lastAudit);
            });
        }

        /// <summary>체크한 항목을 허용 목록에 넣습니다. 다음 검사부터 문제로 세지 않습니다.</summary>
        void AllowChecked()
        {
            if (lastAudit == null) { Info(I18n.T("먼저 검사를 실행하세요.")); return; }
            List<ListViewItem> sel = new List<ListViewItem>();
            StringBuilder refused = new StringBuilder();
            foreach (ListViewItem it in threatList.Items)
            {
                ThreatItem t = (ThreatItem)it.Tag;
                if (!it.Checked || t.Resolved) continue;
                string why;
                if (Remedy.CanAllow(t, out why)) sel.Add(it);
                else refused.Append("  · ").Append(t.Title).Append(" — ").Append(why).Append("\r\n");
            }
            if (sel.Count == 0)
            {
                Info(refused.Length > 0 ? I18n.T("허용할 수 없는 항목입니다.\r\n\r\n") + refused : I18n.T("허용할 항목을 먼저 체크하세요.\r\n직접 설치했거나 출처를 아는 항목만 허용하세요."));
                return;
            }
            StringBuilder names = new StringBuilder();
            int shown = 0, danger = 0;
            foreach (ListViewItem it in sel)
            {
                ThreatItem t = (ThreatItem)it.Tag;
                if (t.Verdict == Verdict.Danger) danger++;
                if (shown++ < 15) names.Append("  · [").Append(Labels.Of(t.Verdict)).Append("] ").Append(t.Title).Append("\r\n");
            }
            if (sel.Count > 15) names.Append(I18n.T("  … 외 ")).Append(sel.Count - 15).Append(I18n.T("개\r\n"));
            // '하나씩 살펴보기'에서 주의 항목을 [문제 아님]으로 넘길 때는 다시 묻지 않습니다(위험 판정은 한 번 더 확인).
            if (!(reviewing && danger == 0) && !Ask(I18n.T("아래 ") + sel.Count + I18n.T("개 항목을 허용합니다. 다음 검사부터 문제로 세지 않습니다.\r\n\r\n") + names
                + (danger > 0 ? I18n.T("\r\n이 중 ") + danger + I18n.T("개는 위험 판정입니다. 직접 만든 파일이거나 출처가 확실할 때만 허용하세요.\r\n") : "")
                + I18n.T("\r\n파일은 내용으로 기억하므로, 파일 내용이 바뀌면 다시 표시됩니다. '허용 목록'에서 언제든 취소할 수 있습니다.\r\n\r\n계속할까요?"))) return;
            try
            {
                foreach (ListViewItem it in sel)
                {
                    ThreatItem t = (ThreatItem)it.Tag;
                    if (string.IsNullOrEmpty(t.Key)) t.Key = Remedy.KeyOf(t);
                    Allow.Add(t.Key, I18n.Canon(t.Category) + " | " + I18n.Canon(t.Title));
                    lastAudit.Threats.Remove(t);
                    lastAudit.Allowed.Add(t);
                    threatList.Items.Remove(it);
                }
            }
            catch (Exception e) { Warn(I18n.T("허용 목록에 저장하지 못했습니다: ") + e.Message); }
            UsageLog.Add(UsageLog.Allow, reviewing ? "review" : "checked", "n=" + sel.Count + ";risk=" + danger);
            Remedy.Rescore(lastAudit);
            RefreshAuditHeader();
            if (refused.Length > 0) Info(I18n.T("아래 항목은 허용하지 않았습니다.\r\n\r\n") + refused);
        }

        /// <summary>허용 목록을 보여 주고, 고른 항목의 허용을 취소할 수 있게 합니다.</summary>
        void ShowAllowList()
        {
            using (Form f = new Form())
            {
                f.Text = I18n.T("허용 목록");
                f.Font = Font;
                f.Icon = Icon;
                f.StartPosition = FormStartPosition.CenterParent;
                f.ClientSize = new Size(S(820), S(420));
                f.MinimizeBox = false;
                f.ShowInTaskbar = false;
                f.BackColor = Theme.Page;
                f.Padding = new Padding(S(14), S(10), S(14), S(8));
                Theme.TitleBar(f);
                ListView v = Grid(true, I18n.T("허용한 때"), 130, I18n.T("항목"), 620);
                FlowLayoutPanel bar = Bar(DockStyle.Bottom);
                Label note = Lbl("");
                EventHandler fill = delegate
                {
                    v.Items.Clear();
                    foreach (AllowEntry e in Allow.List())
                    {
                        ListViewItem it = new ListViewItem(e.When == DateTime.MinValue ? "" : e.When.ToString("yyyy-MM-dd HH:mm"));
                        it.SubItems.Add(string.IsNullOrEmpty(e.Label) ? e.Key : I18n.Show(e.Label));
                        it.ToolTipText = e.Key;
                        it.Tag = e;
                        v.Items.Add(it);
                    }
                    note.Text = v.Items.Count == 0 ? I18n.T("허용한 항목이 없습니다.") : I18n.T("허용한 항목 ") + v.Items.Count + I18n.T("개. 허용을 취소하면 다음 검사부터 다시 표시됩니다.");
                };
                bar.Controls.Add(Btn(I18n.T("체크한 항목 허용 취소"), delegate
                {
                    int n = 0;
                    try
                    {
                        foreach (ListViewItem it in v.Items) if (it.Checked && Allow.Remove(((AllowEntry)it.Tag).Key)) n++;
                    }
                    catch (Exception e) { Warn(I18n.T("저장하지 못했습니다: ") + e.Message); }
                    if (n == 0) { Info(I18n.T("취소할 항목을 먼저 체크하세요.")); return; }
                    fill(null, EventArgs.Empty);
                }));
                bar.Controls.Add(Btn(I18n.T("닫기"), delegate { f.Close(); }));
                bar.Controls.Add(note);
                v.BorderStyle = BorderStyle.None;
                f.Controls.Add(InCard(v, DockStyle.Fill, 0));
                f.Controls.Add(bar);
                fill(null, EventArgs.Empty);
                Lang.Apply(f);
                f.ShowDialog(this);
            }
        }

        /// <summary>
        /// 이전 버전의 자가 진단이 임시 폴더에 남긴 시험 파일이 있으면 지울지 묻습니다.
        /// 남아 있으면 검사할 때마다 위험·주의로 잡혀 점수를 깎습니다.
        /// </summary>
        void OfferStaleCleanup()
        {
            if (UiChecking) return;
            List<string> stale = Remedy.FindStaleTestFolders();
            if (stale.Count == 0) return;
            if (!Ask(I18n.T("이전 버전의 자가 진단이 남긴 시험 파일 폴더가 있습니다.\r\n\r\n  · ") + string.Join("\r\n  · ", stale.ToArray())
                + I18n.T("\r\n\r\n서명이 깨진 시험용 실행 파일 등이 들어 있어, 그대로 두면 검사에서 위험·주의로 잡힙니다. 시험용이라 지워도 됩니다.\r\n\r\n지울까요?"))) return;
            int files = 0, left = 0;
            foreach (string dir in stale)
            {
                try { files += Remedy.DeleteFolder(dir); } catch { }
                if (Directory.Exists(dir)) left++;
            }
            Info(I18n.T("시험 파일 ") + files + I18n.T("개를 지웠습니다.") + (left > 0 ? I18n.T("\r\n지우지 못한 폴더가 ") + left + I18n.T("개 있습니다(다른 프로그램이 쓰는 중일 수 있습니다).") : ""));
        }

        void SaveAuditReport()
        {
            if (lastAudit == null) { Info(I18n.T("먼저 검사를 실행하세요.")); return; }
            using (SaveFileDialog d = new SaveFileDialog())
            {
                d.Filter = I18n.T("HTML 파일 (*.html)|*.html|텍스트 파일 (*.txt)|*.txt");
                d.FileName = I18n.T("보안점검-") + lastAudit.Started.ToString("yyyyMMdd-HHmm") + ".html";
                if (d.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    bool txt = d.FileName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase);
                    File.WriteAllText(d.FileName, txt ? Auditor.ToText(lastAudit) : Auditor.ToHtml(lastAudit), new UTF8Encoding(true));
                    Info(I18n.T("저장했습니다: ") + d.FileName);
                }
                catch (Exception e) { Warn(I18n.T("저장하지 못했습니다: ") + e.Message); }
            }
        }
    }
}
