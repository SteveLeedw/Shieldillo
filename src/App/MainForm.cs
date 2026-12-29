// 화면의 뼈대와, 처음부터 있던 탭(파일 직접 점검 / 보안 프로그램 / 격리함 / 환경).
// 새 탭은 MainForm.*.cs 파일에 나눠 두었습니다: 점검(첫 화면), 실시간 감시, 성능, 자동 실행, PC 설정, 브라우저.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class MainForm : Form
    {
        AppConfig config;
        EnvironmentInfo env;
        QuarantineStore quarantine;

        TabControl tabs;
        // 보안 프로그램 탭
        ListView programList; CheckBox securityOnly; Label programCount;
        List<InstalledProgram> programs = new List<InstalledProgram>();
        // 파일 점검 탭
        ListBox targetList; ListView resultList; ShieldBar progress; Label scanStatus;
        Button startButton, cancelButton; Label envNote;
        BackgroundWorker worker;
        List<FileCheckResult> results = new List<FileCheckResult>();
        Scanner scanner;
        // 환경 점검 탭
        TextBox envBox; CheckBox eicarFileBox;

        public MainForm() : this(0, false) { }

        public MainForm(int startTab, bool startGuard)
        {
            Text = Program.AppName + " " + Program.Version + (Program.DataDirOverride != null ? "  [test data]" : "");
            // 화면 배율(125%, 150% 등)에 맞춰 고정 크기를 키웁니다.
            using (Graphics g = CreateGraphics()) Dpi = g.DpiX / 96f;
            if (Program.ScaleSim > 0f)
            {
                // 배율 흉내: 크기는 그 배율로, 글자는 (흉내 배율 ÷ 실제 배율)만큼 키웁니다.
                Theme.FontSim = Program.ScaleSim / Dpi;
                Dpi = Program.ScaleSim;
                Text += "  [" + (int)Math.Round(Dpi * 100) + "% sim]";
            }
            Theme.Scale = Dpi;
            Font = Fonts.Ui(BaseFontSize);
            BackColor = Theme.Page;
            ForeColor = Theme.Ink;
            // 화면보다 큰 창이 되지 않도록 작업 영역 안으로 맞춥니다.
            Rectangle area = Screen.PrimaryScreen.WorkingArea;
            // 기본 크기는 화면을 다 덮지 않을 만큼만. 사용자가 크기를 바꾸면 그 크기를 기억했다가 다음에 그대로 엽니다.
            int wantW = DefaultWidth, wantH = DefaultHeight;
            ReadSavedSize(new Settings(Path.Combine(Program.DataDir, "settings.txt")).Get("window", null), ref wantW, ref wantH);
            MinimumSize = new Size(Math.Min(S(MinWidth), area.Width - S(40)), Math.Min(S(MinHeight), area.Height - S(40)));
            ClientSize = new Size(Math.Min(S(wantW), area.Width - S(40)), Math.Min(S(wantH), area.Height - S(60)));
            openedSize = ((int)Math.Round(ClientSize.Width / Dpi)) + "," + ((int)Math.Round(ClientSize.Height / Dpi));
            // CenterScreen은 창 핸들이 먼저 만들어지면(배율 계산 등) 작은 기본 크기로 가운데를 잡아 버려
            // 화면이 작은 노트북에서 창이 오른쪽·아래로 넘칩니다. 크기를 정한 뒤 위치를 직접 계산합니다.
            StartPosition = FormStartPosition.Manual;
            Location = new Point(area.X + Math.Max(0, (area.Width - Width) / 2), area.Y + Math.Max(0, (area.Height - Height) / 2));

            config = AppConfig.Load(Program.ConfigDir);
            env = EnvironmentInfo.Detect();
            quarantine = new QuarantineStore(Program.QuarantineDir);

            settings = new Settings(Path.Combine(Program.DataDir, "settings.txt"));
            // 사용 기록(이 PC에만 남김). 화면 점검과 화면 예시에서는 적지 않습니다.
            usageOn = !UiChecking && !Program.Demo;
            if (usageOn) UsageLog.Begin(Program.DataDir, settings.GetBool("usage", true), DateTime.Now, UsageStartDetail());
            Icon appIcon = Assets.AppIcon();
            try { Icon = appIcon ?? SystemIcons.Shield; } catch { }

            // 화면 전환은 왼쪽 메뉴가 합니다. 탭 묶음은 이름표 줄을 숨긴 채 화면을 담는 그릇으로만 씁니다.
            tabs = new PageHost();
            tabs.Dock = DockStyle.Fill;
            TabPage home = BuildHomeTab();
            TabPage guardTab = BuildGuardTab();
            TabPage perf = BuildPerfTab();
            TabPage autorun = BuildAutorunsTab();
            TabPage hardening = BuildHardeningTab();
            TabPage browser = BuildBrowserTab();
            scanPage = BuildScanTab();
            TabPage programsTab = BuildProgramsTab();
            TabPage quarantineTab = BuildActionsTab();
            TabPage environment = BuildEnvironmentTab();
            piiTracker = new PiiTracker(Program.Demo && !Theme.OnWindows ? null : Program.DataDir);
            // '개인정보 아님'으로 확인해 둔 파일 목록(검사 결과·알아 두기·이동 알림에서 뺌)
            PiiOk.Shared = new PiiOk(Program.Demo && !Theme.OnWindows ? null : Program.DataDir);
            TabPage piiTab = BuildPiiTab();
            TabPage incidentTab = BuildIncidentTab();
            foreach (TabPage page in new TabPage[] { home, guardTab, autorun, hardening, browser, perf, scanPage, programsTab, quarantineTab, environment, piiTab, incidentTab })
            {
                page.UseVisualStyleBackColor = false;
                page.BackColor = Theme.Page;
                page.Padding = new Padding(S(18), page == home ? S(16) : S(4), S(18), S(8));
                if (page != home)
                {
                    PageHeader head = new PageHeader(Font);
                    head.Text = page.Text;
                    head.Description = DescribePage(page.Text);
                    head.Dock = DockStyle.Top;
                    page.Controls.Add(head);    // 마지막에 넣은 것이 가장 위에 놓입니다
                }
                tabs.TabPages.Add(page);
            }
            Controls.Add(tabs);
            status = new Label();
            status.Dock = DockStyle.Bottom;
            status.Height = Math.Max(S(26), Font.Height + S(10));
            status.TextAlign = ContentAlignment.MiddleLeft;
            status.Padding = new Padding(S(18), 0, 0, 0);
            status.AutoEllipsis = true;
            status.BackColor = Theme.Card;
            status.ForeColor = Theme.InkSoft;
            status.Paint += delegate(object o, PaintEventArgs pe) { using (Pen line = new Pen(Theme.Line)) pe.Graphics.DrawLine(line, 0, 0, status.Width, 0); };
            Controls.Add(status);
            Theme.TitleBar(this);
            Controls.Add(BuildSidebar(
                I18n.T("검사"), home, scanPage,
                I18n.T("방어"), guardTab, piiTab, incidentTab, quarantineTab,
                I18n.T("점검 항목"), autorun, hardening, browser, programsTab,
                I18n.T("PC 관리"), perf, environment));
            foreach (NavButton nb in navButtons) if (nb.Tag == incidentTab) incidentNav = nb;
            tabs.SelectedIndexChanged += delegate { NotePage(); };
            tabs.SelectedIndexChanged += delegate { SyncNav(); if (tabs.SelectedTab == quarantineTab) RefreshActions(); if (tabs.SelectedTab == incidentTab) RebuildIncidents(); else if (tabs.SelectedTab == piiTab && piiMoveView) ShowPiiMoves(); };
            Lang.Apply(this);
            if (startTab > 0 && startTab < tabs.TabPages.Count) tabs.SelectedIndex = startTab;
            bool demoMoves = Program.Demo && startTab == tabs.TabPages.Count;     // 화면 예시용: 개인정보 화면의 이동 기록 보기
            if (demoMoves) tabs.SelectedIndex = tabs.TabPages.IndexOf(piiTab);
            SyncNav();

            Load += delegate { if (Program.Demo && !Theme.OnWindows) { DemoFill(); DemoTrack(); if (demoMoves) SetPiiView(true); } SyncNav(); MigrateAutoStart(); RefreshPrograms(); RefreshQuarantine(); RefreshEnvironment(); InitGuard(startGuard);
                if (Program.ExitAfterSeconds > 0)
                {
                    Timer quit = new Timer();
                    quit.Interval = Program.ExitAfterSeconds * 1000;
                    quit.Tick += delegate { quit.Stop(); exiting = true; Close(); };
                    quit.Start();
                }
            };
            ResizeEnd += delegate { try { RememberSize(); } catch { } };
            // 창이 뜬 뒤 한가할 때, 검사에 쓰일 코드를 미리 준비해 둡니다(검사가 끝난 뒤 메모리가 돌아오게. Core/Warm.cs 참고).
            Shown += delegate
            {
                if (!usageOn) return;
                UsageLog.Add(UsageLog.Ready, "-", "ms=" + (long)Math.Max(0, (DateTime.Now - Program.StartedAt).TotalMilliseconds));
                NotePage();
                usageTimer = new Timer();
                usageTimer.Interval = 30000;
                usageTimer.Tick += delegate { NoteUsageMemory(); UsageLog.Flush(); };
                usageTimer.Start();
            };
            Shown += delegate
            {
                if (UiChecking || Program.Demo) return;
                System.Threading.Thread warm = new System.Threading.Thread(delegate() { try { System.Threading.Thread.Sleep(3000); Warm.Run(); } catch (Exception) { } });
                warm.IsBackground = true;
                warm.Priority = System.Threading.ThreadPriority.BelowNormal;
                warm.Start();
            };
            Shown += delegate { BeginInvoke((MethodInvoker)delegate
            {
                try
                {
                    if (!Visible || WindowState == FormWindowState.Minimized) return;
                    OfferStaleCleanup();
                    OfferWelcome();
                    string stale = StaleNote();
                    if (stale != null) status.Text = stale;
                    if (Program.PiiFolder != null && Directory.Exists(Program.PiiFolder))
                    {
                        // --pii-folder: 개인정보 화면을 열고 그 폴더를 바로 검사합니다.
                        int at = tabs.TabPages.IndexOf(piiTab);
                        if (at >= 0) tabs.SelectedIndex = at;
                        SyncNav();
                        List<string> only = new List<string>();
                        only.Add(Program.PiiFolder);
                        piiScanSource = "folder";
                        RunPiiScan(only);
                    }
                }
                catch { }
            }); };
            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                // 실시간 감시 중에 창을 닫으면 끝내지 않고 트레이로 내려가 계속 감시합니다. 끝내려면 트레이 아이콘의 '끝내기'.
                if (e.CloseReason == CloseReason.UserClosing && !exiting && guard != null && guard.Running)
                {
                    e.Cancel = true;
                    HideToTray();
                    UsageLog.Add(UsageLog.Tray, "hide", null);
                    UsageLog.Flush();
                    return;
                }
                if (worker != null && worker.IsBusy) worker.CancelAsync();
                if (auditWorker != null && auditWorker.IsBusy) auditWorker.CancelAsync();
                ShutdownGuard();
                if (usageOn) { NoteUsageMemory(); UsageLog.End(DateTime.Now); }
            };
        }

        Settings settings;
        CheckBox usageBox;
        bool usageOn;           // 이번 실행에서 사용 기록을 다루는지(화면 점검·화면 예시에서는 아님). 실제로 적는지는 UsageLog.On
        Timer usageTimer;
        TabPage usagePage;

        string UsageStartDetail()
        {
            return "ver=" + Program.Version + ";scale=" + (int)Math.Round(Dpi * 100) + ";lang=" + Lang.Code + ";admin=" + (env != null && env.IsAdmin ? 1 : 0)
                + ";test=" + (Program.DataDirOverride != null ? 1 : 0);
        }

        /// <summary>지금 보는 화면을 사용 기록에 적습니다(화면 이름은 이 프로그램의 메뉴 이름).</summary>
        void NotePage()
        {
            if (!usageOn || tabs == null) return;
            TabPage now = tabs.SelectedTab ?? (tabs.TabPages.Count > 0 ? tabs.TabPages[0] : null);
            if (now == null || now == usagePage) return;
            usagePage = now;
            UsageLog.AddShown(UsageLog.Page, now.Text, null);
        }

        void NoteUsageMemory()
        {
            try { using (System.Diagnostics.Process me = System.Diagnostics.Process.GetCurrentProcess()) UsageLog.NoteMemory(me.PrivateMemorySize64 / (1024 * 1024)); }
            catch (Exception) { }
        }

        TabPage scanPage;
        Label status;
        bool busy;
        bool exiting;       // 트레이의 '끝내기'로 정말 끝내는 중

        // ---------- 왼쪽 메뉴 ----------

        readonly List<NavButton> navButtons = new List<NavButton>();
        Label navGuard;

        /// <summary>왼쪽 메뉴를 만듭니다. 인수는 묶음 제목(문자열)과 그 아래 화면(TabPage)을 차례로 적습니다.</summary>
        Control BuildSidebar(params object[] items)
        {
            GradientPanel side = new GradientPanel();
            side.Dock = DockStyle.Left;
            side.Width = S(192);
            side.ColorTop = Theme.Navy;
            side.ColorBottom = Theme.NavyDeep;
            side.Bands = GradientPanel.BandsBottom;
            side.BandStart = S(84);
            side.BandWidth = S(20);
            side.BandGap = S(7);
            side.EdgeRight = true;

            // 창 높이에 따라 세 가지 배치를 씁니다: 넉넉함(큰 로고) → 촘촘함(작은 로고, 좁은 줄) → 빠듯함(로고 없이 이름만).
            // 창을 줄여도 아래쪽 '실시간 감시' 표시와 버전·언어가 메뉴에 가리지 않게 하려는 것입니다.
            PictureBox logo = new PictureBox();
            logo.BackColor = Color.Transparent;
            logo.SizeMode = PictureBoxSizeMode.CenterImage;
            Image logoBig = Assets.Logo(S(84)), logoSmall = Assets.Logo(S(52));
            side.Controls.Add(logo);

            WordMark name = new WordMark();
            int cut = Program.AppName.StartsWith("Shield") ? 6 : Program.AppName.Length;
            name.Lead = Program.AppName.Substring(0, cut);
            name.Tail = Program.AppName.Substring(cut);
            Font nameBig = new Font(Font.FontFamily, Font.Size + 7f * Theme.FontSim, FontStyle.Bold), nameSmall = new Font(Font.FontFamily, Font.Size + 5f * Theme.FontSim, FontStyle.Bold);
            name.Font = nameBig;
            side.Controls.Add(name);

            Label tag = new Label();
            tag.Text = I18n.T("PC 보안 점검 · 2차 방패");
            tag.ForeColor = Theme.Steel;
            tag.BackColor = Color.Transparent;
            tag.TextAlign = ContentAlignment.MiddleCenter;
            tag.Font = Font;
            int lineHeight = Math.Max(S(20), Font.Height + S(6));   // 글꼴이 큰 PC에서도 글자가 잘리지 않게
            side.Controls.Add(tag);

            Font glyphFont = null;
            try
            {
                Font f = new Font("Segoe MDL2 Assets", Font.Size + 2f * Theme.FontSim);
                if (f.Name == "Segoe MDL2 Assets") glyphFont = f; else f.Dispose();
            }
            catch { }
            Font caption = new Font(Font.FontFamily, Font.Size - 1f * Theme.FontSim);
            List<Control> rows = new List<Control>();      // 묶음 이름(Label)과 메뉴(NavButton)를 위에서부터 차례로
            foreach (object item in items)
            {
                string title = item as string;
                if (title != null)
                {
                    Label c = new Label();
                    c.Text = title;
                    c.Font = caption;
                    c.ForeColor = Theme.Dim;
                    c.BackColor = Color.Transparent;
                    c.TextAlign = ContentAlignment.BottomLeft;
                    side.Controls.Add(c);
                    rows.Add(c);
                    continue;
                }
                TabPage page = (TabPage)item;
                NavButton b = new NavButton();
                b.Text = page.Text;
                b.Font = Font;
                b.Tag = page;
                b.GlyphFont = glyphFont;
                b.Glyph = GlyphFor(page.Text);
                b.Click += delegate { tabs.SelectedTab = page; };
                side.Controls.Add(b);
                rows.Add(b);
                navButtons.Add(b);
            }
            int captions = 0, navs = 0;
            foreach (Control c in rows) { if (c is NavButton) navs++; else captions++; }
            int footer = lineHeight + S(36);                // 맨 아래 두 줄(실시간 감시 표시, 버전·언어)이 차지하는 높이
            int lastMode = -1, lastWidth = -1;
            EventHandler arrange = delegate
            {
                // mode 0 넉넉함, 1 촘촘함, 2 빠듯함. 들어가는 것 중 가장 넉넉한 배치를 고릅니다.
                int[] top = { S(18), S(8), S(8) }, logoPx = { S(84), S(52), 0 }, nameH = { S(34), S(30), S(30) };
                int[] capH = { S(24), S(19), S(17) }, navH = { S(32), S(28), S(24) };
                int mode = 2;
                for (int m = 0; m < 3; m++)
                {
                    int head = top[m] + (logoPx[m] > 0 ? logoPx[m] + S(4) : 0) + nameH[m] + (m < 2 ? lineHeight : 0) + S(6);
                    if (head + captions * capH[m] + navs * navH[m] + footer <= side.Height) { mode = m; break; }
                }
                if (mode == lastMode && side.Width == lastWidth) return;
                lastMode = mode; lastWidth = side.Width;
                side.SuspendLayout();
                int y = top[mode];
                bool showLogo = logoPx[mode] > 0, showTag = mode < 2;   // Visible을 되읽으면 창이 뜨기 전에는 늘 false라서 따로 둡니다
                logo.Visible = showLogo;
                if (showLogo)
                {
                    logo.Image = mode == 0 ? logoBig : logoSmall;
                    logo.SetBounds((side.Width - logoPx[mode]) / 2, y, logoPx[mode], logoPx[mode]);
                    y += logoPx[mode] + S(4);
                }
                else logo.SetBounds(0, 0, 0, 0);
                name.Font = mode == 0 ? nameBig : nameSmall;
                name.SetBounds(0, y, side.Width, nameH[mode]);
                y += nameH[mode];
                tag.Visible = showTag;
                if (showTag) { tag.SetBounds(0, y, side.Width, lineHeight); y += lineHeight; }
                y += S(6);
                foreach (Control c in rows)
                {
                    if (c is NavButton) { c.SetBounds(0, y, side.Width, navH[mode]); y += navH[mode]; }
                    else { c.SetBounds(S(16), y, side.Width - S(16), capH[mode] - S(2)); y += capH[mode]; }
                }
                side.ResumeLayout();
                side.Invalidate(true);
            };
            side.Resize += arrange;
            arrange(side, EventArgs.Empty);

            Label ver = new Label();
            ver.Text = VersionLine(false);
            ver.Font = caption;
            ver.ForeColor = Theme.Dim;
            ver.BackColor = Color.Transparent;
            ver.TextAlign = ContentAlignment.MiddleLeft;
            ver.SetBounds(S(16), side.Height - S(28), side.Width - S(16), S(22));
            ver.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
            ver.AutoSize = true;
            // 만든 날까지 적으면 오른쪽의 언어 바꾸기와 겹치므로, 여기에는 버전만 적고 만든 날은 마우스를 올리면 나옵니다('환경' 화면에도 있음).
            try { ToolTip verTip = new ToolTip(); verTip.SetToolTip(ver, VersionLine(true)); } catch { }
            side.Controls.Add(ver);

            // 언어 바꾸기: 지금 한국어면 'English', 영어면 '한국어'라고 보입니다.
            Label lang = new Label();
            lang.Text = Lang.English ? "한국어" : "English";
            lang.Font = caption;
            lang.ForeColor = Theme.Steel;
            lang.BackColor = Color.Transparent;
            lang.TextAlign = ContentAlignment.MiddleRight;
            lang.Cursor = Cursors.Hand;
            lang.SetBounds(side.Width - S(84), side.Height - S(28), S(70), S(22));
            lang.Anchor = AnchorStyles.Right | AnchorStyles.Bottom;
            lang.MouseEnter += delegate { lang.ForeColor = Theme.GoldLight; };
            lang.MouseLeave += delegate { lang.ForeColor = Theme.Steel; };
            lang.Click += delegate { SwitchLanguage(!Lang.English); };
            side.Controls.Add(lang);

            navGuard = new Label();
            navGuard.BackColor = Color.Transparent;
            navGuard.TextAlign = ContentAlignment.MiddleLeft;
            navGuard.Font = Font;
            navGuard.SetBounds(S(16), side.Height - S(30) - lineHeight, side.Width - S(16), lineHeight);
            navGuard.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
            navGuard.Cursor = Cursors.Hand;
            navGuard.Click += delegate { tabs.SelectedTab = guardPage; };
            side.Controls.Add(navGuard);
            ShowGuardIndicator(false);
            return side;
        }

        /// <summary>화면 제목 아래에 적는 한 줄 설명.</summary>
        static string DescribePage(string pageText)
        {
            switch (pageText)
            {
                case "파일 직접 점검": return I18n.T("고른 파일과 폴더만 따로 검사합니다.");
                case "실시간 감시": return I18n.T("새로 생긴 파일, 새로 시작된 프로그램, 새 자동 실행 등록을 지켜보다가 알립니다.");
                case "개인정보": return I18n.T("문서 속 개인정보를 찾고, 그 파일이 어디로 복사되고 옮겨졌는지 기록합니다.");
                case "사건": return I18n.T("백신 탐지·이벤트 기록·개인정보 이동을 시간으로 엮어, 함께 봐야 할 일을 사건으로 보여 줍니다.");
                case "조치·복구": return I18n.T("이 프로그램이 바꾼 것을 한곳에서 보고 되돌립니다: 격리한 파일, 끈 자동 실행, 바꾼 PC 설정, 허용한 항목.");
                case "자동 실행": return I18n.T("Windows가 켜질 때 함께 시작되는 프로그램·서비스·예약 작업을 점검합니다.");
                case "PC 설정": return I18n.T("공격에 자주 악용되는 Windows 설정을 읽어서 확인합니다. 점검은 읽기만 하고, 조치 버튼을 누른 항목만 바꿉니다.");
                case "브라우저": return I18n.T("브라우저에 설치된 확장 프로그램과 바뀐 설정을 점검합니다.");
                case "보안 프로그램": return I18n.T("설치된 보안·인증 프로그램을 모아 보고, 필요 없는 것을 제거합니다.");
                case "성능": return I18n.T("CPU·메모리·GPU·디스크를 많이 쓰는 프로그램을 찾습니다.");
                case "환경": return I18n.T("이 PC의 보안 구성과 Shieldillo의 상태입니다.");
                default: return "";
            }
        }

        /// <summary>메뉴 항목 옆에 그릴 아이콘 글자(Windows의 아이콘 글꼴).</summary>
        static string GlyphFor(string pageText)
        {
            switch (pageText)
            {
                case "점검": return "\uEA18";            // 방패
                case "파일 직접 점검": return "\uE8B7";   // 폴더
                case "실시간 감시": return "\uE890";      // 눈
                case "개인정보": return "\uE77B";         // 사람
                case "사건": return "\uE7BA";             // 경고 세모
                case "조치·복구": return "\uE7A7";       // 되돌리기 화살표
                case "자동 실행": return "\uE7E8";        // 전원
                case "PC 설정": return "\uE713";          // 톱니바퀴
                case "브라우저": return "\uE774";         // 지구본
                case "보안 프로그램": return "\uE71D";    // 앱 목록
                case "성능": return "\uE9D9";             // 진단
                case "환경": return "\uE946";             // 정보
                default: return "";
            }
        }

        void SyncNav()
        {
            // 창이 뜨기 전에는 Windows의 탭 묶음이 "고른 화면 없음"이라고 답하므로, 그때는 첫 화면으로 봅니다.
            TabPage current = tabs.SelectedTab ?? (tabs.TabPages.Count > 0 ? tabs.TabPages[0] : null);
            foreach (NavButton b in navButtons) b.Selected = b.Tag == current;
        }

        void ShowGuardIndicator(bool on)
        {
            if (navGuard == null) return;
            navGuard.Text = Lang.T(on ? I18n.T("●  실시간 감시 켜짐") : I18n.T("○  실시간 감시 꺼짐"));
            navGuard.ForeColor = on ? Theme.Gold : Theme.Steel;
        }

        /// <summary>
        /// 시간이 걸리는 일을 화면이 멈추지 않게 뒤에서 실행하고, 끝나면 화면 스레드에서 done을 부릅니다.
        /// 한 번에 하나만 실행합니다(이미 실행 중이면 안내만 하고 돌아갑니다).
        /// </summary>
        void RunBusy(string what, Func<object> work, Action<object> done)
        {
            if (busy) { Info(I18n.T("다른 점검이 진행 중입니다. 끝난 뒤에 다시 시도하세요.")); return; }
            busy = true;
            status.Text = what + "…";
            Cursor = Cursors.AppStarting;
            BackgroundWorker w = new BackgroundWorker();
            w.DoWork += delegate(object s, DoWorkEventArgs e) { e.Result = work(); };
            w.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
            {
                busy = false;
                Cursor = Cursors.Default;
                if (IsDisposed) return;
                if (e.Error != null) { status.Text = what + I18n.T(" 실패: ") + e.Error.Message; Warn(what + I18n.T(" 중 오류가 났습니다.\r\n\r\n") + e.Error.GetType().Name + ": " + e.Error.Message); return; }
                status.Text = what + I18n.T(" 완료 (") + DateTime.Now.ToString("HH:mm:ss") + ")";
                done(e.Result);
            };
            w.RunWorkerAsync();
        }

        static Color RowColor(Verdict v)
        {
            if (v == Verdict.Danger) return Theme.RowDanger;
            if (v == Verdict.Caution) return Theme.RowWarn;
            return SystemColors.Window;
        }

        static Color RowColor(CheckStatus s)
        {
            if (s == CheckStatus.Bad) return Theme.RowDanger;
            if (s == CheckStatus.Caution) return Theme.RowWarn;
            if (s == CheckStatus.Unknown) return Theme.RowNote;
            return SystemColors.Window;
        }

        /// <summary>긴 내용을 스크롤해서 읽고 복사할 수 있는 창.</summary>
        void ShowText(string title, string text)
        {
            using (Form f = BuildText(title, text)) f.ShowDialog(this);
        }

        /// <summary>긴 글을 보여 주는 창을 만듭니다(화면 점검에서도 같은 창을 만들어 봅니다).</summary>
        Form BuildText(string title, string text) { return BuildText(title, text, null, null); }

        /// <summary>actionText가 있으면 아래에 단추 하나를 둡니다: 누르면 창을 닫고 action을 합니다.</summary>
        Form BuildText(string title, string text, string actionText, Action action) { return BuildText(title, text, actionText, action, null, null); }

        /// <summary>단추를 둘까지 둡니다: 첫째가 주된 일(강조), 둘째는 다른 길.</summary>
        Form BuildText(string title, string text, string actionText, Action action, string otherText, Action other)
        {
            Form f = new Form();
            {
                f.Text = Lang.T(title);
                f.Shown += delegate { if (usageOn) UsageLog.AddShown(UsageLog.Dialog, title, null); };
                f.Font = Font;
                f.StartPosition = FormStartPosition.CenterParent;
                f.ClientSize = new Size(Math.Min(S(820), Width), Math.Min(S(520), Height));
                f.MinimizeBox = false;
                f.ShowInTaskbar = false;
                f.Icon = Icon;
                f.BackColor = Theme.Card;
                f.Padding = new Padding(S(14), S(10), S(6), S(10));
                Theme.TitleBar(f);
                TextBox box = new TextBox();
                box.BorderStyle = BorderStyle.None;
                box.ForeColor = Theme.Ink;
                box.Multiline = true;
                box.ReadOnly = true;
                box.ScrollBars = ScrollBars.Vertical;
                box.Dock = DockStyle.Fill;
                box.BackColor = Theme.Card;
                box.Text = text;
                box.Select(0, 0);
                f.Controls.Add(box);
                if (actionText != null && action != null)
                {
                    FlowLayoutPanel foot = new FlowLayoutPanel();
                    foot.Dock = DockStyle.Bottom;
                    foot.AutoSize = true;
                    foot.AutoSizeMode = AutoSizeMode.GrowAndShrink;
                    foot.FlowDirection = FlowDirection.RightToLeft;
                    foot.Padding = new Padding(0, S(8), S(8), 0);
                    foot.BackColor = Theme.Card;
                    Button close = Btn(I18n.T("닫기"), delegate { f.Close(); });
                    Button act = Btn(actionText, delegate { f.Close(); action(); });
                    Theme.Primary(act);
                    foot.Controls.Add(close);
                    if (otherText != null && other != null) foot.Controls.Add(Btn(otherText, delegate { f.Close(); other(); }));
                    foot.Controls.Add(act);
                    f.Controls.Add(foot);
                    box.BringToFront();      // 글상자가 단추 줄 위쪽 남은 자리를 채우게
                }
                // Esc로 닫습니다(읽기 전용 글상자는 Esc를 창에 넘기지 않아서 직접 받습니다).
                f.KeyPreview = true;
                f.KeyDown += delegate(object o, KeyEventArgs ke) { if (ke.KeyCode == Keys.Escape) { ke.Handled = true; f.Close(); } };
                box.KeyDown += delegate(object o, KeyEventArgs ke) { if (ke.KeyCode == Keys.Escape) { ke.Handled = true; ke.SuppressKeyPress = true; f.Close(); } };
            }
            return f;
        }

        void OpenInExplorer(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path)) return;
                if (File.Exists(path)) Process.Start("explorer.exe", "/select,\"" + path + "\"");
                else if (Directory.Exists(path)) Process.Start(path);
                else Info(I18n.T("파일이 지금은 없습니다: ") + path);
            }
            catch (Exception e) { Warn(I18n.T("열지 못했습니다: ") + e.Message); }
        }

        // ---------- 공통 도우미 ----------

        static float Dpi = 1f;
        // 창 크기(화면 배율 100% 기준). 기본은 안쪽 크기, 최소는 바깥 크기.
        const int DefaultWidth = 820, DefaultHeight = 540, MinWidth = 760, MinHeight = 500;

        /// <summary>저장해 둔 창 크기("너비,높이", 배율 100% 기준)를 읽습니다. 값이 이상하면 기본 크기를 그대로 둡니다.</summary>
        internal static void ReadSavedSize(string saved, ref int width, ref int height)
        {
            if (string.IsNullOrEmpty(saved)) return;
            string[] p = saved.Split(',');
            int w, h;
            if (p.Length != 2 || !int.TryParse(p[0].Trim(), out w) || !int.TryParse(p[1].Trim(), out h)) return;
            if (w < MinWidth - 40 || h < MinHeight - 60 || w > 6000 || h > 4000) return;
            width = w; height = h;
        }

        string openedSize;

        /// <summary>창을 기본 크기로 되돌리고, 기억해 둔 크기를 지웁니다.</summary>
        void ResetWindowSize()
        {
            if (WindowState != FormWindowState.Normal) WindowState = FormWindowState.Normal;
            Rectangle area = Screen.FromControl(this).WorkingArea;
            ClientSize = new Size(Math.Min(S(DefaultWidth), area.Width - S(40)), Math.Min(S(DefaultHeight), area.Height - S(60)));
            Location = new Point(area.X + Math.Max(0, (area.Width - Width) / 2), area.Y + Math.Max(0, (area.Height - Height) / 2));
            openedSize = ((int)Math.Round(ClientSize.Width / Dpi)) + "," + ((int)Math.Round(ClientSize.Height / Dpi));
            settings.Set("window", "");
            settings.Save();
        }

        /// <summary>창 크기를 바꾼 뒤에 부릅니다. 최대화·최소화 상태의 크기는 기억하지 않습니다.</summary>
        void RememberSize()
        {
            if (WindowState != FormWindowState.Normal || settings == null || Dpi <= 0) return;
            string now = ((int)Math.Round(ClientSize.Width / Dpi)) + "," + ((int)Math.Round(ClientSize.Height / Dpi));
            if (now == openedSize || settings.Get("window", "") == now) return;     // 옮기기만 했거나 그대로면 저장하지 않음
            openedSize = null;
            settings.Set("window", now);
            settings.Save();
        }

        /// <summary>화면 글꼴의 크기(포인트).</summary>
        const float BaseFontSize = 9.5f;

        /// <summary>개발용 미리 보기: 카드 모양을 확인하려고 목록에 보기용 행을 넣습니다. Windows에서는 쓰지 않습니다.</summary>
        /// <summary>화면 예시용: 이동 기록과 사건을 실제 코드 경로로 만들어 채웁니다(지어낸 값, 저장하지 않음).</summary>
        void DemoTrack()
        {
            DateTime t = DateTime.Today.AddHours(14).AddMinutes(2);
            Func<string, bool> all = delegate(string p) { return true; };
            Func<string, bool> none = delegate(string p) { return false; };
            PiiSummary idAcct = PiiRules.Scan("주민등록번호 900101-1234568 계좌 110-234-567890 입금"), ssn = PiiRules.Scan("SSN 219-09-9999 routing number 021000021");
            string[][] rows = {
                new string[] { @"C:\Users\user\Documents\입사서류\근로계약서.docx", "a1", "", "new", "-190" },
                new string[] { @"C:\Users\user\Downloads\tax_2025.pdf", "b2", "", "new", "-120" },
                new string[] { @"C:\Users\user\Documents\보관\tax_2025.pdf", "b2", "", "move", "-95" },
                new string[] { @"E:\백업\근로계약서.docx", "a1", "E: (SANDISK)", "copy", "-6" },
                new string[] { @"E:\백업\tax_2025.pdf", "b2", "E: (SANDISK)", "copy", "-6" },
                new string[] { @"C:\Users\user\OneDrive\공유\계약서_최종.docx", "a1", "OneDrive", "copy", "-2" },
            };
            foreach (string[] r in rows)
            {
                PiiMove m = piiTracker.Observe(r[0], r[1], 20000, r[1] == "a1" ? idAcct : ssn, r[2], r[3] == "move" ? none : all);
                if (m != null) m.When = t.AddMinutes(int.Parse(r[4]));
            }
            eventSignals = new List<Signal>();
            eventSignalsAt = DateTime.Now;
            eventSignals.Add(new Signal(SignalKind.AvDetection, t.AddMinutes(-35), "Trojan:Win32/Wacatac.B!ml", @"Trojan:Win32/Wacatac.B!ml C:\Users\user\Downloads\invoice_2026.pdf.exe"));
            eventSignals.Add(new Signal(SignalKind.SuspiciousService, t.AddMinutes(-31), "UpdaterSvc", @"UpdaterSvc — C:\Users\user\AppData\Local\Temp\upd\svc.exe (임시 폴더에서 실행)"));
            eventSignals.Add(new Signal(SignalKind.LogCleared, t.AddMinutes(-20), "Security", "Security user"));
            Signal rdp = new Signal(SignalKind.RemoteOpen, t, "rdp", I18n.T("원격 데스크톱 켜져 있음")); rdp.State = true; eventSignals.Add(rdp);
            eventSignals.Add(new Signal(SignalKind.LogonBurst, t.AddHours(-20), "logon", "한 시간에 46번"));
            incidentStore = new IncidentStore(null);
            RebuildIncidents();
            if (incidents.Count > 1) { incidentStore.Set(incidents[incidents.Count - 1], "acted"); ShowIncidents(CollectSignals().Count); }
        }

        void DemoFill()
        {
            ShowAudit(DemoAudit());
            string[][] settings = {
                new string[] { "취약", "네트워크", "자동 조치 가능", "Windows 방화벽", "도메인 켜짐, 개인 꺼짐, 공용 꺼짐", "꺼져 있는 네트워크의 방화벽을 켜세요." },
                new string[] { "주의", "네트워크", "자동 조치 가능", "공유 폴더", "공유 중 2개: Docs (C:\\Docs), Public (D:\\Pub)", "쓰지 않는 공유는 해제하세요." },
                new string[] { "참고", "네트워크", "자동 조치 가능", "원격 지원", "허용됨", "쓰지 않으면 끄세요." },
                new string[] { "확인 불가", "업데이트", "", "Windows 버전 지원 상태", "빌드 26300 — 목록에 없는 빌드", "" },
                new string[] { "양호", "악성코드 방어", "", "백신 실시간 보호", "AhnLab V3 Internet Security 9.0 켜짐", "" },
                new string[] { "양호", "계정", "", "사용자 계정 컨트롤(UAC)", "EnableLUA=1, ConsentPromptBehaviorAdmin=5", "" } };
            foreach (string[] t in settings) hardeningList.Items.Add(new ListViewItem(t));
            piiList.Items.Add(new ListViewItem(new string[] { "주의", @"C:\Users\user\OneDrive\문서\입사서류\근로계약서.docx", "주민등록번호 1 · 계좌번호 1", "주민등록번호 900101-1******, 계좌번호 110-***-****90", "OneDrive 동기화 폴더", "2026-11-30", "48.2 KB", "" }));
            piiList.Items.Add(new ListViewItem(new string[] { "주의", @"C:\Users\user\Downloads\tax_2025.pdf", "미국 사회보장번호(SSN) 2 · 은행 라우팅 번호 1", "미국 사회보장번호(SSN) ***-**-8471", "", "2026-04-12", "212.0 KB", "" }));
            piiList.Items.Add(new ListViewItem(new string[] { "참고", @"C:\Users\user\Desktop\거래처_연락처.xlsx", "휴대폰 번호 42 · 이메일 주소 38", "휴대폰 번호 010-****-5432", "", "2026-12-01", "19.6 KB", "" }));
            if (demoLive) RefreshActions(); else DemoActions();     // 시험 파일을 둔 예시에서는 조치·되돌리기를 실제로 눌러 볼 수 있게 진짜 기록을 씁니다
            guardList.Items.Add(new ListViewItem(new string[] { "11:02:41", "새 파일", "주의", @"C:\Users\user\Downloads\tool.exe", "디지털 서명 없음 / 내려받은 파일", "" }));
            guardList.Items.Add(new ListViewItem(new string[] { "11:05:27", "개인정보", "주의", @"E:\백업\고객명단.xlsx", "이동식 드라이브 E:에 개인정보가 든 파일이 놓였습니다 / 주민등록번호 12 · 휴대폰 번호 12", "" }));
            guardList.Items.Add(new ListViewItem(new string[] { "11:03:10", "프로세스", "위험", @"C:\Users\user\AppData\Local\Temp\x.exe", "임시 폴더에서 실행 / 서명 없음", "격리함" }));
        }

        /// <summary>
        /// 화면 예시용으로 지어낸 검사 결과(자동 조치·직접 바꾸기·확인만이 하나씩 들어 있음).
        /// 데이터 폴더의 demo 폴더에 시험 파일이 있으면 그 파일을 첫 항목으로 써서, 조치·되돌리기를 실제로 눌러 볼 수 있습니다.
        /// </summary>
        /// <summary>화면 예시이지만 데이터 폴더에 시험 파일을 두어, 조치와 되돌리기를 실제로 실행해 보는 중인지.</summary>
        bool demoLive;

        AuditResult DemoAudit()
        {
            AuditResult a = new AuditResult();
            a.Mode = ScanMode.Quick;
            a.Finished = DateTime.Now;
            a.Env = env;
            a.FilesChecked = 523; a.FilesSafe = 522;
            string real = Path.Combine(Path.Combine(Program.DataDir, "demo"), "invoice_2026.pdf.exe");
            FileCheckResult f = new FileCheckResult();
            demoLive = File.Exists(real) || demoLive;
            f.Path = File.Exists(real) ? real : @"C:\Users\user\Downloads\invoice_2026.pdf.exe";
            f.Sha256 = "demo0000000000000000000000000000000000000000000000000000000000001"; f.Verdict = Verdict.Danger; f.Score = 75; f.IsExecutableType = true; f.DoubleExtension = true;
            ThreatItem file = new ThreatItem();
            file.Category = I18n.T("파일"); file.Verdict = Verdict.Danger; file.Title = f.Path; file.File = f;
            file.Detail = Lang.T("이중 확장자 (+40) / 디지털 서명 없음 (+15) / 내려받은 파일");
            file.Advice = Lang.T("직접 받은 파일이 아니면 격리하세요. 문서처럼 보이게 이름을 꾸민 실행 파일입니다.");
            Attack.ForFileDetail(file.Detail, file.Techniques);
            a.Files.Add(f);

            ThreatItem run = new ThreatItem();
            run.Category = I18n.T("자동 실행"); run.Verdict = Verdict.Caution; run.Title = Lang.T("UpdaterService (Run 키)");
            run.Detail = Lang.T("서명 없음") + @" / %TEMP%\upd\svc.exe --silent";
            run.Autorun = new AutorunEntry(); run.Autorun.Kind = AutorunKind.RunKey; run.Autorun.Name = "UpdaterService"; run.Autorun.Location = "HKCU"; run.Autorun.Command = @"%TEMP%\upd\svc.exe --silent"; run.Autorun.CanToggle = true;
            Attack.ForAutorun(AutorunKind.RunKey, run.Techniques);
            run.Advice = Lang.T("모르는 항목이면 끄세요. 끈 뒤에도 '조치·복구'에서 다시 켤 수 있습니다.");

            ThreatItem rdp = new ThreatItem();
            rdp.Setting = HardeningRules.RemoteDesktop(0, 1);
            Attack.ForHardening("rdp", rdp.Techniques);
            rdp.Category = I18n.T("PC 설정"); rdp.Verdict = Verdict.Caution; rdp.Title = rdp.Setting.Title; rdp.Detail = rdp.Setting.Detail; rdp.Advice = rdp.Setting.Advice;

            ThreatItem upd = new ThreatItem();
            upd.Setting = HardeningRules.Updates(DateTime.Now.AddDays(-75), DateTime.Now, false, true);
            upd.Category = I18n.T("PC 설정"); upd.Verdict = Verdict.Caution; upd.Title = upd.Setting.Title; upd.Detail = upd.Setting.Detail; upd.Advice = upd.Setting.Advice;

            EventBatch batch = new EventBatch();
            EventLite e1 = new EventLite(); e1.Id = 1116; e1.When = DateTime.Now.AddDays(-2); e1.Fields["Threat Name"] = "Trojan:Win32/Wacatac.H!ml"; e1.Fields["Path"] = @"file:_C:\Users\user\Downloads\setup_tool.exe";
            EventLite e2 = new EventLite(); e2.Id = 1117; e2.When = e1.When; e2.Fields["Threat Name"] = "Trojan:Win32/Wacatac.H!ml";
            batch.Events.Add(e1); batch.Events.Add(e2);
            ThreatItem av = new ThreatItem();
            av.Setting = EventRules.AvDetections(batch);
            av.Category = I18n.T("PC 설정"); av.Verdict = Verdict.Caution; av.Title = av.Setting.Title; av.Detail = av.Setting.Detail; av.Advice = av.Setting.Advice;

            ThreatItem done = new ThreatItem();
            FileCheckResult f2 = new FileCheckResult();
            f2.Path = @"C:\Users\user\AppData\Local\Temp\setup_x.dll"; f2.Sha256 = "demo0000000000000000000000000000000000000000000000000000000000002"; f2.Verdict = Verdict.Caution; f2.Score = 35;
            done.Category = I18n.T("파일"); done.Verdict = Verdict.Caution; done.Title = f2.Path; done.File = f2; done.Detail = Lang.T("실행 파일에 디지털 서명 없음 (+15)");
            done.Resolved = true; done.Resolution = I18n.T("격리함으로 옮김");

            a.Threats.Add(file); a.Threats.Add(run); a.Threats.Add(rdp); a.Threats.Add(upd); a.Threats.Add(av); a.Threats.Add(done);
            foreach (ThreatItem t in a.Threats) t.Key = Remedy.KeyOf(t);
            a.Score = 71; a.Grade = I18n.T("주의");
            return a;
        }

        /// <summary>화면 언어를 바꿉니다. 화면을 새로 만들어야 하므로 프로그램을 다시 시작합니다.</summary>
        void SwitchLanguage(bool english)
        {
            if (english == Lang.English) return;
            if (busy || (worker != null && worker.IsBusy) || (auditWorker != null && auditWorker.IsBusy))
            {
                Info("검사가 끝난 뒤에 바꿔 주세요.\r\nPlease change the language after the current scan finishes.");
                return;
            }
            if (MessageBox.Show(this, "언어를 바꾸려면 Shieldillo를 다시 시작해야 합니다. 지금 다시 시작할까요?\r\n\r\nShieldillo needs to restart to change the language. Restart now?",
                    Program.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            settings.Set("language", english ? "en" : "ko");
            if (!settings.Save()) { Warn("설정을 저장하지 못했습니다. / Could not save the setting."); return; }
            UsageLog.Add(UsageLog.Language, english ? "en" : "ko", null);
            exiting = true;
            try { Application.Restart(); }
            catch (Exception e) { Warn(e.Message); }
        }

        /// <summary>목록 위에 붙이는 작은 제목.</summary>
        Label Section(string text)
        {
            Label l = new Label();
            l.Text = text;
            l.Dock = DockStyle.Top;
            l.Font = new Font(Font, FontStyle.Bold);
            l.Height = l.Font.Height + S(12);
            l.ForeColor = Theme.Navy;
            l.TextAlign = ContentAlignment.MiddleLeft;
            l.Padding = new Padding(S(2), 0, 0, 0);
            return l;
        }

        static int S(int px) { return (int)Math.Round(px * Dpi); }

        static FlowLayoutPanel Bar(DockStyle dock)
        {
            FlowLayoutPanel p = new FlowLayoutPanel();
            p.Dock = dock;
            p.AutoSize = true;
            p.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            p.WrapContents = true;
            p.Padding = new Padding(0, 4, 0, 4);
            // 설명 글(Label)은 버튼 옆에 끼워 넣지 않고 다음 줄로 내립니다. 버튼 줄이 한눈에 들어옵니다.
            // 설명 글이 줄 너비보다 길면 잘리지 않고 다음 줄로 넘어가게 너비를 제한합니다.
            EventHandler wrap = delegate
            {
                int width = Math.Max(S(120), p.ClientSize.Width - p.Padding.Horizontal - S(12));
                foreach (Control c in p.Controls)
                {
                    Label l = c as Label;
                    if (l != null && l.AutoSize && l.MaximumSize.Width != width) l.MaximumSize = new Size(width, 0);
                }
            };
            p.ControlAdded += delegate(object o, ControlEventArgs e)
            {
                if (e.Control is Label && p.Controls.Count > 1) p.SetFlowBreak(p.Controls[p.Controls.Count - 2], true);
                wrap(p, EventArgs.Empty);
            };
            p.SizeChanged += wrap;
            // 세로선 뒤의 보조 버튼들은 한 덩어리로 움직입니다: 같은 줄에 다 들어가지 않으면 세로선부터 통째로 다음 줄로 넘깁니다.
            // (마지막 버튼 하나만 혼자 아래 줄에 떨어지는 모양을 막으려는 것)
            bool grouping = false;
            p.Layout += delegate
            {
                // 화면이 가려져 있을 때는 단추가 보이는지 알 수 없으므로(모두 '안 보임'으로 읽힘) 보일 때 다시 계산합니다.
                if (grouping || !p.Visible) return;
                grouping = true;
                try
                {
                    for (int i = 1; i < p.Controls.Count; i++)
                    {
                        if (!(p.Controls[i] is BarGap)) continue;
                        int need = 0;
                        for (int j = i; j < p.Controls.Count; j++)
                        {
                            Control c = p.Controls[j];
                            if (j > i && (c is BarGap || c is Label)) break;
                            if (!c.Visible) continue;   // 숨긴 단추의 너비까지 더해 덩어리를 일찍 아래 줄로 넘기던 것을 고침
                            need += (c.AutoSize ? c.GetPreferredSize(Size.Empty).Width : c.Width) + c.Margin.Horizontal;
                        }
                        Control before = p.Controls[i - 1];
                        bool fits = before.Right + before.Margin.Right + need <= p.ClientSize.Width - p.Padding.Right;
                        if (p.GetFlowBreak(before) == fits) p.SetFlowBreak(before, !fits);
                    }
                }
                finally { grouping = false; }
            };
            p.VisibleChanged += delegate { if (p.Visible) p.PerformLayout(); };
            return p;
        }

        static Button Btn(string text, EventHandler onClick)
        {
            Button b = new SButton();
            b.Text = text;
            b.AutoSize = true;
            b.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            b.Padding = new Padding(8, 4, 8, 4);
            b.Margin = new Padding(0, 3, 7, 5);
            Theme.Plain(b);
            b.Click += delegate { UsageLog.AddShown(UsageLog.Click, b.Text, null); };     // 버튼 이름만(표에 없는 글이면 "(그 밖)")
            b.Click += onClick;
            return b;
        }

        /// <summary>그 화면의 주된 동작을 하는 버튼(남색).</summary>
        /// <summary>덜 중요한 동작: 테두리 없이 글자만 보이는 버튼.</summary>
        static Button BtnLink(string text, EventHandler onClick)
        {
            Button b = Btn(text, onClick);
            b.Padding = new Padding(5, 4, 5, 4);
            b.Margin = new Padding(0, 3, 2, 5);
            Theme.Ghost(b);
            return b;
        }

        /// <summary>버튼 줄에서 주된 동작과 보조 동작을 가르는 세로선.</summary>
        static Control Gap() { return new BarGap(); }

        /// <summary>아래에 붙인 안내 글의 높이를 글 길이와 너비에 맞춥니다(영어 화면이나 좁은 창에서 끝줄이 잘리지 않게).</summary>
        static void FitNote(Label note)
        {
            EventHandler fit = delegate
            {
                if (note.Width <= 0) return;
                int width = Math.Max(S(80), note.ClientSize.Width - note.Padding.Horizontal);
                Size need = TextRenderer.MeasureText(note.Text, note.Font, new Size(width, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                int want = Math.Max(note.Font.Height + S(8), need.Height + note.Padding.Vertical + S(6));
                if (Math.Abs(note.Height - want) > 1) note.Height = want;
            };
            note.SizeChanged += fit;
            note.TextChanged += fit;
            note.ParentChanged += fit;
        }

        static CheckBox Check(string text, bool on)
        {
            SCheck c = new SCheck();
            c.Text = text;
            c.Checked = on;
            c.AutoSize = true;
            c.Margin = new Padding(6, 8, 12, 3);
            c.Click += delegate { UsageLog.AddShown(UsageLog.Check, c.Text, "on=" + (c.Checked ? 1 : 0)); };
            return c;
        }

        /// <summary>목록을 카드 모양으로 바꾸고, 비었을 때 보여 줄 안내를 정합니다.</summary>
        static void Cards(ListView v, string emptyTitle, string emptyHint, int badge, int title, int[] sub, int[] right, int note)
        {
            SList list = (SList)v;
            list.EmptyTitle = Lang.T(emptyTitle ?? "");
            list.EmptyHint = Lang.T(emptyHint ?? "");
            list.Cards(badge, title, sub, right, note);
        }

        static void Empty(ListView v, string title, string hint)
        {
            SList list = (SList)v;
            list.EmptyTitle = Lang.T(title ?? "");
            list.EmptyHint = Lang.T(hint ?? "");
            if (list.Items.Count == 0) list.Invalidate();
        }

        /// <summary>글상자를 모서리가 둥근 흰 판에 담습니다.</summary>
        static CardPanel InCard(Control inner, DockStyle dock, int height)
        {
            CardPanel card = new CardPanel();
            card.Dock = dock;
            if (height > 0) card.Height = height;
            inner.Dock = DockStyle.Fill;
            card.Controls.Add(inner);
            return card;
        }

        static string SizeText(long bytes)
        {
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("0.#") + " KB";
            if (bytes < 1024L * 1024 * 1024) return (bytes / 1048576.0).ToString("0.#") + " MB";
            return (bytes / 1073741824.0).ToString("0.##") + " GB";
        }

        static Button BtnMain(string text, EventHandler onClick)
        {
            Button b = Btn(text, onClick);
            Theme.Accent(b);
            return b;
        }

        /// <summary>읽기 전용 글상자에 내용을 넣습니다. 그냥 넣으면 화면을 열 때 글 전체가 선택된 채로 보입니다.</summary>
        static void SetText(TextBox box, string text)
        {
            box.Text = text;
            box.Select(0, 0);
        }

        static Label Lbl(string text)
        {
            Label l = new Label();
            l.Text = text;
            l.AutoSize = true;
            l.Margin = new Padding(2, 10, 8, 3);
            l.ForeColor = Theme.InkSoft;
            return l;
        }

        static ListView Grid(bool checks, params object[] columns)
        {
            SList v = new SList();
            v.SetRowHeight(S(28));
            v.Dock = DockStyle.Fill;
            v.View = View.Details;
            v.FullRowSelect = true;
            v.HideSelection = false;
            v.CheckBoxes = checks;
            v.ShowItemToolTips = true;
            Theme.List(v);
            for (int i = 0; i + 1 < columns.Length; i += 2) v.Columns.Add((string)columns[i], S((int)columns[i + 1]));
            if (checks)
            {
                // 행을 두 번 누르면 상세 창이 뜨는데, Windows는 그때 체크 상자도 함께 뒤집습니다.
                // 모르는 사이에 체크돼서 격리·종료 대상에 섞이지 않도록, 두 번 누르기로는 체크가 바뀌지 않게 합니다.
                bool doubleClick = false;
                v.MouseDown += delegate(object s, MouseEventArgs e) { doubleClick = e.Clicks > 1; };
                v.MouseUp += delegate { doubleClick = false; };
                v.KeyDown += delegate { doubleClick = false; };
                v.ItemCheck += delegate(object s, ItemCheckEventArgs e) { if (doubleClick) e.NewValue = e.CurrentValue; };
            }
            return v;
        }

        // 안내·경고·물음 창. 사용 기록에는 "어떤 창이 떴는지"만 적습니다: 글이 번역 표의 문구(또는 그 문구로 시작)일 때만 그 문구를, 아니면 "(그 밖)".
        void Info(string text) { UsageLog.AddShown(UsageLog.InfoBox, text, null); MessageBox.Show(this, text, Program.AppName, MessageBoxButtons.OK, MessageBoxIcon.Information); }
        void Warn(string text) { UsageLog.AddShown(UsageLog.WarnBox, text, null); MessageBox.Show(this, text, Program.AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        bool Ask(string text)
        {
            bool yes = MessageBox.Show(this, text, Program.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            UsageLog.AddShown(UsageLog.AskBox, text, "yes=" + (yes ? 1 : 0));
            return yes;
        }

        // ---------- 1. 보안 프로그램 ----------

        TabPage BuildProgramsTab()
        {
            TabPage page = new TabPage("보안 프로그램");
            programList = Grid(true, I18n.T("이름"), 260, I18n.T("게시자"), 150, I18n.T("버전"), 90, I18n.T("설치 날짜"), 85, I18n.T("설치 경로"), 280, I18n.T("서비스·드라이버"), 180);
            FlowLayoutPanel bar = Bar(DockStyle.Top);
            Cards(programList, I18n.T("표시할 프로그램이 없습니다"), I18n.T("'보안 프로그램만 보기'를 끄면 설치된 프로그램이 모두 나옵니다."), -1, 0, new int[] { 1, 2, 3, 4 }, new int[] { 5 }, -1);
            bar.Controls.Add(BtnMain(I18n.T("설치 폴더 점검"), delegate { ScanCheckedPrograms(); }));
            bar.Controls.Add(Btn(I18n.T("체크한 항목 제거"), delegate { UninstallChecked(); }));
            securityOnly = Check(I18n.T("보안 프로그램만 보기"), true);
            securityOnly.CheckedChanged += delegate { ShowPrograms(); };
            bar.Controls.Add(securityOnly);
            bar.Controls.Add(Gap());
            bar.Controls.Add(BtnLink(I18n.T("새로 고침"), delegate { RefreshPrograms(); }));
            programCount = Lbl("");
            bar.Controls.Add(programCount);
            page.Controls.Add(programList);
            page.Controls.Add(bar);
            return page;
        }

        void RefreshPrograms()
        {
            Cursor = Cursors.WaitCursor;
            try
            {
                config = AppConfig.Load(Program.ConfigDir);
                programs = env.IsWindows ? Inventory.ListPrograms(config) : new List<InstalledProgram>();
            }
            catch (Exception e) { Warn(I18n.T("프로그램 목록을 읽지 못했습니다: ") + e.Message); }
            finally { Cursor = Cursors.Default; }
            ShowPrograms();
        }

        void ShowPrograms()
        {
            programList.BeginUpdate();
            programList.Items.Clear();
            int shown = 0, sec = 0;
            foreach (InstalledProgram p in programs)
            {
                if (p.IsSecurityProgram) sec++;
                if (securityOnly.Checked && !p.IsSecurityProgram) continue;
                ListViewItem it = new ListViewItem(p.Name);
                it.SubItems.Add(p.Publisher.Length == 0 ? I18n.T("확인 불가") : p.Publisher);
                it.SubItems.Add(p.Version.Length == 0 ? I18n.T("확인 불가") : p.Version);
                it.SubItems.Add(p.InstallDate);
                it.SubItems.Add(p.InstallLocation.Length == 0 ? I18n.T("확인 불가") : p.InstallLocation + (p.LocationGuessed ? I18n.T(" (추정)") : ""));
                List<string> svc = new List<string>();
                foreach (ServiceEntry s in p.Services) svc.Add(s.ToString());
                it.SubItems.Add(svc.Count == 0 ? "-" : string.Join(", ", svc.ToArray()));
                it.Tag = p;
                it.ToolTipText = p.RegistryKey;
                programList.Items.Add(it);
                shown++;
            }
            programList.EndUpdate();
            programCount.Text = env.IsWindows
                ? I18n.T("표시 ") + shown + I18n.T("개 · 전체 ") + programs.Count + I18n.T("개 중 보안 프로그램으로 분류 ") + sec + I18n.T("개")
                : I18n.T("Windows에서만 프로그램 목록을 읽을 수 있습니다.");
        }

        List<InstalledProgram> CheckedPrograms()
        {
            List<InstalledProgram> list = new List<InstalledProgram>();
            foreach (ListViewItem it in programList.CheckedItems) list.Add((InstalledProgram)it.Tag);
            return list;
        }

        void ScanCheckedPrograms()
        {
            List<InstalledProgram> sel = CheckedPrograms();
            if (sel.Count == 0) { Info(I18n.T("점검할 프로그램을 먼저 체크하세요.")); return; }
            int added = 0;
            List<string> noPath = new List<string>();
            foreach (InstalledProgram p in sel)
            {
                if (p.InstallLocation.Length > 0 && Directory.Exists(p.InstallLocation) && Inventory.IsSpecificFolder(p.InstallLocation))
                {
                    if (AddTarget(p.InstallLocation)) added++;
                }
                else noPath.Add(p.Name);
                foreach (ServiceEntry s in p.Services) if (File.Exists(s.ImagePath)) AddTarget(s.ImagePath);
            }
            if (noPath.Count > 0) Warn(I18n.T("설치 경로를 확인할 수 없어 대상에 넣지 못한 프로그램:\r\n") + string.Join("\r\n", noPath.ToArray()));
            if (added == 0 && targetList.Items.Count == 0) return;
            tabs.SelectedTab = scanPage;
            StartScan();
        }

        void UninstallChecked()
        {
            List<InstalledProgram> sel = CheckedPrograms();
            if (sel.Count == 0) { Info(I18n.T("제거할 프로그램을 먼저 체크하세요.")); return; }
            StringBuilder names = new StringBuilder();
            foreach (InstalledProgram p in sel) names.Append("  · ").Append(p.Name).Append("\r\n");
            if (!Ask(I18n.T("아래 프로그램을 각 프로그램의 공식 제거 프로그램으로 제거합니다. 제거는 되돌릴 수 없습니다.\r\n\r\n") + names + I18n.T("\r\n계속할까요?"))) return;

            DialogResult rp = MessageBox.Show(this, I18n.T("제거 전에 시스템 복원 지점을 만들까요?\r\n(관리자 권한 승인 창이 뜹니다. Windows는 24시간 안에 만든 복원 지점이 있으면 새로 만들지 않을 수 있습니다.)"),
                Program.AppName, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (rp == DialogResult.Cancel) return;
            if (rp == DialogResult.Yes)
            {
                string err;
                Cursor = Cursors.WaitCursor;
                bool ok = Platform.RequestRestorePoint(I18n.T("Shieldillo: 프로그램 제거 전"), Application.ExecutablePath, out err);
                Cursor = Cursors.Default;
                if (!ok && !Ask(err + I18n.T("\r\n\r\n복원 지점 없이 제거를 계속할까요?"))) return;
            }

            StringBuilder report = new StringBuilder();
            foreach (InstalledProgram p in sel)
            {
                try
                {
                    Cursor = Cursors.WaitCursor;
                    int code = Platform.RunUninstaller(p);
                    report.Append(p.Name).Append(I18n.T(": 제거 프로그램 종료(코드 ")).Append(code).Append(")\r\n");
                    try { using (I18n.Korean()) Actions.Add(ActionLog.Removed(p.Name, I18n.T("제거 프로그램 종료(코드 ") + code + ")", DateTime.Now)); } catch (Exception) { }
                }
                catch (Exception e) { report.Append(p.Name).Append(I18n.T(": 실행 실패 — ")).Append(e.Message).Append("\r\n"); }
                finally { Cursor = Cursors.Default; }
            }
            RefreshPrograms();
            Info(I18n.T("제거 프로그램 실행 결과입니다. 실제로 제거됐는지는 새로 고친 목록에서 확인하세요.\r\n\r\n") + report);
        }

        // ---------- 2. 파일 점검 ----------

        TabPage BuildScanTab()
        {
            TabPage page = new TabPage("파일 직접 점검");

            FlowLayoutPanel top = Bar(DockStyle.Top);
            startButton = BtnMain(I18n.T("점검 시작"), delegate { StartScan(); });
            cancelButton = Btn(I18n.T("취소"), delegate { if (worker != null && worker.IsBusy) worker.CancelAsync(); });
            cancelButton.Enabled = false;
            top.Controls.Add(Btn(I18n.T("파일 추가"), delegate { AddFiles(); }));
            top.Controls.Add(Btn(I18n.T("폴더 추가"), delegate { AddFolder(); }));
            top.Controls.Add(startButton);
            top.Controls.Add(cancelButton);
            top.Controls.Add(Gap());
            top.Controls.Add(BtnLink(I18n.T("대상 비우기"), delegate { targetList.Items.Clear(); }));
            top.Controls.Add(Lbl(I18n.T("점검은 읽기 전용입니다. 파일을 고치거나 지우지 않습니다.")));

            targetList = new ListBox();
            targetList.IntegralHeight = false;
            targetList.HorizontalScrollbar = true;
            targetList.BorderStyle = BorderStyle.None;
            targetList.BackColor = Theme.Card;
            targetList.ForeColor = Theme.Ink;
            CardPanel targetCard = InCard(targetList, DockStyle.Top, S(74));

            Panel prog = new Panel();
            prog.Dock = DockStyle.Top;
            prog.Height = S(46);
            prog.Padding = new Padding(0, 6, 0, 2);
            progress = new ShieldBar();
            progress.Dock = DockStyle.Top;
            progress.Height = S(6);
            scanStatus = new Label();
            scanStatus.Dock = DockStyle.Fill;
            scanStatus.AutoEllipsis = true;
            scanStatus.TextAlign = ContentAlignment.MiddleLeft;
            scanStatus.ForeColor = Theme.InkSoft;
            scanStatus.Text = I18n.T("대상을 추가한 뒤 점검을 시작하세요.");
            prog.Controls.Add(scanStatus);
            prog.Controls.Add(progress);

            resultList = Grid(true, I18n.T("판정"), 150, I18n.T("점수"), 45, I18n.T("파일"), 330, I18n.T("서명"), 95, I18n.T("서명자"), 150, "Defender", 85, "AMSI", 80, I18n.T("판단 근거"), 420);
            resultList.DoubleClick += delegate { ShowResultDetail(); };
            Cards(resultList, I18n.T("점검한 파일이 없습니다"), I18n.T("'파일 추가'나 '폴더 추가'로 대상을 고른 뒤 '점검 시작'을 누르세요."), 0, 2, new int[] { 3, 4, 7 }, null, -1);

            FlowLayoutPanel bottom = Bar(DockStyle.Bottom);
            bottom.Controls.Add(Btn(I18n.T("체크한 항목 격리"), delegate { QuarantineChecked(); }));
            bottom.Controls.Add(Btn(I18n.T("차단 목록에 추가"), delegate { BlockChecked(); }));
            bottom.Controls.Add(Gap());
            bottom.Controls.Add(BtnLink(I18n.T("CSV 저장"), delegate { SaveReport(true); }));
            bottom.Controls.Add(BtnLink(I18n.T("HTML 저장"), delegate { SaveReport(false); }));
            envNote = Lbl("");
            bottom.Controls.Add(envNote);

            page.Controls.Add(resultList);
            page.Controls.Add(prog);
            page.Controls.Add(targetCard);
            page.Controls.Add(top);
            page.Controls.Add(bottom);
            return page;
        }

        bool AddTarget(string path)
        {
            foreach (object o in targetList.Items) if (string.Equals((string)o, path, StringComparison.OrdinalIgnoreCase)) return false;
            targetList.Items.Add(path);
            return true;
        }

        void AddFiles()
        {
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Multiselect = true;
                d.Title = I18n.T("점검할 파일 선택");
                d.Filter = I18n.T("모든 파일 (*.*)|*.*");
                if (d.ShowDialog(this) == DialogResult.OK) foreach (string f in d.FileNames) AddTarget(f);
            }
        }

        void AddFolder()
        {
            using (FolderBrowserDialog d = new FolderBrowserDialog())
            {
                d.Description = I18n.T("점검할 폴더 선택 (하위 폴더 포함)");
                d.ShowNewFolderButton = false;
                if (d.ShowDialog(this) == DialogResult.OK) AddTarget(d.SelectedPath);
            }
        }

        void StartScan()
        {
            if (worker != null && worker.IsBusy) return;
            if (targetList.Items.Count == 0) { Info(I18n.T("점검할 파일이나 폴더를 먼저 추가하세요.")); return; }
            List<string> targets = new List<string>();
            foreach (object o in targetList.Items) targets.Add((string)o);

            config = AppConfig.Load(Program.ConfigDir);
            scanner = new Scanner(config, env);
            scanner.Exclude(Program.QuarantineDir);
            results = new List<FileCheckResult>();
            resultList.Items.Clear();
            progress.Value = 0;
            startButton.Enabled = false;
            cancelButton.Enabled = true;

            worker = new BackgroundWorker();
            worker.WorkerReportsProgress = true;
            worker.WorkerSupportsCancellation = true;
            BackgroundWorker w = worker;
            DateTime lastUi = DateTime.MinValue;
            worker.DoWork += delegate(object s, DoWorkEventArgs e)
            {
                scanner.Run(targets,
                    delegate { return w.CancellationPending; },
                    delegate(ScanProgress p)
                    {
                        // 화면 갱신은 0.1초에 한 번이면 충분합니다.
                        if (p.Phase == I18n.T("완료") || (DateTime.Now - lastUi).TotalMilliseconds > 100) { lastUi = DateTime.Now; w.ReportProgress(0, p); }
                    },
                    delegate(FileCheckResult r) { w.ReportProgress(0, r); });
                e.Cancel = w.CancellationPending;
            };
            worker.ProgressChanged += delegate(object s, ProgressChangedEventArgs e)
            {
                ScanProgress p = e.UserState as ScanProgress;
                if (p != null)
                {
                    progress.Maximum = Math.Max(1, p.Total);
                    progress.Value = Math.Min(progress.Maximum, Math.Max(0, p.Done));
                    scanStatus.Text = p.Phase + (p.Total > 0 ? " (" + p.Done + "/" + p.Total + ")" : "") + (string.IsNullOrEmpty(p.Current) ? "" : " — " + p.Current);
                    return;
                }
                FileCheckResult r = e.UserState as FileCheckResult;
                if (r != null) { results.Add(r); AddResultRow(r); }
            };
            worker.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
            {
                RefreshEnvironment();   // 점검 중에 한 AMSI 탐지 시험 결과를 반영
                startButton.Enabled = true;
                cancelButton.Enabled = false;
                int danger = 0, caution = 0;
                foreach (FileCheckResult r in results) { if (r.Verdict == Verdict.Danger) danger++; else if (r.Verdict == Verdict.Caution) caution++; }
                if (e.Error != null) scanStatus.Text = I18n.T("점검 중 오류: ") + e.Error.Message;
                else scanStatus.Text = (e.Cancelled ? I18n.T("취소됨 — ") : I18n.T("점검 완료 — ")) + I18n.T("파일 ") + results.Count + I18n.T("개 · 위험 ") + danger + I18n.T(" · 주의 ") + caution + I18n.T(" · 안전 ") + (results.Count - danger - caution);
                UsageLog.Add(UsageLog.FileScan, e.Error != null ? "error" : e.Cancelled ? "cancelled" : "done", "files=" + results.Count + ";risk=" + danger + ";caution=" + caution + ";warnings=" + scanner.Warnings.Count);
                if (!e.Cancelled) progress.Value = progress.Maximum;
                if (scanner.Warnings.Count > 0) Warn(I18n.T("점검 중 알림:\r\n\r\n") + string.Join("\r\n", scanner.Warnings.ToArray()));
            };
            worker.RunWorkerAsync();
        }

        void AddResultRow(FileCheckResult r)
        {
            ListViewItem it = new ListViewItem(r.VerdictText);
            it.SubItems.Add(r.Score.ToString());
            it.SubItems.Add(r.Path);
            it.SubItems.Add(Labels.Of(r.Signature));
            it.SubItems.Add(r.Signer ?? "");
            it.SubItems.Add(Labels.Of(r.Defender));
            it.SubItems.Add(Labels.Of(r.Amsi));
            it.SubItems.Add(string.Join(" / ", r.Reasons.ToArray()));
            it.Tag = r;
            if (r.Verdict != Verdict.Safe) it.BackColor = RowColor(r.Verdict);
            // 위험·주의 항목이 위에 보이도록 판정 순서대로 끼워 넣습니다.
            int at = resultList.Items.Count;
            if (r.Verdict != Verdict.Safe)
            {
                at = 0;
                while (at < resultList.Items.Count && ((FileCheckResult)resultList.Items[at].Tag).Score >= r.Score
                    && ((FileCheckResult)resultList.Items[at].Tag).Verdict != Verdict.Safe) at++;
            }
            resultList.Items.Insert(at, it);
        }

        void ShowResultDetail()
        {
            if (resultList.SelectedItems.Count == 0) return;
            UsageLog.Add("detail", "file", null);
            FileCheckResult r = (FileCheckResult)resultList.SelectedItems[0].Tag;
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("파일: ")).Append(r.Path).Append("\r\n");
            sb.Append(I18n.T("판정: ")).Append(r.VerdictText).Append(I18n.T(" (점수 ")).Append(r.Score).Append(")\r\n");
            sb.Append(I18n.T("크기: ")).Append(r.Size.ToString("N0")).Append(I18n.T(" 바이트\r\n"));
            sb.Append("SHA-256: ").Append(r.Sha256 ?? I18n.T("확인 불가")).Append("\r\n");
            sb.Append(I18n.T("서명: ")).Append(Labels.Of(r.Signature)).Append(r.Signer == null ? "" : " — " + r.Signer).Append("\r\n");
            sb.Append("Defender: ").Append(Labels.Of(r.Defender)).Append(string.IsNullOrEmpty(r.DefenderDetail) ? "" : " — " + r.DefenderDetail).Append("\r\n");
            sb.Append("AMSI: ").Append(Labels.Of(r.Amsi)).Append(string.IsNullOrEmpty(r.AmsiDetail) ? "" : " — " + r.AmsiDetail).Append("\r\n");
            if (r.FromInternet) sb.Append(I18n.T("출처: 인터넷에서 받은 파일")).Append(string.IsNullOrEmpty(r.InternetSource) ? "" : " — " + r.InternetSource).Append("\r\n");
            sb.Append(I18n.T("\r\n판단 근거:\r\n"));
            foreach (string why in r.Reasons) sb.Append("  · ").Append(why).Append("\r\n");
            if (r.Reasons.Count == 0) sb.Append(I18n.T("  · 주의할 신호 없음\r\n"));
            ShowText(I18n.T("파일 점검 상세"), sb.ToString());
        }

        void QuarantineChecked()
        {
            List<ListViewItem> sel = new List<ListViewItem>();
            foreach (ListViewItem it in resultList.CheckedItems) sel.Add(it);
            if (sel.Count == 0) { Info(I18n.T("격리할 항목을 먼저 체크하세요.")); return; }
            StringBuilder names = new StringBuilder();
            int shown = 0;
            foreach (ListViewItem it in sel) { if (shown++ < 15) names.Append("  · ").Append(((FileCheckResult)it.Tag).Path).Append("\r\n"); }
            if (sel.Count > 15) names.Append(I18n.T("  … 외 ")).Append(sel.Count - 15).Append(I18n.T("개\r\n"));
            if (!Ask(I18n.T("아래 파일 ") + sel.Count + I18n.T("개를 격리함으로 옮깁니다. 원래 위치에서는 사라지며, '조치·복구' 화면에서 복원할 수 있습니다.\r\n\r\n") + names + I18n.T("\r\n계속할까요?"))) return;

            StringBuilder report = new StringBuilder();
            int done = 0;
            foreach (ListViewItem it in sel)
            {
                FileCheckResult r = (FileCheckResult)it.Tag;
                string why;
                if (!Scanner.CanQuarantine(r, out why)) { report.Append(I18n.T("제외: ")).Append(r.Path).Append(" — ").Append(why).Append("\r\n"); continue; }
                try
                {
                    quarantine.Add(r.Path, QuarantineReason.Of(r, false), r.Sha256);
                    resultList.Items.Remove(it);
                    results.Remove(r);
                    done++;
                }
                catch (UnauthorizedAccessException)
                {
                    report.Append(I18n.T("실패: ")).Append(r.Path).Append(I18n.T(" — 권한이 없습니다. '환경' 화면에서 관리자 권한으로 다시 실행한 뒤 시도하세요.\r\n"));
                }
                catch (Exception e) { report.Append(I18n.T("실패: ")).Append(r.Path).Append(" — ").Append(e.Message).Append("\r\n"); }
            }
            RefreshQuarantine();
            Info(I18n.T("격리 완료 ") + done + I18n.T("개") + (report.Length > 0 ? "\r\n\r\n" + report : ""));
        }

        void BlockChecked()
        {
            if (resultList.CheckedItems.Count == 0) { Info(I18n.T("차단 목록에 넣을 항목을 먼저 체크하세요.")); return; }
            if (!Ask(I18n.T("체크한 ") + resultList.CheckedItems.Count + I18n.T("개 파일의 해시를 차단 목록에 넣습니다. 앞으로 같은 내용의 파일은 이름이나 위치가 달라도 위험으로 판정합니다. 계속할까요?"))) return;
            int added = 0;
            try
            {
                foreach (ListViewItem it in resultList.CheckedItems)
                {
                    FileCheckResult r = (FileCheckResult)it.Tag;
                    if (r.Sha256 != null && config.AddBlockedHash(r.Sha256, PathRules.FileName(r.Path) + " " + DateTime.Now.ToString("yyyy-MM-dd"))) added++;
                }
                Info(I18n.T("차단 목록에 ") + added + I18n.T("개를 추가했습니다. (") + Path.Combine(Program.ConfigDir, AppConfig.HashFile) + ")");
            }
            catch (Exception e) { Warn(I18n.T("차단 목록에 쓰지 못했습니다: ") + e.Message); }
        }

        void SaveReport(bool csv)
        {
            if (results.Count == 0) { Info(I18n.T("저장할 점검 결과가 없습니다.")); return; }
            using (SaveFileDialog d = new SaveFileDialog())
            {
                d.Filter = csv ? I18n.T("CSV 파일 (*.csv)|*.csv") : I18n.T("HTML 파일 (*.html)|*.html");
                d.FileName = I18n.T("보안점검-") + DateTime.Now.ToString("yyyyMMdd-HHmm") + (csv ? ".csv" : ".html");
                if (d.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    if (csv) Reports.SaveCsv(d.FileName, results);
                    else Reports.SaveHtml(d.FileName, results, env.Summary);
                    Info(I18n.T("저장했습니다: ") + d.FileName);
                }
                catch (Exception e) { Warn(I18n.T("저장하지 못했습니다: ") + e.Message); }
            }
        }

        void OpenFolder(string dir)
        {
            try { Directory.CreateDirectory(dir); Process.Start(dir); }
            catch (Exception e) { Warn(I18n.T("폴더를 열지 못했습니다: ") + e.Message); }
        }

        // ---------- 4. 환경 점검 ----------

        TabPage BuildEnvironmentTab()
        {
            TabPage page = new TabPage("환경");
            envBox = new TextBox();
            envBox.Multiline = true;
            envBox.ReadOnly = true;
            envBox.ScrollBars = ScrollBars.Vertical;
            envBox.WordWrap = true;
            envBox.BorderStyle = BorderStyle.None;
            envBox.BackColor = Theme.Card;
            envBox.ForeColor = Theme.Ink;
            // 버튼 줄: [의견 보내기] [자가 진단 실행] | 한국어 English  /  바로 가기 셋  /  선택 사항 둘
            FlowLayoutPanel bar = Bar(DockStyle.Top);
            bar.Controls.Add(BtnMain(I18n.T("의견 보내기"), delegate { SendFeedback(); }));
            // 사용 기록(이 PC에만 남김). 의견 글에 실리는 것이라 [의견 보내기] 바로 옆에 둡니다. 끄면 쌓인 기록도 지웁니다.
            usageBox = Check(I18n.T("사용 기록 남기기"), settings.GetBool("usage", true));
            usageBox.Margin = new Padding(2, 8, S(10), 3);
            usageBox.CheckedChanged += delegate
            {
                settings.SetBool("usage", usageBox.Checked);
                try { settings.Save(); } catch { }
                if (usageOn)
                {
                    UsageLog.SetEnabled(usageBox.Checked, DateTime.Now, UsageStartDetail());
                    if (usageBox.Checked) { usagePage = null; NotePage(); }
                }
                RefreshEnvironment();
            };
            bar.Controls.Add(usageBox);
            bar.Controls.Add(Btn(I18n.T("자가 진단 실행"), delegate { RunSelfTest(); }));
            // 언어 선택: 지금 쓰는 언어가 남색 버튼입니다. (세로선을 넣으면 뒤의 것이 통째로 다음 줄로 넘어가므로 여백으로만 띄웁니다)
            Button ko = Lang.English ? Btn("한국어", delegate { SwitchLanguage(false); }) : BtnMain("한국어", delegate { });
            Button en = Lang.English ? BtnMain("English", delegate { }) : Btn("English", delegate { SwitchLanguage(true); });
            ko.Margin = new Padding(S(14), 3, 4, 5);
            bar.Controls.Add(ko);
            bar.Controls.Add(en);
            bar.SetFlowBreak(en, true);
            bar.Controls.Add(BtnLink(I18n.T("설정 폴더 열기"), delegate { OpenFolder(Program.ConfigDir); }));
            bar.Controls.Add(BtnLink(I18n.T("관리자 권한으로 다시 실행"), delegate { Relaunch(); }));
            Button resize = BtnLink(I18n.T("창 크기 기본값으로"), delegate { ResetWindowSize(); });
            bar.Controls.Add(resize);
            bar.SetFlowBreak(resize, true);
            ToolTip tip = new ToolTip();
            tip.SetToolTip(usageBox, I18n.T("어느 화면을 열고 어떤 버튼을 눌렀는지, 검사에 걸린 시간과 개수를 이 PC에만 적어 둡니다. [의견 보내기]로 글을 만들 때 그 글에 실리고, 보내기 전에 읽어 볼 수 있습니다. 파일 이름·폴더·찾은 번호는 적지 않습니다. 끄면 쌓인 기록도 지웁니다."));
            // 해시 평판 조회(선택 기능). 켜면 첫 화면에 '평판 조회' 버튼이 생깁니다. 켜는 것만으로는 아무것도 보내지 않습니다.
            CheckBox rep = Check(I18n.T("해시 평판 조회 사용"), settings.GetBool("reputation", false));
            tip.SetToolTip(rep, I18n.T("켜면 첫 화면에 '평판 조회'가 생깁니다. 그 버튼을 누르고 승인할 때만 의심 파일의 SHA-256 값을 CIRCL hashlookup에 조회합니다. 켜는 것만으로는 아무것도 보내지 않습니다."));
            rep.CheckedChanged += delegate
            {
                settings.SetBool("reputation", rep.Checked);
                try { settings.Save(); } catch { }
                if (reputationLink != null) reputationLink.Visible = rep.Checked;
                RefreshEnvironment();
            };
            bar.Controls.Add(rep);
            eicarFileBox = Check(I18n.T("자가 진단에 EICAR 시험 파일 포함"), false);
            tip.SetToolTip(eicarFileBox, I18n.T("체크하고 자가 진단을 하면 무해한 EICAR 시험 파일을 만들어 백신이 잡는지 봅니다. Windows 보안 알림이 뜰 수 있습니다."));
            bar.Controls.Add(eicarFileBox);
            page.Controls.Add(InCard(envBox, DockStyle.Fill, 0));
            page.Controls.Add(bar);
            return page;
        }

        void RefreshEnvironment()
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(Program.AppName).Append(" ").Append(Program.Version);
            if (BuiltAt() != DateTime.MinValue) sb.Append(I18n.T(" · 만든 날 ")).Append(BuiltAt().ToString("yyyy-MM-dd"));
            sb.Append("\r\n");
            if (StaleNote() != null) sb.Append(StaleNote()).Append("\r\n");
            sb.Append(I18n.T("Shieldillo는 방패(Shield)와 아르마딜로(Armadillo)를 합친 이름입니다. 위험이 닥치면 몸을 말아 단단한 등딱지로 막는 아르마딜로처럼 PC를 지킨다는 뜻입니다.\r\n\r\n"));
            sb.Append(I18n.T("이 프로그램은 백신이 아닙니다. 백신과 함께 쓰는 보안 점검 도구이며, 실행을 가로막는 실시간 보호 기능은 없습니다.\r\n"));
            sb.Append("\r\n");
            sb.Append(I18n.T("운영체제: ")).Append(Environment.OSVersion).Append("\r\n");
            sb.Append(I18n.T("권한: ")).Append(env.IsAdmin ? I18n.T("관리자") : I18n.T("일반 사용자 (점검에는 충분합니다. 보호된 폴더의 파일을 격리할 때만 관리자 권한이 필요합니다.)")).Append("\r\n");
            sb.Append(I18n.T("Microsoft Defender 검사: ")).Append(env.DefenderText).Append(env.DefenderPath == null ? "" : " — " + env.DefenderPath).Append("\r\n");
            sb.Append("AMSI: ").Append(env.AmsiText).Append("\r\n");
            if (!string.IsNullOrEmpty(env.AmsiCanaryDetail)) sb.Append(I18n.T("  탐지 시험: ")).Append(env.AmsiCanaryDetail).Append("\r\n");
            sb.Append(I18n.T("Windows 보안 센터에 등록된 백신:\r\n"));
            foreach (string av in env.AvProducts) sb.Append("  · ").Append(av).Append("\r\n");
            sb.Append(I18n.T("설정 폴더: ")).Append(Program.ConfigDir).Append("\r\n");
            sb.Append(I18n.T("격리 폴더: ")).Append(Program.QuarantineDir).Append("\r\n");
            sb.Append(I18n.T("신뢰 서명자 ")).Append(config.TrustedSigners.Count).Append(I18n.T("개, 보안 프로그램 키워드 ")).Append(config.SecurityKeywords.Count).Append(I18n.T("개, 탐지 규칙 "))
              .Append(config.DetectRules.Count).Append(I18n.T("개")).Append(config.BadRuleLines > 0 ? I18n.T(" (형식 오류로 읽지 못한 줄 ") + config.BadRuleLines + I18n.T("개)") : "")
              .Append(I18n.T(", 차단 해시 ")).Append(config.BlockedHashes.Count).Append(I18n.T("개, 검사 제외 폴더 ")).Append(config.ExcludePaths.Count).Append(I18n.T("개\r\n\r\n"));
            if (settings.GetBool("reputation", false))
                sb.Append(I18n.T("해시 평판 조회가 켜져 있습니다: 첫 화면에서 '평판 조회'를 누르고 승인하면 의심 파일의 SHA-256 값만 ") + Reputation.Host + I18n.T("로 보냅니다. 그 밖에는 네트워크로 아무것도 보내지 않습니다.\r\n"));
            else
                sb.Append(I18n.T("이 프로그램은 네트워크로 아무것도 보내지 않습니다. 서명 확인 때 인증서 폐기 여부도 온라인으로 조회하지 않습니다.\r\n"));
            sb.Append(settings.GetBool("usage", true)
                ? I18n.T("사용 기록을 남깁니다: 어느 화면과 버튼을 썼는지, 검사에 걸린 시간과 개수를 이 PC에만 적어 둡니다(파일 이름·폴더·찾은 번호는 적지 않음). [의견 보내기]로 글을 만들 때 그 글에 실립니다. 위의 '사용 기록 남기기'를 끄면 그만 적고 쌓인 기록도 지웁니다.\r\n")
                : I18n.T("사용 기록은 남기지 않습니다(위의 '사용 기록 남기기'가 꺼져 있음).\r\n"));
            sb.Append(I18n.T("탐지 수단은 세 가지입니다: (1) 이 PC의 백신(Defender 명령줄 검사, AMSI), (2) 디지털 서명·위치·이름, (3) 자체 분석 규칙(detect-rules.txt)과 차단 해시.\r\n"));
            sb.Append(I18n.T("자체 분석은 악성코드가 흔히 쓰는 수법의 흔적을 찾는 방식이라, 새로 나온 악성코드를 이름으로 알아보는 백신의 진단 데이터베이스를 대신하지는 못합니다.\r\n"));
            bool noAv = !env.DefenderUsable && (!env.AmsiAvailable || env.AmsiCanary == false);
            envNote.Text = noAv ? I18n.T("이 PC에서는 백신 검사를 쓸 수 없어 서명·위치·자체 분석 규칙으로 판정합니다. ('환경' 화면 참고)") : env.Summary;
            if (!env.DefenderUsable && env.IsWindows)
                sb.Append(I18n.T("\r\n이 PC는 Defender가 꺼져 있습니다. 위 목록의 다른 백신이 PC를 보호하고 있지만, 이 프로그램은 그 백신에 파일 검사를 직접 요청하지 못합니다.\r\n"));
            SetText(envBox, sb.ToString());
        }

        void RunSelfTest()
        {
            Cursor = Cursors.WaitCursor;
            try
            {
                string log;
                if (Lang.English)
                {
                    // The self-test compares results against Korean text, so in English mode it runs in a separate process (always Korean).
                    string outFile = Path.Combine(Path.GetTempPath(), "Shieldillo-selftest-" + Guid.NewGuid().ToString("N") + ".txt");
                    ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath, (eicarFileBox.Checked ? "--selftest-eicar-file" : "--selftest") + " --out \"" + outFile + "\"");
                    psi.UseShellExecute = false;
                    using (Process child = Process.Start(psi)) { if (!child.WaitForExit(180000)) { try { child.Kill(); } catch { } } }
                    log = File.Exists(outFile) ? File.ReadAllText(outFile, Encoding.UTF8) : "The self-test did not produce a result.";
                    try { File.Delete(outFile); } catch { }
                    log = "(The self-test log is written in Korean.)\r\n\r\n" + log;
                }
                else
                {
                    SelfTest t = new SelfTest();
                    log = t.RunAll(eicarFileBox.Checked);
                }
                if (eicarFileBox.Checked) env.TestAmsiCanary(); else env.EnsureAmsiTrust();
                RefreshEnvironment();
                SetText(envBox, log);
            }
            catch (Exception e) { SetText(envBox, I18n.T("자가 진단이 중단됐습니다: ") + e); }
            finally { Cursor = Cursors.Default; }
        }

        void Relaunch()
        {
            if (env.IsAdmin) { Info(I18n.T("이미 관리자 권한으로 실행 중입니다.")); return; }
            if ((worker != null && worker.IsBusy) || busy || (auditWorker != null && auditWorker.IsBusy)) { Info(I18n.T("점검이 끝난 뒤에 다시 시도하세요.")); return; }
            if (Platform.RelaunchAsAdmin(Application.ExecutablePath)) Close();
        }
    }
}
