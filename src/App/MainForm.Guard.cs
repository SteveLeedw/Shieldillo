// "실시간 감시" 탭과 트레이 아이콘.
// 감시를 켜면 다운로드·바탕 화면·문서·시작프로그램 폴더에 새로 생긴 실행 파일, 새로 시작된 프로세스, 새 자동 실행 등록을 지켜봅니다.
// 창을 최소화하면 트레이로 내려가 계속 감시합니다.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class MainForm
    {
        const string AutoStartName = "ShieldilloGuard";
        static readonly string[] OldAutoStartNames = { "SvalinnGuard", "SecurityCheckGuard" };   // 이름이 바뀌기 전에 쓰던 값
        const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

        TabPage guardPage;
        Guard guard;
        NotifyIcon tray;
        ListView guardList;
        Button guardToggle;
        Label guardState;
        CheckBox gFiles, gProcs, gAutoruns, gQuarantine, gKill, gAutoStart, gSafeToo;
        CheckBox gPiiUsb, gPiiCloud, gPiiTrack, gPiiSend, gPiiRead;
        ClipListener clip;
        Button gPiiFolders, gOptionsToggle;
        Label gOptionsSummary;
        Control gOptionsCard;
        Timer guardTimer;
        bool loadingGuardOptions;

        TabPage BuildGuardTab()
        {
            guardPage = new TabPage("실시간 감시");

            // 맨 위: 지금 감시 중인지 한눈에 보이는 남색 띠와 시작·중지 버튼
            GradientPanel banner = new GradientPanel();
            banner.Dock = DockStyle.Top;
            banner.Height = S(78);
            banner.ColorTop = Theme.NavyLight;
            banner.ColorBottom = Theme.NavyDeep;
            banner.Radius = S(12);
            banner.Rim = true;
            banner.Sheen = true;
            guardTitle = new Label();
            guardTitle.AutoSize = true;
            guardTitle.BackColor = Color.Transparent;
            guardTitle.ForeColor = Color.White;
            guardTitle.Font = new Font(Font.FontFamily, Font.Size + 4f * Theme.FontSim, FontStyle.Bold);
            guardTitle.Location = new Point(S(22), S(12));
            guardTitle.Text = I18n.T("○  실시간 감시 꺼짐");
            guardState = new Label();
            guardState.BackColor = Color.Transparent;
            guardState.ForeColor = Theme.Silver;
            guardState.AutoEllipsis = true;
            guardState.Text = GuardOffText;
            guardToggle = new SButton();
            guardToggle.Text = I18n.T("감시 시작");
            guardToggle.Font = new Font(Font.FontFamily, Font.Size + 1f * Theme.FontSim, FontStyle.Bold);
            Theme.Primary(guardToggle);
            ((SButton)guardToggle).OnDark = true;
            guardToggle.Click += delegate { UsageLog.AddShown(UsageLog.Click, guardToggle.Text, null); if (guard != null && guard.Running) StopGuard(); else StartGuard(); };
            EventHandler placeBanner = delegate
            {
                guardToggle.SetBounds(banner.Width - S(150) - S(22), (banner.Height - S(38)) / 2, S(150), S(38));
                guardState.SetBounds(S(24), S(12) + guardTitle.Font.Height + S(4), Math.Max(S(100), guardToggle.Left - S(40)), Font.Height * 2 + S(2));
            };
            banner.Resize += placeBanner;
            banner.Controls.Add(guardTitle);
            banner.Controls.Add(guardState);
            banner.Controls.Add(guardToggle);
            placeBanner(banner, EventArgs.Empty);

            // 그 아래: 감시 설정을 세 묶음으로 나눈 흰 판
            gFiles = Opt(I18n.T("새 파일 (다운로드·바탕 화면·문서 등)"), true);
            try
            {
                if (optionsTip == null) optionsTip = new ToolTip();
                optionsTip.SetToolTip(gFiles, I18n.T("새로 생긴 실행 파일·압축 파일·문서를 점검합니다. 또 문서 여러 개가 한꺼번에 낯선 확장자로 바뀌거나 많이 고쳐지면(랜섬웨어의 모습) 알려 줍니다. 막지는 않고 알리기만 합니다."));
            }
            catch { }
            gProcs = Opt(I18n.T("새로 시작된 프로그램"), true);
            gAutoruns = Opt(I18n.T("새 자동 실행 등록"), true);
            gQuarantine = Opt(I18n.T("위험 파일은 자동으로 격리 (복원 가능)"), false);
            gKill = Opt(I18n.T("위험 파일로 시작된 프로그램은 자동 종료"), false);
            gAutoStart = Opt(I18n.T("Windows를 시작할 때 감시도 시작"), false);
            gSafeToo = Opt(I18n.T("안전 판정도 기록에 표시"), false);
            gPiiUsb = Opt(I18n.T("USB 드라이브"), true);
            gPiiCloud = Opt(I18n.T("클라우드 동기화 폴더"), true);
            gPiiTrack = Opt(I18n.T("PC 안 이동도 기록"), true);
            gPiiSend = Opt(I18n.T("보내기 흔적 기록(파일 선택 창·클립보드)"), true);
            gPiiRead = Opt(I18n.T("파일 읽기 감사(관리자 권한)"), false);
            // 묶음 셋을 옆으로 늘어놓고, 창이 좁으면 다음 줄로 넘깁니다(글자가 잘리지 않게).
            FlowLayoutPanel groups = new FlowLayoutPanel();
            groups.FlowDirection = FlowDirection.LeftToRight;
            groups.WrapContents = true;
            groups.Dock = DockStyle.Top;
            groups.AutoSize = true;
            groups.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            groups.BackColor = Theme.Card;
            groups.Controls.Add(OptionGroup(I18n.T("지켜볼 대상"), gFiles, gProcs, gAutoruns));
            groups.Controls.Add(OptionGroup(I18n.T("위험을 발견하면"), gQuarantine, gKill));
            // 셋째 묶음은 항목을 옆으로 늘어놓습니다. 아래 줄로 넘어가도 한 줄만 차지해 기록 목록 자리가 남습니다.
            FlowLayoutPanel others = (FlowLayoutPanel)OptionGroup(I18n.T("그 밖에"), gAutoStart, gSafeToo);
            others.FlowDirection = FlowDirection.LeftToRight;
            others.WrapContents = true;
            others.Controls[0].Margin = new Padding(2, S(7), S(10), 0);
            gAutoStart.Margin = new Padding(2, S(3), S(14), S(3));
            gSafeToo.Margin = new Padding(2, S(3), 0, S(3));
            groups.Controls.Add(others);
            // 넷째 묶음: 개인정보가 든 문서가 PC 밖으로 나가는 길목에 놓이면 알림
            FlowLayoutPanel piiGroup = (FlowLayoutPanel)OptionGroup(I18n.T("개인정보 이동 알림·기록"), gPiiUsb, gPiiCloud, gPiiTrack, gPiiSend, gPiiRead);
            piiGroup.FlowDirection = FlowDirection.LeftToRight;
            piiGroup.WrapContents = true;
            piiGroup.Controls[0].Margin = new Padding(2, S(7), S(10), 0);
            gPiiUsb.Margin = new Padding(2, S(3), S(14), S(3));
            gPiiCloud.Margin = new Padding(2, S(3), S(14), S(3));
            gPiiTrack.Margin = new Padding(2, S(3), S(14), S(3));
            gPiiSend.Margin = new Padding(2, S(3), S(14), S(3));
            gPiiRead.Margin = new Padding(2, S(3), S(8), S(3));
            gPiiFolders = BtnLink(I18n.T("폴더 추가"), delegate { PiiFoldersMenu(); });
            gPiiFolders.Margin = new Padding(0, 0, 0, 0);
            piiGroup.Controls.Add(gPiiFolders);
            groups.Controls.Add(piiGroup);
            CardPanel options = new CardPanel();
            options.Dock = DockStyle.Top;
            options.Controls.Add(groups);
            // 판의 높이는 직접 맞춥니다. 자동 크기에 맡기면 묶음이 다음 줄로 넘어간 높이를 계산하지 못해 아래 줄이 잘립니다.
            EventHandler fitOptions = delegate
            {
                int width = options.ClientSize.Width - options.Padding.Horizontal;
                if (width <= S(40)) return;
                if (others.MaximumSize.Width != width) others.MaximumSize = new Size(width, 0);
                if (piiGroup.MaximumSize.Width != width) piiGroup.MaximumSize = new Size(width, 0);
                int height = groups.GetPreferredSize(new Size(width, 0)).Height + options.Padding.Vertical;
                if (options.Height != height) options.Height = height;
            };
            options.Resize += fitOptions;
            groups.Layout += delegate { fitOptions(groups, EventArgs.Empty); };
            options.ParentChanged += fitOptions;
            Panel gap1 = new Panel(); gap1.Dock = DockStyle.Top; gap1.Height = S(10);
            Panel gap2 = new Panel(); gap2.Dock = DockStyle.Top; gap2.Height = S(8);

            guardList = Grid(false, I18n.T("시각"), 75, I18n.T("종류"), 75, I18n.T("판정"), 66, I18n.T("대상"), 340, I18n.T("내용"), 520, I18n.T("자동 조치"), 160);
            guardList.DoubleClick += delegate
            {
                if (guardList.SelectedItems.Count == 0) return;
                GuardEvent ev = (GuardEvent)guardList.SelectedItems[0].Tag;
                StringBuilder sb = new StringBuilder();
                sb.Append(I18n.T("시각: ")).Append(ev.When.ToString("yyyy-MM-dd HH:mm:ss")).Append(I18n.T("\r\n종류: ")).Append(ev.Kind).Append(I18n.T("\r\n판정: ")).Append(Labels.Of(ev.Verdict))
                  .Append(I18n.T("\r\n대상: ")).Append(ev.Subject).Append("\r\n\r\n").Append((ev.Message ?? "").Replace(" / ", "\r\n  · ")).Append("\r\n");
                if (ev.Action.Length > 0) sb.Append(I18n.T("\r\n자동 조치: ")).Append(ev.Action).Append("\r\n");
                if (ev.File != null) sb.Append("\r\nSHA-256: ").Append(ev.File.Sha256 ?? I18n.T("확인 불가")).Append(I18n.T("\r\n서명: ")).Append(Labels.Of(ev.File.Signature)).Append(ev.File.Signer == null ? "" : " — " + ev.File.Signer).Append("\r\n");
                ShowText(I18n.T("감시 기록 상세"), sb.ToString());
            };

            Cards(guardList, I18n.T("감시 기록이 없습니다"), I18n.T("감시를 시작하면 새로 생긴 파일, 새로 시작된 프로그램, 새 자동 실행 등록이 여기에 쌓입니다."), 2, 3, new int[] { 0, 1, 4 }, new int[] { 5 }, -1);

            FlowLayoutPanel bottom = Bar(DockStyle.Bottom);
            bottom.Controls.Add(Btn(I18n.T("선택한 파일 격리"), delegate { GuardQuarantineSelected(); }));
            bottom.Controls.Add(BtnLink(I18n.T("파일 위치 열기"), delegate { if (guardList.SelectedItems.Count > 0) OpenInExplorer(((GuardEvent)guardList.SelectedItems[0].Tag).Subject); }));
            bottom.Controls.Add(BtnLink(I18n.T("기록 지우기"), delegate { guardList.Items.Clear(); }));
            Label limit = Lbl(I18n.T("한계: 생긴 뒤 1~3초 안에 알리고 기록하는 방식이라 실행이나 복사를 막지는 못합니다. 브라우저 업로드·메신저·메일은 '보내기 흔적'으로, '파일 읽기 감사'를 켜면 어느 프로그램이 파일을 읽었는지까지 기록합니다(받는 곳은 모름)."));
            bottom.Controls.Add(limit);

            guardTimer = new Timer();
            guardTimer.Interval = 2000;
            guardTimer.Tick += delegate { UpdateGuardState(); };

            // 설정 판은 접을 수 있습니다. 접으면 한 줄 요약만 남아 감시 기록이 보일 자리가 생깁니다.
            gOptionsCard = options;
            FlowLayoutPanel optBar = new FlowLayoutPanel();
            optBar.Dock = DockStyle.Top;
            optBar.Height = Math.Max(S(34), Font.Height + S(20));
            optBar.WrapContents = false;
            optBar.BackColor = Theme.Page;
            gOptionsToggle = BtnLink(I18n.T("감시 설정 펴기"), delegate { SetGuardOptionsOpen(!gOptionsCard.Visible, true); });
            gOptionsToggle.Margin = new Padding(0, S(2), S(6), 0);
            gOptionsSummary = new Label();
            // 한 줄 요약은 남는 너비만큼만 보여 주고, 넘치면 끝을 줄입니다(전체는 마우스를 올리면 나옴).
            gOptionsSummary.AutoSize = false;
            gOptionsSummary.AutoEllipsis = true;
            gOptionsSummary.Height = Font.Height + S(4);
            gOptionsSummary.ForeColor = Theme.InkSoft;
            gOptionsSummary.Margin = new Padding(0, S(8), 0, 0);
            optBar.Controls.Add(gOptionsToggle);
            optBar.Controls.Add(gOptionsSummary);
            EventHandler fitSummary = delegate
            {
                gOptionsSummary.Width = Math.Max(S(60), optBar.ClientSize.Width - gOptionsToggle.Width - gOptionsToggle.Margin.Horizontal - S(4));
                // 줄의 높이는 버튼 높이에 맞춥니다(글꼴에 따라 버튼이 줄보다 커져 아래가 잘리지 않게).
                int need = gOptionsToggle.Height + gOptionsToggle.Margin.Vertical + S(2);
                if (optBar.Height < need) optBar.Height = need;
            };
            optBar.Resize += fitSummary;
            gOptionsToggle.SizeChanged += fitSummary;

            guardPage.Controls.Add(guardList);
            guardPage.Controls.Add(gap2);
            guardPage.Controls.Add(options);
            guardPage.Controls.Add(optBar);
            guardPage.Controls.Add(gap1);
            guardPage.Controls.Add(banner);
            guardPage.Controls.Add(bottom);
            return guardPage;
        }

        static readonly string GuardOffText = I18n.T("켜 두면 새로 생긴 파일과 새로 시작된 프로그램을 지켜보다가, 위험해 보이면 바로 알려 줍니다.");
        Label guardTitle;

        /// <summary>감시 설정의 한 묶음: 작은 제목 아래에 체크 상자를 세로로 놓습니다.</summary>
        Control OptionGroup(string caption, params CheckBox[] boxes)
        {
            FlowLayoutPanel p = new FlowLayoutPanel();
            p.FlowDirection = FlowDirection.TopDown;
            p.WrapContents = false;
            p.AutoSize = true;
            p.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            p.BackColor = Theme.Card;
            p.Margin = new Padding(0, 0, S(8), S(4));
            Label l = new Label();
            l.Text = caption;
            l.AutoSize = true;
            l.Font = new Font(Font, FontStyle.Bold);
            l.ForeColor = Theme.Navy;
            l.Margin = new Padding(2, 0, 0, S(4));
            p.Controls.Add(l);
            foreach (CheckBox c in boxes) { c.Margin = new Padding(2, S(3), 0, S(3)); p.Controls.Add(c); }
            return p;
        }

        /// <summary>개인정보 이동 알림에 따로 넣은 폴더(설정 파일의 guard.pii.folders, 세로줄로 구분).</summary>
        List<string> PiiWatchFolders()
        {
            List<string> list = new List<string>();
            foreach (string part in (settings.Get("guard.pii.folders", "") ?? "").Split('|'))
            {
                string dir = part.Trim();
                if (dir.Length > 0 && !list.Contains(dir)) list.Add(dir);
            }
            return list;
        }

        void SavePiiWatchFolders(List<string> list)
        {
            settings.Set("guard.pii.folders", string.Join("|", list.ToArray()));
            settings.Save();
            ShowPiiFolderCount();
            if (guard != null && guard.Running) { StopGuard(); StartGuard(); }
        }

        void ShowPiiFolderCount()
        {
            int n = PiiWatchFolders().Count;
            gPiiFolders.Text = n == 0 ? I18n.T("폴더 추가") : I18n.T("지정 폴더 ") + n + I18n.T("개");
            if (gOptionsSummary != null && gOptionsCard != null) ShowGuardOptionsSummary();
        }

        /// <summary>지켜볼 폴더를 더하거나 빼는 작은 메뉴(네트워크 드라이브, 외장 디스크의 폴더 등).</summary>
        void PiiFoldersMenu()
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add(I18n.T("지켜볼 폴더 추가…"), null, delegate
            {
                using (FolderBrowserDialog d = new FolderBrowserDialog())
                {
                    d.Description = I18n.T("개인정보가 든 문서가 놓이면 알릴 폴더를 고르세요(네트워크 드라이브, 외장 디스크의 폴더 등).");
                    if (d.ShowDialog(this) != DialogResult.OK) return;
                    List<string> list = PiiWatchFolders();
                    if (!list.Contains(d.SelectedPath)) list.Add(d.SelectedPath);
                    SavePiiWatchFolders(list);
                }
            });
            List<string> have = PiiWatchFolders();
            if (have.Count > 0) menu.Items.Add(new ToolStripSeparator());
            foreach (string dir in have)
            {
                string target = dir;
                menu.Items.Add(I18n.T("빼기: ") + dir, null, delegate
                {
                    List<string> list = PiiWatchFolders();
                    list.Remove(target);
                    SavePiiWatchFolders(list);
                });
            }
            menu.Show(gPiiFolders, new Point(0, gPiiFolders.Height));
        }

        void SetGuardOptionsOpen(bool open, bool remember)
        {
            gOptionsCard.Visible = open;
            gOptionsToggle.Text = open ? I18n.T("감시 설정 접기") : I18n.T("감시 설정 펴기");
            gOptionsSummary.Visible = !open;
            ShowGuardOptionsSummary();
            if (remember) { settings.SetBool("guard.optionsOpen", open); settings.Save(); }
        }

        ToolTip optionsTip;

        /// <summary>접어 둔 설정 판 옆에 적는 한 줄: 지금 무엇을 지켜보는지.</summary>
        void ShowGuardOptionsSummary()
        {
            List<string> on = new List<string>();
            if (gFiles.Checked) on.Add(I18n.T("새 파일"));
            if (gProcs.Checked) on.Add(I18n.T("새 프로그램"));
            if (gAutoruns.Checked) on.Add(I18n.T("자동 실행"));
            if (gPiiUsb.Checked) on.Add(I18n.T("USB의 개인정보"));
            if (gPiiCloud.Checked) on.Add(I18n.T("클라우드 폴더의 개인정보"));
            if (PiiWatchFolders().Count > 0) on.Add(I18n.T("지정 폴더의 개인정보"));
            if (gPiiTrack.Checked) on.Add(I18n.T("개인정보 이동 기록"));
            if (gPiiSend.Checked) on.Add(I18n.T("보내기 흔적"));
            if (gPiiRead.Checked) on.Add(I18n.T("파일 읽기 감사"));
            gOptionsSummary.Text = on.Count == 0 ? I18n.T("지켜보는 것 없음") : I18n.T("지켜보는 것: ") + string.Join(" · ", on.ToArray());
            try { if (optionsTip == null) optionsTip = new ToolTip(); optionsTip.SetToolTip(gOptionsSummary, gOptionsSummary.Text); } catch { }
        }

        CheckBox Opt(string text, bool on)
        {
            CheckBox c = Check(text, on);
            c.Margin = new Padding(6, 8, 10, 3);
            c.CheckedChanged += delegate { if (!loadingGuardOptions) GuardOptionsChanged(c); };
            return c;
        }

        /// <summary>창이 뜬 뒤 한 번: 저장해 둔 옵션을 불러오고 트레이 아이콘을 만듭니다. startNow면 감시를 켠 채 트레이로 시작합니다.</summary>
        void InitGuard(bool startNow)
        {
            loadingGuardOptions = true;
            gFiles.Checked = settings.GetBool("guard.files", true);
            gProcs.Checked = settings.GetBool("guard.processes", true);
            gAutoruns.Checked = settings.GetBool("guard.autoruns", true);
            gQuarantine.Checked = settings.GetBool("guard.autoQuarantine", false);
            gKill.Checked = settings.GetBool("guard.autoKill", false);
            gSafeToo.Checked = settings.GetBool("guard.showSafe", false);
            gPiiUsb.Checked = settings.GetBool("guard.pii.usb", true);
            gPiiCloud.Checked = settings.GetBool("guard.pii.cloud", true);
            gPiiTrack.Checked = settings.GetBool("guard.pii.track", true);
            gPiiSend.Checked = settings.GetBool("guard.pii.send", true);
            gPiiRead.Checked = ReadAuditSetup.IsEnabled(Program.DataDir);
            ShowPiiFolderCount();
            SetGuardOptionsOpen(settings.GetBool("guard.optionsOpen", ClientSize.Height >= S(640)), false);
            gAutoStart.Checked = AutoStartRegistered();
            loadingGuardOptions = false;

            // 트레이 아이콘: 프로그램이 실행 중인 동안 항상 보입니다(작업 표시줄 오른쪽 알림 영역).
            tray = new NotifyIcon();
            try { tray.Icon = Assets.SmallIcon() ?? SystemIcons.Shield; } catch { }
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add(I18n.English ? "Open " + Program.AppName : Program.AppName + I18n.Pick(" 열기", ""), null, delegate { RestoreFromTray(); });
            menu.Items.Add(I18n.T("빠른 검사"), null, delegate { RestoreFromTray(); tabs.SelectedIndex = 0; StartAudit(ScanMode.Quick); });
            trayGuardItem = new ToolStripMenuItem(I18n.T("실시간 감시 켜기"));
            trayGuardItem.Click += delegate { if (guard != null && guard.Running) StopGuard(); else StartGuard(); };
            menu.Items.Add(trayGuardItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(I18n.T("끝내기"), null, delegate { exiting = true; Close(); });
            tray.ContextMenuStrip = menu;
            tray.DoubleClick += delegate { RestoreFromTray(); };
            tray.BalloonTipClicked += delegate { RestoreFromTray(); if (lastBalloonWasAlert) tabs.SelectedTab = guardPage; };
            tray.Visible = true;
            Resize += delegate
            {
                // 감시 중에 최소화하면 작업 표시줄에서 사라지고 트레이에서 계속 감시합니다.
                if (WindowState == FormWindowState.Minimized && guard != null && guard.Running) HideToTray();
            };
            UpdateGuardState();
            if (startNow)
            {
                StartGuard();
                if (guard != null && guard.Running) { WindowState = FormWindowState.Minimized; Hide(); }
            }
        }

        ToolStripMenuItem trayGuardItem;
        bool trayHintShown, lastBalloonWasAlert;

        /// <summary>창을 숨기고 트레이에서 계속 실행합니다. 처음 한 번은 어디로 갔는지 알려 줍니다.</summary>
        void HideToTray()
        {
            Hide();
            if (trayHintShown || tray == null) return;
            trayHintShown = true;
            lastBalloonWasAlert = false;
            try { tray.ShowBalloonTip(6000, Program.AppName, I18n.T("트레이에서 계속 감시합니다. 아이콘을 두 번 누르면 창이 열리고, 오른쪽 단추로 끝낼 수 있습니다."), ToolTipIcon.Info); } catch { }
        }

        void RestoreFromTray()
        {
            UsageLog.Add(UsageLog.Tray, "show", null);
            Show();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Activate();
        }

        /// <summary>
        /// '파일 읽기 감사'를 켜고 끕니다. Windows 감사 정책과 파일의 감사 항목을 바꾸므로 관리자 권한이 필요하고, 무엇을 바꾸는지 먼저 보여 줍니다.
        /// 끄면 달았던 항목을 지우고 정책을 켜기 전 값으로 되돌립니다.
        /// </summary>
        void ToggleReadAudit()
        {
            bool want = gPiiRead.Checked, on = ReadAuditSetup.IsEnabled(Program.DataDir);
            Action revert = delegate { loadingGuardOptions = true; gPiiRead.Checked = ReadAuditSetup.IsEnabled(Program.DataDir); loadingGuardOptions = false; ShowGuardOptionsSummary(); };
            if (want == on) return;
            if (!Platform.IsAdmin)
            {
                Info(I18n.T("파일 읽기 감사는 관리자 권한으로 실행했을 때만 켜고 끌 수 있습니다.\r\n\r\n왼쪽 메뉴의 '환경' → '관리자 권한으로 다시 실행'을 누른 뒤, 이 항목을 다시 체크하세요."));
                revert();
                return;
            }
            string error;
            if (want)
            {
                List<string> files = piiTracker.KnownPaths();
                if (!Ask(I18n.T("파일 읽기 감사를 켭니다. 켜면 어느 프로그램이 개인정보 파일을 읽었는지(브라우저 업로드, 끌어다 놓기, 메일 첨부, 메신저 전송 포함)가 기록됩니다.\r\n\r\n바꾸는 것\r\n  · Windows 감사 정책의 '파일 시스템' 항목을 '성공'으로 켭니다.\r\n  · 알아 둔 개인정보 파일 ") + files.Count + I18n.T("개에 감사 항목(읽기 기록)을 답니다. 파일 내용과 접근 권한은 바뀌지 않습니다.\r\n\r\n기록은 Windows 보안 로그에 남고, 이 프로그램을 관리자 권한으로 실행했을 때 읽어 옵니다.\r\n이 항목의 체크를 풀면 단 항목을 지우고 정책을 원래대로 되돌립니다.\r\n\r\n켤까요?"))) { revert(); return; }
                int added = ReadAuditSetup.Enable(Program.DataDir, files, out error);
                if (added < 0) { Warn(I18n.T("파일 읽기 감사를 켜지 못했습니다: ") + error); revert(); return; }
                Info(I18n.T("파일 읽기 감사를 켰습니다. 감사 항목을 단 파일 ") + added + I18n.T("개.") + (files.Count == 0 ? I18n.T("\r\n\r\n아직 알아 둔 개인정보 파일이 없습니다. 실시간 감시를 켜 두면 찾는 대로 달아 줍니다.") : ""));
            }
            else
            {
                if (!Ask(I18n.T("파일 읽기 감사를 끕니다. 달았던 감사 항목을 지우고, 감사 정책을 켜기 전 값으로 되돌립니다.\r\n\r\n끌까요?"))) { revert(); return; }
                int removed = ReadAuditSetup.Disable(Program.DataDir, out error);
                if (error != null) Warn(error);
                else Info(I18n.T("파일 읽기 감사를 껐습니다. 감사 항목을 지운 파일 ") + removed + I18n.T("개."));
            }
            revert();
            if (guard != null && guard.Running) { StopGuard(); StartGuard(); }
        }

        /// <summary>클립보드 알림을 받기 시작합니다. 내용 검사는 화면이 멈추지 않게 다른 스레드에서 합니다.</summary>
        void StartClipListener()
        {
            StopClipListener();
            if (guard == null || guard.Send == null || !Theme.OnWindows) return;
            try
            {
                clip = new ClipListener();
                clip.Changed += delegate(IList<string> files, string text)
                {
                    Guard g = guard;
                    if (g == null || !g.Running || g.Send == null) return;
                    SendWatch send = g.Send;
                    System.Threading.ThreadPool.QueueUserWorkItem(delegate { try { send.OnClipboard(files, text, DateTime.UtcNow); } catch { } });
                };
            }
            catch (Exception) { clip = null; }
        }

        void StopClipListener()
        {
            if (clip != null) { try { clip.Dispose(); } catch { } clip = null; }
        }

        void ShutdownGuard()
        {
            StopClipListener();
            try { if (guard != null) guard.Dispose(); } catch { }
            guard = null;
            if (tray != null) { tray.Visible = false; tray.Dispose(); tray = null; }
        }

        void GuardOptionsChanged(CheckBox changed)
        {
            if (changed == gAutoStart)
            {
                try { SetAutoStart(gAutoStart.Checked); }
                catch (Exception e)
                {
                    Warn(I18n.T("자동 시작 설정을 바꾸지 못했습니다: ") + e.Message);
                    loadingGuardOptions = true;
                    gAutoStart.Checked = AutoStartRegistered();
                    loadingGuardOptions = false;
                }
                return;
            }
            if (changed == gPiiRead) { ToggleReadAudit(); return; }
            if ((changed == gQuarantine || changed == gKill) && changed.Checked)
            {
                string what = changed == gQuarantine ? I18n.T("위험 판정(70점 이상)을 받은 새 파일을 묻지 않고 격리함으로 옮깁니다. '조치·복구' 화면에서 복원할 수 있습니다.")
                                                    : I18n.T("위험 판정(70점 이상)을 받은 파일로 시작된 프로세스를 묻지 않고 끝냅니다. 저장하지 않은 작업이 사라질 수 있습니다.");
                if (!Ask(what + I18n.T("\r\n자체 분석은 정상 프로그램을 잘못 판정할 수도 있습니다. 켤까요?")))
                {
                    loadingGuardOptions = true;
                    changed.Checked = false;
                    loadingGuardOptions = false;
                    return;
                }
            }
            settings.SetBool("guard.files", gFiles.Checked);
            settings.SetBool("guard.processes", gProcs.Checked);
            settings.SetBool("guard.autoruns", gAutoruns.Checked);
            settings.SetBool("guard.autoQuarantine", gQuarantine.Checked);
            settings.SetBool("guard.autoKill", gKill.Checked);
            settings.SetBool("guard.showSafe", gSafeToo.Checked);
            settings.SetBool("guard.pii.usb", gPiiUsb.Checked);
            settings.SetBool("guard.pii.cloud", gPiiCloud.Checked);
            settings.SetBool("guard.pii.track", gPiiTrack.Checked);
            settings.SetBool("guard.pii.send", gPiiSend.Checked);
            ShowGuardOptionsSummary();
            settings.Save();
            if (guard != null && guard.Running)
            {
                // 감시 대상이 바뀌면 다시 시작해야 적용됩니다. 조치 옵션은 바로 적용됩니다.
                guard.AutoQuarantine = gQuarantine.Checked;
                guard.AutoKill = gKill.Checked;
                if (changed == gFiles || changed == gProcs || changed == gAutoruns || changed == gPiiUsb || changed == gPiiCloud || changed == gPiiTrack || changed == gPiiSend) { StopGuard(); StartGuard(); }
            }
        }

        void StartGuard()
        {
            if (guard != null && guard.Running) return;
            if (!gFiles.Checked && !gProcs.Checked && !gAutoruns.Checked && !gPiiUsb.Checked && !gPiiCloud.Checked && !gPiiTrack.Checked && !gPiiSend.Checked && PiiWatchFolders().Count == 0) { Info(I18n.T("감시할 대상을 하나 이상 고르세요.")); return; }
            config = AppConfig.Load(Program.ConfigDir);
            guard = new Guard(NewScanner(), config, quarantine);
            guard.WatchFiles = gFiles.Checked;
            guard.WatchProcesses = gProcs.Checked;
            guard.WatchAutoruns = gAutoruns.Checked;
            guard.AutoQuarantine = gQuarantine.Checked;
            guard.AutoKill = gKill.Checked;
            guard.WatchPiiUsb = gPiiUsb.Checked;
            guard.WatchPiiCloud = gPiiCloud.Checked;
            guard.PiiFolders = PiiWatchFolders();
            guard.TrackPiiLocal = gPiiTrack.Checked;
            guard.Tracker = piiTracker;
            guard.WatchSend = gPiiSend.Checked;
            guard.WatchRead = ReadAuditSetup.IsEnabled(Program.DataDir);
            guard.DataDir = Program.DataDir;
            // 시험용 숨은 설정: 모든 프로그램의 선택·붙여 넣기 흔적을 기록, 이동을 기록할 PC 안 폴더를 따로 지정
            guard.SendAllApps = settings.GetBool("guard.send.allapps", false);
            if (settings.GetBool("guard.send.debug", false))
            {
                // 진단용 숨은 설정: 판단 과정을 데이터 폴더의 send-debug.txt에 적습니다(파일 내용·복사한 글자는 적지 않음).
                string debugFile = Path.Combine(Program.DataDir, "send-debug.txt");
                object debugLock = new object();
                guard.SendTrace = delegate(string line) { lock (debugLock) { try { File.AppendAllText(debugFile, line + "\r\n"); } catch { } } };
            }
            List<string> roots = new List<string>();
            foreach (string part in (settings.Get("guard.pii.roots", "") ?? "").Split('|')) if (part.Trim().Length > 0 && Directory.Exists(part.Trim())) roots.Add(part.Trim());
            if (roots.Count > 0) guard.LocalRoots = roots;
            guard.Event += delegate(GuardEvent ev)
            {
                // 감시 스레드에서 불리므로 화면 스레드로 넘깁니다.
                try { if (!IsDisposed && IsHandleCreated) BeginInvoke((Action)delegate { OnGuardEvent(ev); }); } catch { }
            };
            try { guard.Start(); }
            catch (Exception e) { Warn(I18n.T("감시를 시작하지 못했습니다: ") + e.Message); guard = null; return; }
            StartClipListener();
            UsageLog.Add(UsageLog.Guard, "on", "files=" + (guard.WatchFiles ? 1 : 0) + ";procs=" + (guard.WatchProcesses ? 1 : 0) + ";autoruns=" + (guard.WatchAutoruns ? 1 : 0)
                + ";usb=" + (guard.WatchPiiUsb ? 1 : 0) + ";cloud=" + (guard.WatchPiiCloud ? 1 : 0) + ";track=" + (guard.TrackPiiLocal ? 1 : 0) + ";send=" + (guard.WatchSend ? 1 : 0)
                + ";read=" + (guard.WatchRead ? 1 : 0) + ";folders=" + guard.PiiFolders.Count + ";autoq=" + (guard.AutoQuarantine ? 1 : 0) + ";autokill=" + (guard.AutoKill ? 1 : 0));
            guardToggle.Text = I18n.T("감시 중지");
            guardTimer.Start();
            UpdateGuardState();
        }

        void StopGuard()
        {
            guardTimer.Stop();
            if (guard != null && guard.Running) UsageLog.Add(UsageLog.Guard, "off", null);
            if (guard != null) guard.Stop();
            StopClipListener();
            guardToggle.Text = I18n.T("감시 시작");
            UpdateGuardState();
        }

        void UpdateGuardState()
        {
            bool on = guard != null && guard.Running;
            ShowGuardIndicator(on);
            if (trayGuardItem != null) trayGuardItem.Text = on ? I18n.T("실시간 감시 끄기") : I18n.T("실시간 감시 켜기");
            if (tray != null) tray.Text = Program.AppName + (on ? I18n.T(" — 실시간 감시 중") : I18n.T(" — 실행 중(감시 꺼짐)"));
            guardTitle.Text = on ? Lang.T("●  실시간 감시 중") : (Lang.English ? "○  Real-time watch is off" : I18n.T("○  실시간 감시 꺼짐"));
            guardTitle.ForeColor = on ? Theme.GoldLight : Color.White;
            if (on) Theme.OnNavy(guardToggle); else { Theme.Primary(guardToggle); ((SButton)guardToggle).OnDark = true; }
            guardToggle.Invalidate();
            guardToggle.Text = Lang.T(on ? I18n.T("감시 중지") : I18n.T("감시 시작"));
            if (!on) { guardState.Text = Lang.T(GuardOffText); return; }
            if (Lang.English)
            {
                guardState.Text = "Checked: files " + guard.FilesChecked + " · processes " + guard.ProcessesChecked + (guard.WatchPii ? " · documents " + guard.PiiChecked : "") + " · alerts " + guard.Alerts + GuardExtra()
                    + "\r\nWatched folders: " + (guard.WatchFiles ? string.Join(" · ", guard.Folders.ToArray()) : "(file watching is off)");
                return;
            }
            // 첫 줄이 길어 다음 줄로 넘어가면 둘째 줄(감시 폴더)과 붙어 보이므로 짧게 씁니다.
            guardState.Text = I18n.T("확인: 새 파일 ") + guard.FilesChecked + I18n.T(" · 프로세스 ") + guard.ProcessesChecked + (guard.WatchPii ? I18n.T(" · 문서 ") + guard.PiiChecked : "") + I18n.T(" · 알림 ") + guard.Alerts + I18n.T("건") + GuardExtra()
                + I18n.T("\r\n감시 폴더: ") + (guard.WatchFiles ? string.Join(" · ", guard.Folders.ToArray()) : I18n.T("(파일 감시 꺼짐)"));
        }

        /// <summary>평소에는 빈 글. 감시가 밀리거나 끊겼을 때만 상태 줄에 덧붙입니다(숨기지 않고 보이게).</summary>
        string GuardExtra()
        {
            if (guard == null) return "";
            return GuardExtraText(guard.Queued, guard.CatchingUp, guard.Disconnected, guard.GaveUp);
        }

        internal static string GuardExtraText(int queued, bool catchingUp, int disconnected, int gaveUp)
        {
            StringBuilder sb = new StringBuilder();
            if (queued >= 50) sb.Append(string.Format(I18n.T(" · 확인 대기 {0}"), queued));
            if (catchingUp) sb.Append(I18n.T(" · 놓친 변경 다시 훑는 중"));
            if (disconnected > 0) sb.Append(string.Format(I18n.T(" · 감시 끊긴 폴더 {0}"), disconnected));
            if (gaveUp > 0) sb.Append(string.Format(I18n.T(" · 확인 못 한 파일 {0}"), gaveUp));
            return sb.ToString();
        }

        DateTime usageInventoryBegan = DateTime.MinValue;
        int usageNotices;

        /// <summary>
        /// 감시 알림을 사용 기록에 적습니다: 알림의 종류(이 프로그램의 낱말)와 판정만. 파일 이름·경로·프로세스 이름은 적지 않습니다.
        /// 안전 판정의 평소 기록(새 프로세스가 뜰 때마다 생김)은 적지 않고, 한 번 켠 동안 300줄까지만 적습니다.
        /// </summary>
        void NoteGuardEvent(GuardEvent ev)
        {
            if (!UsageLog.On || ev == null) return;
            bool own = ev.Kind == I18n.T("감시");
            if (!own && ev.Verdict == Verdict.Safe) return;
            if (own)
            {
                string key = UsageLog.Name(ev.Message);
                if (key != null && key.StartsWith(InventoryStartHead, StringComparison.Ordinal)) usageInventoryBegan = ev.When;
                else if (key != null && key.StartsWith(InventoryEndHead, StringComparison.Ordinal) && usageInventoryBegan != DateTime.MinValue)
                {
                    UsageLog.Add(UsageLog.Inventory, "-", "sec=" + (long)Math.Max(0, (ev.When - usageInventoryBegan).TotalSeconds));
                    usageInventoryBegan = DateTime.MinValue;
                }
                if (usageNotices++ < 300) UsageLog.Add("guard-msg", key ?? UsageLog.Other, null);
                return;
            }
            if (usageNotices++ < 300)
                UsageLog.Add(UsageLog.Notice, UsageLog.Name(ev.Kind) ?? UsageLog.Other, "verdict=" + (ev.Verdict == Verdict.Danger ? 2 : 1) + ";auto=" + (string.IsNullOrEmpty(ev.Action) ? 0 : 1));
        }

        // 감시가 보내는 "알아 두기 시작/끝" 알림 문구의 앞부분(Engine/Guard.cs의 문구와 같아야 합니다. 자가 진단이 확인)
        internal const string InventoryStartHead = "개인정보 파일 알아 두기 시작";
        internal const string InventoryEndHead = "개인정보 파일 알아 두기 끝";

        void OnGuardEvent(GuardEvent ev)
        {
            NoteGuardEvent(ev);
            if (guardList == null || guardList.IsDisposed) return;
            if (ev.Verdict == Verdict.Safe && ev.Kind != I18n.T("감시") && !gSafeToo.Checked) return;
            ListViewItem it = new ListViewItem(ev.When.ToString("HH:mm:ss"));
            it.SubItems.Add(ev.Kind);
            it.SubItems.Add(ev.Kind == I18n.T("감시") ? "-" : Labels.Of(ev.Verdict));
            it.SubItems.Add(ev.Subject ?? "");
            it.SubItems.Add(ev.Message ?? "");
            it.SubItems.Add(ev.Action ?? "");
            it.Tag = ev;
            if (ev.Verdict != Verdict.Safe) it.BackColor = RowColor(ev.Verdict);
            guardList.Items.Insert(0, it);
            while (guardList.Items.Count > 2000) guardList.Items.RemoveAt(guardList.Items.Count - 1);
            if (ev.Verdict != Verdict.Safe && tray != null)
            {
                lastBalloonWasAlert = true;
                string title = (ev.Verdict == Verdict.Danger ? I18n.T("위험: ") : I18n.T("주의: ")) + ev.Kind;
                string text = PathRules.FileName(ev.Subject ?? "") + (ev.Action.Length > 0 ? " — " + ev.Action : "");
                if (ev.Kind == I18n.T("문서 대량 변경")) text = ev.Message ?? "";      // 파일 하나가 아니라 일어난 일을 알림에 적습니다
                try { tray.ShowBalloonTip(8000, title, text.Length > 200 ? text.Substring(0, 200) : (text.Length == 0 ? ev.Kind : text), ev.Verdict == Verdict.Danger ? ToolTipIcon.Error : ToolTipIcon.Warning); } catch { }
            }
            if (ev.Action == I18n.T("격리함으로 옮김")) RefreshQuarantine();
        }

        void GuardQuarantineSelected()
        {
            if (guardList.SelectedItems.Count == 0) { Info(I18n.T("기록에서 항목을 먼저 고르세요.")); return; }
            GuardEvent ev = (GuardEvent)guardList.SelectedItems[0].Tag;
            if (ev.File == null) { Info(I18n.T("이 기록에는 격리할 파일이 없습니다.")); return; }
            if (!File.Exists(ev.File.Path)) { Info(I18n.T("파일이 지금은 없습니다(이미 지워졌거나 격리됨): ") + ev.File.Path); return; }
            string why;
            if (!Scanner.CanQuarantine(ev.File, out why)) { Info(why); return; }
            if (!Ask(I18n.T("이 파일을 격리함으로 옮깁니다. '조치·복구' 화면에서 복원할 수 있습니다.\r\n\r\n") + ev.File.Path + I18n.T("\r\n\r\n계속할까요?"))) return;
            try { quarantine.Add(ev.File.Path, QuarantineReason.Of(ev.File, true), ev.File.Sha256); RefreshQuarantine(); Info(I18n.T("격리했습니다.")); }
            catch (UnauthorizedAccessException) { Warn(I18n.T("권한이 없습니다. 실행 중인 프로그램이면 먼저 끝내고, 보호된 폴더라면 관리자 권한으로 다시 실행하세요.")); }
            catch (Exception e) { Warn(I18n.T("격리하지 못했습니다: ") + e.Message); }
        }

        // ---------- Windows 시작 시 자동 실행(내 계정의 Run 키) ----------

        static bool AutoStartRegistered()
        {
            if (!Platform.IsWindows) return false;
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKeyPath))
                    {
                    if (k == null) return false;
                    if (k.GetValue(AutoStartName) != null) return true;
                    foreach (string old in OldAutoStartNames) if (k.GetValue(old) != null) return true;
                    return false;
                }
            }
            catch { return false; }
        }

        /// <summary>이름이 바뀌기 전에 등록한 자동 시작이 있으면, 지금 실행 파일을 가리키는 새 이름으로 바꿔 적습니다.</summary>
        static void MigrateAutoStart()
        {
            try
            {
                if (!Platform.IsWindows) return;
                bool old = false;
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RunKeyPath))
                {
                    if (k == null) return;
                    foreach (string n in OldAutoStartNames) if (k.GetValue(n) != null) old = true;
                }
                if (old) SetAutoStart(true);
            }
            catch { }
        }

        static void SetAutoStart(bool on)
        {
            if (!Platform.IsWindows) throw new InvalidOperationException(I18n.T("Windows에서만 설정할 수 있습니다."));
            using (RegistryKey k = Registry.CurrentUser.CreateSubKey(RunKeyPath))
            {
                if (on) k.SetValue(AutoStartName, "\"" + Application.ExecutablePath + "\" --guard", RegistryValueKind.String);
                else k.DeleteValue(AutoStartName, false);
                foreach (string old in OldAutoStartNames) k.DeleteValue(old, false);
            }
        }
    }
}
