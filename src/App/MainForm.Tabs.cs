// 상세 탭: 성능 / 자동 실행 / PC 설정 / 브라우저.
// 첫 화면의 검사 결과가 여기에도 채워지고, 탭마다 따로 다시 점검할 수도 있습니다.
using System;
using System.Collections.Generic;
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
    public partial class MainForm
    {
        TabPage perfPage, autorunPage, hardeningPage, browserPage;

        Scanner NewScanner()
        {
            Scanner sc = new Scanner(config, env);
            sc.Exclude(Program.QuarantineDir);
            return sc;
        }

        // ====================================================================
        // 성능
        // ====================================================================

        ListView perfList; Label perfSummary; TextBox perfAdvice; CheckBox perfAuto; Timer perfTimer;
        int startupEnabled, startupThirdParty;

        TabPage BuildPerfTab()
        {
            perfPage = new TabPage("성능");
            FlowLayoutPanel bar = Bar(DockStyle.Top);
            bar.Controls.Add(BtnMain(I18n.T("지금 측정 (3초)"), delegate { MeasurePerf(false); }));
            perfAuto = Check(I18n.T("10초마다 자동 측정"), false);
            perfAuto.CheckedChanged += delegate { perfTimer.Enabled = perfAuto.Checked; };
            bar.Controls.Add(Btn(I18n.T("체크한 프로그램 끝내기"), delegate { KillChecked(); }));
            bar.Controls.Add(perfAuto);
            bar.Controls.Add(Gap());
            bar.Controls.Add(BtnLink(I18n.T("파일 위치 열기"), delegate { if (perfList.SelectedItems.Count > 0) OpenInExplorer(((ProcGroup)perfList.SelectedItems[0].Tag).Path); }));
            bar.Controls.Add(BtnLink(I18n.T("작업 관리자"), delegate { try { Process.Start("taskmgr.exe"); } catch (Exception e) { Warn(e.Message); } }));

            perfSummary = new Label();
            perfSummary.Dock = DockStyle.Top;
            perfSummary.Height = S(64);
            perfSummary.Padding = new Padding(2, 4, 8, 4);
            perfSummary.ForeColor = Theme.InkSoft;
            perfSummary.Text = I18n.T("'지금 측정'을 누르면 3초 동안 사용량을 재서, 부담이 큰 프로그램부터 보여 줍니다. 첫 화면의 검사에도 측정이 들어 있습니다.");

            perfList = Grid(true, I18n.T("프로그램"), 170, I18n.T("개수"), 45, "CPU %", 60, I18n.T("메모리"), 80, "GPU %", 55, I18n.T("디스크"), 80, I18n.T("서명·게시자"), 170, I18n.T("판단"), 260, I18n.T("경로"), 320);

            perfAdvice = new TextBox();
            perfAdvice.Multiline = true;
            perfAdvice.ReadOnly = true;
            perfAdvice.ScrollBars = ScrollBars.Vertical;
            perfAdvice.BorderStyle = BorderStyle.None;
            perfAdvice.BackColor = Theme.Card;
            perfAdvice.ForeColor = Theme.Ink;

            perfTimer = new Timer();
            perfTimer.Interval = 10000;
            perfTimer.Tick += delegate { if (!busy && tabs.SelectedTab == perfPage && WindowState != FormWindowState.Minimized) MeasurePerf(true); };

            perfList.BorderStyle = BorderStyle.None;
            perfPage.Controls.Add(InCard(perfList, DockStyle.Fill, 0));
            perfPage.Controls.Add(perfSummary);
            perfPage.Controls.Add(bar);
            perfPage.Controls.Add(InCard(perfAdvice, DockStyle.Bottom, S(104)));
            ((SList)perfList).EmptyTitle = I18n.T("아직 측정하지 않았습니다");
            ((SList)perfList).EmptyHint = I18n.T("'지금 측정'을 누르면 3초 동안 사용량을 잽니다.");
            return perfPage;
        }

        void MeasurePerf(bool quiet)
        {
            if (busy) { if (!quiet) Info(I18n.T("다른 점검이 진행 중입니다. 끝난 뒤에 다시 시도하세요.")); return; }
            Scanner sc = NewScanner();
            int se = startupEnabled, st = startupThirdParty;
            RunBusy(I18n.T("성능 측정"), delegate { return Perf.Measure(3000, sc, se, st, null); }, delegate(object r) { ShowPerf((PerfSnapshot)r); });
        }

        void ShowPerf(PerfSnapshot p)
        {
            SystemPerf s = p.System;
            perfSummary.Text =
                "CPU " + (s.CpuPercent < 0 ? I18n.T("확인 불가") : s.CpuPercent.ToString("0") + "%") + (s.CpuName.Length > 0 ? " (" + s.CpuName + ")" : "")
                + I18n.T("   메모리 ") + (s.MemTotal > 0 ? PerfRules.Size(s.MemUsed) + " / " + PerfRules.Size(s.MemTotal) + " (" + (s.MemUsed * 100.0 / s.MemTotal).ToString("0") + "%)" : I18n.T("확인 불가"))
                + "   GPU " + (s.GpuPercent < 0 ? I18n.T("확인 불가 — ") + s.GpuNote : s.GpuPercent.ToString("0") + "%") + (s.GpuName.Length > 0 ? " (" + s.GpuName + ")" : "")
                + I18n.T("\r\n드라이브 ") + (s.Drives.Count == 0 ? I18n.T("확인 불가") : string.Join("   ", s.Drives.ToArray()))
                + I18n.T("\r\n프로세스 ") + s.ProcessCount + I18n.T("개 · 켠 지 ") + (s.UptimeHours < 0 ? I18n.T("확인 불가") : s.UptimeHours >= 48 ? (s.UptimeHours / 24).ToString("0.0") + I18n.T("일") : s.UptimeHours.ToString("0.0") + I18n.T("시간")) + I18n.T(" · 측정 방법: ") + s.CpuSource;
            perfList.BeginUpdate();
            perfList.Items.Clear();
            int shown = 0;
            foreach (ProcGroup g in p.Groups)
            {
                if (shown++ >= 300) break;
                ListViewItem it = new ListViewItem(g.Name);
                it.SubItems.Add(g.Count.ToString());
                it.SubItems.Add(g.CpuKnown ? g.CpuPercent.ToString("0.0") : "-");
                it.SubItems.Add(PerfRules.Size(g.MemBytes));
                it.SubItems.Add(g.GpuKnown ? g.GpuPercent.ToString("0") : "-");
                it.SubItems.Add(g.IoBytesPerSec > 0 ? PerfRules.Size(g.IoBytesPerSec) + I18n.T("/초") : "-");
                it.SubItems.Add(g.File == null ? (g.Path.Length == 0 ? I18n.T("경로 확인 불가(보호된 프로세스)") : I18n.T("확인 안 함")) : (g.File.Signer ?? I18n.T("서명 ") + Labels.Of(g.File.Signature)));
                it.SubItems.Add(g.Note);
                it.SubItems.Add(g.Path);
                it.Tag = g;
                if (g.Verdict != Verdict.Safe) it.BackColor = RowColor(g.Verdict);
                perfList.Items.Add(it);
            }
            perfList.EndUpdate();
            StringBuilder sb = new StringBuilder(I18n.T("권장 조치\r\n"));
            foreach (string r in p.Recommendations) sb.Append("  · ").Append(r).Append("\r\n");
            foreach (string e in p.Errors) sb.Append(I18n.T("  (알림) ")).Append(e).Append("\r\n");
            SetText(perfAdvice, sb.ToString());
        }

        void KillChecked()
        {
            if (perfList.CheckedItems.Count == 0) { Info(I18n.T("끝낼 프로그램을 먼저 체크하세요.")); return; }
            List<int> pids = new List<int>();
            StringBuilder names = new StringBuilder();
            foreach (ListViewItem it in perfList.CheckedItems)
            {
                ProcGroup g = (ProcGroup)it.Tag;
                if (Perf.IsCritical(g.Name)) { names.Append("  · ").Append(g.Name).Append(I18n.T(" — Windows 필수 프로세스라 제외\r\n")); continue; }
                pids.AddRange(g.Pids);
                names.Append("  · ").Append(g.Name).Append(I18n.T(" (프로세스 ")).Append(g.Count).Append(I18n.T("개)\r\n"));
            }
            if (pids.Count == 0) { Info(I18n.T("끝낼 수 있는 프로그램이 없습니다.\r\n\r\n") + names); return; }
            if (!Ask(I18n.T("아래 프로그램을 강제로 끝냅니다. 저장하지 않은 작업은 사라집니다.\r\n\r\n") + names + I18n.T("\r\n계속할까요?"))) return;
            string report;
            int done = Perf.Kill(pids, out report);
            Info(I18n.T("끝낸 프로세스 ") + done + I18n.T("개") + (report.Length > 0 ? "\r\n\r\n" + report : ""));
            MeasurePerf(true);
        }

        // ====================================================================
        // 자동 실행
        // ====================================================================

        ListView autorunList; CheckBox hideMicrosoft; Label autorunCount;
        List<AutorunEntry> autoruns = new List<AutorunEntry>();

        TabPage BuildAutorunsTab()
        {
            autorunPage = new TabPage("자동 실행");
            FlowLayoutPanel bar = Bar(DockStyle.Top);
            bar.Controls.Add(BtnMain(I18n.T("다시 점검"), delegate { RefreshAutoruns(); }));
            hideMicrosoft = Check(I18n.T("Microsoft 항목 숨기기"), true);
            hideMicrosoft.CheckedChanged += delegate { FillAutoruns(); };
            bar.Controls.Add(Btn(I18n.T("체크한 항목 끄기"), delegate { ToggleAutoruns(false); }));
            bar.Controls.Add(Btn(I18n.T("체크한 항목 켜기"), delegate { ToggleAutoruns(true); }));
            bar.Controls.Add(hideMicrosoft);
            bar.Controls.Add(Gap());
            bar.Controls.Add(BtnLink(I18n.T("기준으로 저장"), delegate { SaveAutorunBaseline(); }));
            bar.Controls.Add(BtnLink(I18n.T("작업 스케줄러"), delegate { try { Process.Start("taskschd.msc"); } catch (Exception e) { Warn(e.Message); } }));
            bar.Controls.Add(BtnLink(I18n.T("서비스"), delegate { try { Process.Start("services.msc"); } catch (Exception e) { Warn(e.Message); } }));
            autorunCount = Lbl(I18n.T("첫 화면에서 검사하거나 '다시 점검'을 누르세요."));
            bar.Controls.Add(autorunCount);
            autorunList = Grid(true, I18n.T("판정"), 82, I18n.T("점수"), 45, I18n.T("종류"), 110, I18n.T("이름"), 220, I18n.T("상태"), 80, I18n.T("서명자"), 170, I18n.T("명령"), 360, I18n.T("위치"), 220, I18n.T("근거"), 420);
            autorunList.DoubleClick += delegate { ShowAutorunDetail(); };
            Cards(autorunList, I18n.T("아직 점검하지 않았습니다"), I18n.T("'다시 점검'을 누르면 Windows가 켜질 때 함께 시작되는 항목을 읽어 옵니다."), 0, 3, new int[] { 2, 5, 6 }, new int[] { 4 }, -1);
            Label note = new Label();
            note.Dock = DockStyle.Bottom;
            note.Height = S(44);
            note.Padding = new Padding(8, 2, 8, 2);
            note.Text = I18n.T("켜기·끄기는 작업 관리자의 '시작 앱'과 같은 방식이라 언제든 되돌릴 수 있고, Run 키와 시작프로그램 폴더 항목에만 됩니다(모든 사용자용 항목은 관리자 권한 필요).\r\n예약 작업과 서비스는 '작업 스케줄러'·'서비스' 버튼으로 여는 Windows 화면에서 바꾸세요.");
            FitNote(note);
            autorunPage.Controls.Add(autorunList);
            autorunPage.Controls.Add(bar);
            autorunPage.Controls.Add(note);
            return autorunPage;
        }

        void RefreshAutoruns()
        {
            config = AppConfig.Load(Program.ConfigDir);
            Scanner sc = NewScanner();
            AppConfig cfg = config;
            string baselinePath = Path.Combine(Program.DataDir, "autoruns-baseline.txt");
            RunBusy(I18n.T("자동 실행 항목 점검"), delegate
            {
                List<string> errors = new List<string>();
                List<AutorunEntry> list = Autoruns.Collect(sc, cfg, null, null, errors);
                Dictionary<string, bool> baseline = AutorunRules.LoadBaseline(baselinePath);
                bool created = false;
                int fresh = 0;
                if (baseline == null && list.Count > 0) { AutorunRules.SaveBaseline(baselinePath, list); created = true; }
                else fresh = AutorunRules.MarkNew(list, baseline);
                return new object[] { list, errors, created, fresh };
            }, delegate(object r)
            {
                object[] o = (object[])r;
                ShowAutoruns((List<AutorunEntry>)o[0], (bool)o[2], (int)o[3]);
                List<string> errors = (List<string>)o[1];
                if (errors.Count > 0) Warn(I18n.T("읽지 못한 영역이 있습니다:\r\n\r\n") + string.Join("\r\n", errors.ToArray()));
            });
        }

        void ShowAutoruns(List<AutorunEntry> list, bool baselineCreated, int fresh)
        {
            autoruns = list ?? new List<AutorunEntry>();
            startupEnabled = startupThirdParty = 0;
            foreach (AutorunEntry e in autoruns)
            {
                if (!e.Enabled || (e.Kind != AutorunKind.RunKey && e.Kind != AutorunKind.StartupFolder)) continue;
                startupEnabled++;
                if (!e.MicrosoftSigned) startupThirdParty++;
            }
            FillAutoruns();
            if (baselineCreated) autorunCount.Text += I18n.T(" · 지금 상태를 기준 목록으로 저장했습니다(다음부터 새로 생긴 항목을 표시)");
            else if (fresh > 0) autorunCount.Text += I18n.T(" · 기준 목록 이후 새로 생긴 항목 ") + fresh + I18n.T("개");
        }

        void FillAutoruns()
        {
            List<AutorunEntry> sorted = new List<AutorunEntry>(autoruns);
            sorted.Sort(delegate(AutorunEntry a, AutorunEntry b)
            {
                int c = b.Score.CompareTo(a.Score);
                if (c != 0) return c;
                c = b.IsNew.CompareTo(a.IsNew);
                if (c != 0) return c;
                c = ((int)a.Kind).CompareTo((int)b.Kind);
                return c != 0 ? c : string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase);
            });
            autorunList.BeginUpdate();
            autorunList.Items.Clear();
            int shown = 0, risky = 0;
            foreach (AutorunEntry e in sorted)
            {
                if (e.Verdict != Verdict.Safe) risky++;
                if (hideMicrosoft.Checked && e.MicrosoftSigned && e.Verdict == Verdict.Safe && !e.IsNew) continue;
                ListViewItem it = new ListViewItem(Labels.Of(e.Verdict));
                it.SubItems.Add(e.Score.ToString());
                it.SubItems.Add(e.KindText);
                it.SubItems.Add(e.Name);
                it.SubItems.Add((e.Enabled ? I18n.T("사용 중") : I18n.T("꺼짐")) + (e.IsNew ? I18n.T(" · 새 항목") : ""));
                it.SubItems.Add(e.File == null ? (e.TargetMissing ? I18n.T("대상 없음") : "-") : (e.File.Signer ?? I18n.T("서명 ") + Labels.Of(e.File.Signature)));
                it.SubItems.Add(e.Command ?? "");
                it.SubItems.Add(e.Location ?? "");
                it.SubItems.Add(string.Join(" / ", e.Reasons.ToArray()));
                it.Tag = e;
                if (e.Verdict != Verdict.Safe) it.BackColor = RowColor(e.Verdict);
                else if (e.IsNew) it.BackColor = Theme.RowNew;
                else if (!e.Enabled) it.ForeColor = SystemColors.GrayText;
                autorunList.Items.Add(it);
                shown++;
            }
            autorunList.EndUpdate();
            autorunCount.Text = Lang.English ? "Showing " + shown + " · Total " + autoruns.Count + " · Danger/Caution " + risky
                : I18n.T("표시 ") + shown + I18n.T("개 · 전체 ") + autoruns.Count + I18n.T("개 · 위험·주의 ") + risky + I18n.T("개");
        }

        void ShowAutorunDetail()
        {
            if (autorunList.SelectedItems.Count == 0) return;
            AutorunEntry e = (AutorunEntry)autorunList.SelectedItems[0].Tag;
            UsageLog.Add("detail", "autorun", null);
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("이름: ")).Append(e.Name).Append(I18n.T("\r\n종류: ")).Append(e.KindText).Append(I18n.T("\r\n위치: ")).Append(e.Location)
              .Append(I18n.T("\r\n상태: ")).Append(e.Enabled ? I18n.T("사용 중") : I18n.T("꺼짐")).Append(e.IsNew ? I18n.T(" · 기준 목록 이후 새로 생긴 항목") : "")
              .Append(I18n.T("\r\n판정: ")).Append(Labels.Of(e.Verdict)).Append(I18n.T(" (점수 ")).Append(e.Score).Append(")")
              .Append(I18n.T("\r\n명령: ")).Append(e.Command).Append(I18n.T("\r\n대상 파일: ")).Append(string.IsNullOrEmpty(e.TargetPath) ? I18n.T("(특정 불가)") : e.TargetPath).Append(e.TargetMissing ? I18n.T(" (없음)") : "").Append("\r\n");
            if (!string.IsNullOrEmpty(e.Author)) sb.Append(I18n.T("작성자: ")).Append(e.Author).Append("\r\n");
            if (e.File != null)
                sb.Append(I18n.T("서명: ")).Append(Labels.Of(e.File.Signature)).Append(e.File.Signer == null ? "" : " — " + e.File.Signer).Append("\r\nSHA-256: ").Append(e.File.Sha256 ?? I18n.T("확인 불가")).Append("\r\n");
            sb.Append(I18n.T("\r\n판단 근거:\r\n"));
            foreach (string why in e.Reasons) sb.Append("  · ").Append(why).Append("\r\n");
            if (e.Reasons.Count == 0) sb.Append(I18n.T("  · 주의할 신호 없음\r\n"));
            ShowText(I18n.T("자동 실행 항목 상세"), sb.ToString());
        }

        void ToggleAutoruns(bool enable)
        {
            if (autorunList.CheckedItems.Count == 0) { Info((enable ? I18n.T("켤") : I18n.T("끌")) + I18n.T(" 항목을 먼저 체크하세요.")); return; }
            StringBuilder report = new StringBuilder();
            int done = 0;
            foreach (ListViewItem it in autorunList.CheckedItems)
            {
                AutorunEntry e = (AutorunEntry)it.Tag;
                if (!e.CanToggle) { report.Append(e.Name).Append(": ").Append(e.KindText).Append(I18n.T(" 항목은 여기서 켜고 끌 수 없습니다.\r\n")); continue; }
                try { Autoruns.SetEnabled(e, enable); NoteAutorun(e, enable); done++; }
                catch (UnauthorizedAccessException) { report.Append(e.Name).Append(I18n.T(": 모든 사용자용 항목이라 관리자 권한이 필요합니다('환경' 화면에서 관리자 권한으로 다시 실행).\r\n")); }
                catch (Exception ex) { report.Append(e.Name).Append(": ").Append(ex.Message).Append("\r\n"); }
            }
            ShowAutoruns(autoruns, false, 0);
            RefreshActions();
            Info((enable ? I18n.T("켠") : I18n.T("끈")) + I18n.T(" 항목 ") + done + I18n.T("개. 다음 로그온부터 적용됩니다.") + (report.Length > 0 ? "\r\n\r\n" + report : ""));
        }

        void SaveAutorunBaseline()
        {
            if (autoruns.Count == 0) { Info(I18n.T("먼저 점검을 실행하세요.")); return; }
            if (!Ask(I18n.T("지금 있는 자동 실행 항목 ") + autoruns.Count + I18n.T("개를 기준 목록으로 저장합니다. 다음 점검부터는 이 뒤에 새로 생긴 항목만 '새 항목'으로 표시합니다. 계속할까요?"))) return;
            try
            {
                AutorunRules.SaveBaseline(Path.Combine(Program.DataDir, "autoruns-baseline.txt"), autoruns);
                foreach (AutorunEntry e in autoruns) e.IsNew = false;
                FillAutoruns();
            }
            catch (Exception e) { Warn(I18n.T("저장하지 못했습니다: ") + e.Message); }
        }

        // ====================================================================
        // PC 설정(취약점)
        // ====================================================================

        ListView hardeningList; Label hardeningCount;

        TabPage BuildHardeningTab()
        {
            hardeningPage = new TabPage("PC 설정");
            FlowLayoutPanel bar = Bar(DockStyle.Top);
            bar.Controls.Add(BtnMain(I18n.T("다시 점검"), delegate { RefreshHardening(); }));
            bar.Controls.Add(Btn(I18n.T("취약 항목 모두 조치"), delegate { FixHardening(true); }));
            bar.Controls.Add(Btn(I18n.T("체크한 항목 조치"), delegate { FixHardening(false); }));
            bar.Controls.Add(Gap());
            bar.Controls.Add(BtnLink(I18n.T("조치 내역·되돌리기"), delegate { ShowFixHistory(); }));
            bar.Controls.Add(BtnLink(I18n.T("설정 화면 열기"), delegate { OpenHardening(); }));
            hardeningCount = Lbl(I18n.T("첫 화면에서 검사하거나 '다시 점검'을 누르세요. "));
            bar.Controls.Add(hardeningCount);
            hardeningList = Grid(true, I18n.T("상태"), 110, I18n.T("영역"), 100, I18n.T("조치"), 150, I18n.T("항목"), 250, I18n.T("이 PC의 값"), 430, I18n.T("권장 조치"), 520);
            Cards(hardeningList, I18n.T("아직 점검하지 않았습니다"), I18n.T("'다시 점검'을 누르면 이 PC의 보안 설정 21개와 이벤트 기록 5종을 읽어 옵니다."), 0, 3, new int[] { 1, 4 }, new int[] { 2 }, 5);
            hardeningList.DoubleClick += delegate
            {
                if (hardeningList.SelectedItems.Count == 0) return;
                HardeningItem h = (HardeningItem)hardeningList.SelectedItems[0].Tag;
                ShowText(h.Title, I18n.T("상태: ") + HardeningItem.StatusText(h.Status) + I18n.T("\r\n영역: ") + h.Area + I18n.T("\r\n\r\n이 PC의 값:\r\n  ") + h.Detail + I18n.T("\r\n\r\n권장 조치:\r\n  ") + (h.Advice ?? I18n.T("조치할 것 없음"))
                    + (string.IsNullOrEmpty(h.Plain) ? "" : "\r\n\r\n" + I18n.T("쉬운 말 풀이\r\n") + "  " + h.Plain.Replace("\r\n", "\r\n  ")));
            };
            hardeningPage.Controls.Add(hardeningList);
            hardeningPage.Controls.Add(bar);
            return hardeningPage;
        }

        void RefreshHardening()
        {
            AppConfig cfg = config;
            RunBusy(I18n.T("PC 설정 점검"), delegate
            {
                List<string> names = null;
                try { names = new List<string>(); foreach (InstalledProgram p in Inventory.ListPrograms(cfg)) names.Add(p.Name); }
                catch { names = null; }
                return Hardening.Run(names, cfg.DetectRules);
            }, delegate(object r) { ShowHardening((List<HardeningItem>)r); });
        }

        /// <summary>PC 설정을 지금 다시 읽습니다(화면 스레드에서, 2~3초).</summary>
        List<HardeningItem> CollectHardeningNow()
        {
            List<string> names = null;
            try { names = new List<string>(); foreach (InstalledProgram p in Inventory.ListPrograms(config)) names.Add(p.Name); }
            catch { names = null; }
            return Hardening.Run(names, config.DetectRules);
        }

        /// <summary>
        /// PC 설정 항목을 조치하고 결과를 돌려줍니다. 관리자 권한이 필요한 항목은 Windows 승인 창이 한 번 뜹니다.
        /// 조치 뒤에 설정을 다시 읽어 PC 설정 화면과 첫 화면의 결과를 함께 고칩니다.
        /// 반환: 항목 id → (성공 여부, 설명). 성공은 "다시 점검했더니 더는 그 문제가 아님"을 뜻합니다.
        /// </summary>
        Dictionary<string, FixOutcome> RunSettingFixes(List<HardeningItem> targets)
        {
            Dictionary<string, FixOutcome> result = new Dictionary<string, FixOutcome>();
            List<KeyValuePair<string, string>> items = new List<KeyValuePair<string, string>>();
            foreach (HardeningItem h in targets) items.Add(new KeyValuePair<string, string>(h.Id, h.Title));
            bool denied;
            List<FixOutcome> outcomes;
            Cursor = Cursors.WaitCursor;
            try
            {
                outcomes = FixRunner.Apply(items, Program.DataDir, Application.ExecutablePath, out denied);
                List<HardeningItem> fresh = CollectHardeningNow();
                foreach (FixOutcome o in outcomes)
                {
                    HardeningItem now = fresh.Find(delegate(HardeningItem x) { return x.Id == o.Id; });
                    HardeningItem before = targets.Find(delegate(HardeningItem x) { return x.Id == o.Id; });
                    // 조치가 오류 없이 끝났어도, 다시 읽은 값이 그대로면 해결로 치지 않습니다.
                    if (o.Ok && now != null && before != null && now.Status == before.Status && SettingFix.CanFix(now))
                    {
                        o.Ok = false;
                        o.Message = I18n.T("조치는 실행됐지만 다시 점검해도 상태가 그대로입니다(") + now.Detail + I18n.T("). 회사 정책이나 다른 프로그램이 이 설정을 관리하고 있을 수 있습니다.");
                    }
                    result[o.Id] = o;
                    // 사용 기록: 설정의 이름표(rdp, fw 같은 이 프로그램의 낱말)와 됐는지만
                    UsageLog.Add(UsageLog.Fix, o.Id, "ok=" + (o.Ok ? 1 : 0) + ";denied=" + (denied ? 1 : 0));
                }
                ShowHardening(fresh);
                SyncAuditAfterSettingChange(fresh, result);
                int okCount = 0;
                foreach (FixOutcome o in result.Values) if (o.Ok) okCount++;
                status.Text = I18n.T("설정 조치 ") + okCount + I18n.T("개 적용") + (result.Count > okCount ? I18n.T(" · 실패 ") + (result.Count - okCount) + I18n.T("개") : "") + " (" + DateTime.Now.ToString("HH:mm:ss") + ")";
            }
            finally { Cursor = Cursors.Default; }
            return result;
        }

        /// <summary>PC 설정 화면에서 조치합니다. allBad면 취약 판정 전부, 아니면 체크한 항목.</summary>
        void FixHardening(bool allBad)
        {
            if (hardeningList.Items.Count == 0) { Info(I18n.T("먼저 '다시 점검'을 누르세요.")); return; }
            List<HardeningItem> targets = new List<HardeningItem>(), manual = new List<HardeningItem>();
            List<string> choice = new List<string>();
            foreach (ListViewItem it in hardeningList.Items)
            {
                HardeningItem h = (HardeningItem)it.Tag;
                if (!(allBad ? h.Status == CheckStatus.Bad : it.Checked)) continue;
                if (allBad && SettingFix.IsUsageChoice(h.Id) && SettingFix.CanFix(h)) { choice.Add(h.Title); continue; }     // 쓰는 방식에 따라 갈리는 설정은 직접 체크했을 때만
                if (SettingFix.CanFix(h)) targets.Add(h);
                else if (h.Status != CheckStatus.Good) manual.Add(h);
            }
            if (targets.Count == 0)
            {
                if (manual.Count > 0)
                    Info(I18n.T("고른 항목은 이 프로그램이 대신 바꾸지 않습니다. 항목을 고르고 '설정 화면 열기'를 누르세요.\r\n\r\n  · ") + string.Join("\r\n  · ", manual.ConvertAll(delegate(HardeningItem h) { return h.Title; }).ToArray()));
                else Info(allBad ? I18n.T("자동으로 조치할 취약 항목이 없습니다.") + (choice.Count > 0 ? I18n.T("\r\n\r\n쓰는 방식에 따라 그대로 두는 것이 맞을 수 있는 항목은 뺐습니다. 조치하려면 직접 체크하고 '체크한 항목 조치'를 누르세요.\r\n  · ") + string.Join("\r\n  · ", choice.ToArray()) : "") : I18n.T("조치할 항목을 먼저 체크하세요. '조치' 칸에 '자동 조치 가능'이라고 적힌 항목만 조치할 수 있습니다."));
                return;
            }
            if (!ConfirmSettingFixes(targets, manual.Count)) return;
            DateTime began = DateTime.Now.AddSeconds(-1);
            Dictionary<string, FixOutcome> done = RunSettingFixes(targets);
            MarkRecentActions(began);
            ReportSettingFixes(targets, done);
        }

        bool ConfirmSettingFixes(List<HardeningItem> targets, int manualCount)
        {
            StringBuilder plan = new StringBuilder();
            bool admin = false;
            foreach (HardeningItem h in targets)
            {
                plan.Append("  · ").Append(h.Title).Append("\r\n      ").Append(SettingFix.Describe(h.Id)).Append("\r\n");
                string effect = SettingFix.Effect(h.Id);
                if (effect.Length > 0) plan.Append("      ").Append(effect).Append("\r\n");
                if (SettingFix.NeedsAdmin(h.Id)) admin = true;
            }
            return Ask(I18n.T("아래 ") + targets.Count + I18n.T("개 설정을 바꿉니다.\r\n\r\n") + plan
                + I18n.T("\r\n바꾸기 전의 값은 기록해 두므로 왼쪽 메뉴 '조치·복구'(또는 이 화면의 '조치 내역·되돌리기')에서 되돌릴 수 있습니다.")
                + (admin && !env.IsAdmin ? I18n.T("\r\n관리자 권한이 필요해 Windows 승인 창이 한 번 뜹니다.") : "")
                + (manualCount > 0 ? I18n.T("\r\n직접 바꿔야 하는 항목 ") + manualCount + I18n.T("개는 포함되지 않습니다.") : "")
                + I18n.T("\r\n\r\n계속할까요?"));
        }

        void ReportSettingFixes(List<HardeningItem> targets, Dictionary<string, FixOutcome> done)
        {
            StringBuilder ok = new StringBuilder(), failed = new StringBuilder();
            int good = 0;
            foreach (HardeningItem h in targets)
            {
                FixOutcome o;
                if (done.TryGetValue(h.Id, out o) && o.Ok) { good++; ok.Append("  · ").Append(h.Title).Append(" — ").Append(o.Message).Append("\r\n"); }
                else failed.Append("  · ").Append(h.Title).Append(" — ").Append(o == null ? I18n.T("결과 없음") : o.Message).Append("\r\n");
            }
            Info(I18n.T("조치 완료 ") + good + I18n.T("개") + (good > 0 ? "\r\n" + ok : "") + (failed.Length > 0 ? I18n.T("\r\n조치하지 못한 항목:\r\n") + failed : ""));
        }

        /// <summary>PC 설정이 바뀐 뒤, 첫 화면의 검사 결과(해결 표시·점수)를 맞춥니다.</summary>
        void SyncAuditAfterSettingChange(List<HardeningItem> fresh, Dictionary<string, FixOutcome> outcomes)
        {
            if (lastAudit == null) return;
            lastAudit.Hardening = fresh;
            foreach (ListViewItem it in threatList.Items)
            {
                ThreatItem t = (ThreatItem)it.Tag;
                if (t.Setting == null || t.Resolved) continue;
                HardeningItem now = fresh.Find(delegate(HardeningItem x) { return x.Id == t.Setting.Id; });
                if (now == null || now.Status == CheckStatus.Bad || now.Status == CheckStatus.Caution) { if (now != null) t.Setting = now; continue; }
                FixOutcome o;
                t.Resolved = true;
                t.Resolution = outcomes != null && outcomes.TryGetValue(t.Setting.Id, out o) && o.Ok ? o.Message : I18n.T("설정이 바뀜(") + now.Detail + ")";
                t.Setting = now;
                FillThreatRow(it);
            }
            Remedy.Rescore(lastAudit);
            RefreshAuditHeader();
        }

        /// <summary>PC 설정 조치 내역을 보여 주고, 고른 조치를 되돌립니다.</summary>
        void ShowFixHistory()
        {
            using (Form f = new Form())
            {
                f.Text = I18n.T("조치 내역·되돌리기");
                f.Font = Font;
                f.Icon = Icon;
                f.StartPosition = FormStartPosition.CenterParent;
                f.ClientSize = new Size(S(900), S(420));
                f.MinimizeBox = false;
                f.ShowInTaskbar = false;
                f.BackColor = Theme.Page;
                f.Padding = new Padding(S(14), S(10), S(14), S(8));
                Theme.TitleBar(f);
                ListView v = Grid(false, I18n.T("때"), 130, I18n.T("항목"), 210, I18n.T("한 일"), 400, I18n.T("지금"), 90);
                v.MultiSelect = false;
                FlowLayoutPanel bar = Bar(DockStyle.Bottom);
                Label note = Lbl("");
                FixHistory history = new FixHistory(Program.DataDir);
                EventHandler fill = delegate
                {
                    v.Items.Clear();
                    List<FixRecord> all;
                    try { all = history.Load(); } catch (Exception e) { all = new List<FixRecord>(); note.Text = I18n.T("내역을 읽지 못했습니다: ") + e.Message; }
                    for (int i = all.Count - 1; i >= 0; i--)
                    {
                        FixRecord r = all[i];
                        ListViewItem it = new ListViewItem(r.When.ToString("yyyy-MM-dd HH:mm"));
                        it.SubItems.Add(I18n.Show(r.Title));
                        it.SubItems.Add(I18n.Show(r.Summary));
                        it.SubItems.Add(r.Undone ? I18n.T("되돌림") : I18n.T("적용 중"));
                        if (r.Undone) it.ForeColor = Theme.InkSoft;
                        it.Tag = r;
                        v.Items.Add(it);
                    }
                    if (all.Count == 0) note.Text = I18n.T("아직 조치한 설정이 없습니다.");
                    else note.Text = I18n.T("되돌릴 조치를 고르고 '선택한 조치 되돌리기'를 누르세요.");
                };
                bar.Controls.Add(BtnMain(I18n.T("선택한 조치 되돌리기"), delegate
                {
                    if (v.SelectedItems.Count == 0) { Info(I18n.T("되돌릴 조치를 먼저 고르세요.")); return; }
                    FixRecord r = (FixRecord)v.SelectedItems[0].Tag;
                    if (r.Undone) { Info(I18n.T("이미 되돌린 조치입니다.")); return; }
                    if (!Ask("'" + I18n.Show(r.Title) + I18n.T("' 조치를 되돌립니다. 설정이 조치 전의 값으로 돌아갑니다.\r\n\r\n") + SettingFix.DescribeUndo(r)
                        + (SettingFix.NeedsAdmin(r.Id) && !env.IsAdmin ? I18n.T("\r\n\r\n관리자 권한이 필요해 Windows 승인 창이 뜹니다.") : "") + I18n.T("\r\n\r\n계속할까요?"))) return;
                    bool denied;
                    FixOutcome o;
                    Cursor = Cursors.WaitCursor;
                    try { o = FixRunner.Undo(r, Program.DataDir, Application.ExecutablePath, out denied); }
                    finally { Cursor = Cursors.Default; }
                    if (o.Ok)
                    {
                        List<HardeningItem> fresh = CollectHardeningNow();
                        ShowHardening(fresh);
                        if (lastAudit != null) lastAudit.Hardening = fresh;
                        status.Text = I18n.T("조치 되돌림: ") + I18n.Show(r.Title) + " (" + DateTime.Now.ToString("HH:mm:ss") + ")";
                        Info(I18n.T("되돌렸습니다: ") + I18n.Show(r.Title) + I18n.T("\r\n첫 화면의 점수는 다음 검사 때 반영됩니다."));
                    }
                    else Warn(I18n.T("되돌리지 못했습니다: ") + o.Message);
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

        void ShowHardening(List<HardeningItem> items)
        {
            List<HardeningItem> sorted = new List<HardeningItem>(items ?? new List<HardeningItem>());
            // 취약 → 주의 → 확인 불가 → 참고 → 양호 순서
            int[] order = { 4, 3, 1, 0, 2 };
            sorted.Sort(delegate(HardeningItem a, HardeningItem b)
            {
                int c = order[(int)a.Status].CompareTo(order[(int)b.Status]);
                return c != 0 ? c : b.Weight.CompareTo(a.Weight);
            });
            hardeningList.BeginUpdate();
            hardeningList.Items.Clear();
            int bad = 0, caution = 0, unknown = 0;
            foreach (HardeningItem h in sorted)
            {
                if (h.Status == CheckStatus.Bad) bad++; else if (h.Status == CheckStatus.Caution) caution++; else if (h.Status == CheckStatus.Unknown) unknown++;
                ListViewItem it = new ListViewItem(HardeningItem.StatusText(h.Status));
                it.SubItems.Add(h.Area);
                it.SubItems.Add(SettingFix.CanFix(h) ? I18n.T("자동 조치 가능")
                    : h.Status == CheckStatus.Good || h.Status == CheckStatus.Unknown || string.IsNullOrEmpty(h.Advice) ? ""
                    : h.Id != null && h.Id.StartsWith("evt-") ? I18n.T("기록 확인") : I18n.T("직접 변경"));
                it.SubItems.Add(h.Title);
                it.SubItems.Add(h.Detail ?? "");
                it.SubItems.Add(h.Advice ?? "");
                it.Tag = h;
                it.BackColor = RowColor(h.Status);
                hardeningList.Items.Add(it);
            }
            hardeningList.EndUpdate();
            hardeningCount.Text = !env.IsWindows ? Lang.T("Windows에서만 점검할 수 있습니다.")
                : Lang.English ? sorted.Count + " items · Vulnerable " + bad + " · Caution " + caution + " · Unknown " + unknown + " · Check items marked 'Auto-fix available' to fix them."
                : I18n.T("항목 ") + sorted.Count + I18n.T("개 · 취약 ") + bad + I18n.T(" · 주의 ") + caution + I18n.T(" · 확인 불가 ") + unknown + I18n.T(" · '자동 조치 가능' 항목은 체크해서 조치할 수 있습니다.");
        }

        void OpenHardening()
        {
            if (hardeningList.SelectedItems.Count == 0) { Info(I18n.T("항목을 먼저 고르세요.")); return; }
            HardeningItem h = (HardeningItem)hardeningList.SelectedItems[0].Tag;
            if (string.IsNullOrEmpty(h.OpenCommand)) { Info(I18n.T("이 항목은 바로 열 수 있는 설정 화면이 없습니다. 권장 조치의 안내를 따르세요.\r\n\r\n") + (h.Advice ?? "")); return; }
            try { Hardening.Open(h.OpenCommand); }
            catch (Exception e) { Warn(I18n.T("설정 화면을 열지 못했습니다: ") + e.Message); }
        }

        // ====================================================================
        // 브라우저
        // ====================================================================

        ListView extensionList, findingList; Label browserCount;

        TabPage BuildBrowserTab()
        {
            browserPage = new TabPage("브라우저");
            FlowLayoutPanel bar = Bar(DockStyle.Top);
            bar.Controls.Add(BtnMain(I18n.T("다시 점검"), delegate { RefreshBrowser(); }));
            bar.Controls.Add(BtnLink(I18n.T("확장 폴더 열기"), delegate { if (extensionList.SelectedItems.Count > 0) OpenInExplorer(((BrowserExtension)extensionList.SelectedItems[0].Tag).Path); }));
            browserCount = Lbl(I18n.T("첫 화면에서 검사하거나 '다시 점검'을 누르세요. 방문 기록·저장된 암호·쿠키는 읽지 않습니다."));
            bar.Controls.Add(browserCount);

            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.Orientation = Orientation.Horizontal;
            extensionList = Grid(false, I18n.T("판정"), 66, I18n.T("브라우저"), 70, I18n.T("프로필"), 80, I18n.T("확장 이름"), 240, I18n.T("버전"), 70, I18n.T("사용"), 60, I18n.T("설치 경로"), 170, I18n.T("권한"), 50, I18n.T("근거"), 520);
            extensionList.DoubleClick += delegate
            {
                if (extensionList.SelectedItems.Count == 0) return;
                BrowserExtension x = (BrowserExtension)extensionList.SelectedItems[0].Tag;
                StringBuilder sb = new StringBuilder();
                sb.Append(I18n.T("이름: ")).Append(x.Name).Append(" ").Append(x.Version).Append(I18n.T("\r\n브라우저: ")).Append(x.Browser).Append(" / ").Append(x.Profile).Append("\r\nID: ").Append(x.Id)
                  .Append(I18n.T("\r\n판정: ")).Append(Labels.Of(x.Verdict)).Append(I18n.T(" (점수 ")).Append(x.Score).Append(I18n.T(")\r\n설치 경로: ")).Append(ExtensionRisk.LocationText(x.Location))
                  .Append(I18n.T("\r\n스토어에서 받음: ")).Append(x.FromStore == null ? I18n.T("확인 불가") : x.FromStore == true ? I18n.T("예") : I18n.T("아니요"))
                  .Append(I18n.T("\r\n업데이트 주소: ")).Append(string.IsNullOrEmpty(x.UpdateUrl) ? I18n.T("없음") : x.UpdateUrl).Append(I18n.T("\r\n폴더: ")).Append(x.Path)
                  .Append(I18n.T("\r\n\r\n권한(")).Append(x.PermissionLevel).Append("):\r\n  ").Append(x.Permissions.Count == 0 ? I18n.T("없음") : string.Join(", ", x.Permissions.ToArray())).Append(I18n.T("\r\n\r\n판단 근거:\r\n"));
                foreach (string why in x.Reasons) sb.Append("  · ").Append(why).Append("\r\n");
                if (x.Reasons.Count == 0) sb.Append(I18n.T("  · 주의할 신호 없음\r\n"));
                ShowText(I18n.T("확장 프로그램 상세"), sb.ToString());
            };
            findingList = Grid(false, I18n.T("상태"), 92, I18n.T("브라우저"), 80, I18n.T("프로필"), 80, I18n.T("항목"), 330, I18n.T("내용"), 420, I18n.T("권장 조치"), 480);
            findingList.DoubleClick += delegate
            {
                if (findingList.SelectedItems.Count == 0) return;
                BrowserFinding f = (BrowserFinding)findingList.SelectedItems[0].Tag;
                ShowText(f.Title, I18n.T("상태: ") + HardeningItem.StatusText(f.Status) + I18n.T("\r\n브라우저: ") + f.Browser + " " + f.Profile + I18n.T("\r\n\r\n내용:\r\n  ") + f.Detail + I18n.T("\r\n\r\n권장 조치:\r\n  ") + (f.Advice ?? I18n.T("없음")));
            };
            Cards(extensionList, I18n.T("아직 점검하지 않았습니다"), I18n.T("'다시 점검'을 누르면 브라우저에 설치된 확장 프로그램을 읽어 옵니다."), 0, 3, new int[] { 1, 2, 4, 6 }, new int[] { 5 }, 8);
            Cards(findingList, I18n.T("아직 점검하지 않았습니다"), I18n.T("시작 페이지, 검색 엔진, 프록시처럼 바뀌면 위험한 브라우저 설정을 점검합니다."), 0, 3, new int[] { 1, 2, 4 }, null, 5);
            split.BackColor = Theme.Page;
            split.Panel1.Controls.Add(extensionList);
            split.Panel1.Controls.Add(Section(I18n.T("확장 프로그램")));
            split.Panel2.Controls.Add(findingList);
            split.Panel2.Controls.Add(Section(I18n.T("브라우저 설정")));
            browserPage.Controls.Add(split);
            browserPage.Controls.Add(bar);
            browserPage.Layout += delegate { try { if (split.Height > S(200)) split.SplitterDistance = split.Height * 6 / 10; } catch { } };
            return browserPage;
        }

        void RefreshBrowser()
        {
            RunBusy(I18n.T("브라우저 점검"), delegate { return Browsers.Run(Hardening.IsDomainJoined()); }, delegate(object r)
            {
                BrowserAudit a = (BrowserAudit)r;
                ShowBrowser(a);
                if (a.Errors.Count > 0) Warn(I18n.T("읽지 못한 영역이 있습니다:\r\n\r\n") + string.Join("\r\n", a.Errors.ToArray()));
            });
        }

        void ShowBrowser(BrowserAudit a)
        {
            if (a == null) return;
            List<BrowserExtension> ext = new List<BrowserExtension>(a.Extensions);
            ext.Sort(delegate(BrowserExtension x, BrowserExtension y)
            {
                int c = y.Score.CompareTo(x.Score);
                if (c != 0) return c;
                c = string.CompareOrdinal(x.Browser, y.Browser);
                return c != 0 ? c : string.Compare(x.Name, y.Name, StringComparison.CurrentCultureIgnoreCase);
            });
            extensionList.BeginUpdate();
            extensionList.Items.Clear();
            int risky = 0;
            foreach (BrowserExtension x in ext)
            {
                if (x.Verdict != Verdict.Safe) risky++;
                ListViewItem it = new ListViewItem(Labels.Of(x.Verdict));
                it.SubItems.Add(x.Browser);
                it.SubItems.Add(x.Profile);
                it.SubItems.Add(x.Name);
                it.SubItems.Add(x.Version);
                it.SubItems.Add(x.Enabled == null ? I18n.T("확인 불가") : x.Enabled == true ? I18n.T("사용 중") : I18n.T("꺼짐"));
                it.SubItems.Add(ExtensionRisk.LocationText(x.Location));
                it.SubItems.Add(x.PermissionLevel);
                it.SubItems.Add(string.Join(" / ", x.Reasons.ToArray()));
                it.Tag = x;
                if (x.Verdict != Verdict.Safe) it.BackColor = RowColor(x.Verdict);
                extensionList.Items.Add(it);
            }
            extensionList.EndUpdate();
            findingList.BeginUpdate();
            findingList.Items.Clear();
            foreach (BrowserFinding f in a.Findings)
            {
                ListViewItem it = new ListViewItem(HardeningItem.StatusText(f.Status));
                it.SubItems.Add(f.Browser);
                it.SubItems.Add(f.Profile ?? "");
                it.SubItems.Add(f.Title);
                it.SubItems.Add(f.Detail ?? "");
                it.SubItems.Add(f.Advice ?? "");
                it.Tag = f;
                it.BackColor = RowColor(f.Status);
                findingList.Items.Add(it);
            }
            findingList.EndUpdate();
            browserCount.Text = (a.Profiles.Count == 0 ? I18n.T("찾은 브라우저 프로필 없음") : string.Join(" · ", a.Profiles.ToArray())) + I18n.T(" · 확장 ") + ext.Count + I18n.T("개(위험·주의 ") + risky + I18n.T(") · 설정 항목 ") + a.Findings.Count + I18n.T("개");
        }
    }
}
