// '사건' 화면: 백신 탐지, Windows 이벤트 기록, 개인정보 이동 기록, 실시간 감시 기록을 시간으로 엮어
// "무슨 일이 있었는가"를 사건 단위로 보여 주고, 처리 상태(미조치·조치함·해결됨·무시)를 기억합니다.
// 이 화면은 기록을 읽기만 합니다. 조치는 안내하는 화면에서 사용자가 직접 합니다.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Text;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class MainForm
    {
        ListView incidentList;
        Label incidentSummary;
        Button incidentRun;
        IncidentStore incidentStore;
        List<Incident> incidents = new List<Incident>();
        List<Signal> eventSignals;          // 마지막으로 읽은 이벤트 기록 신호(없으면 아직 안 읽음)
        DateTime eventSignalsAt;
        NavButton incidentNav;

        TabPage BuildIncidentTab()
        {
            TabPage page = new TabPage("사건");
            incidentStore = new IncidentStore(Program.DataDir);
            incidentList = Grid(false, I18n.T("상태"), 110, I18n.T("사건"), 360, I18n.T("왜 사건인가"), 520, I18n.T("신호"), 90, I18n.T("시각"), 200, I18n.T("처리"), 150);
            Cards(incidentList, I18n.T("아직 기록을 엮지 않았습니다"), I18n.T("'사건 찾기'를 누르면 백신 탐지·이벤트 기록·개인정보 이동 기록을 시간으로 엮어, 함께 봐야 할 일이 있었는지 찾습니다."), 0, 1, new int[] { 2 }, new int[] { 4, 3 }, 5);
            incidentList.DoubleClick += delegate { ShowIncidentDetail(); };

            FlowLayoutPanel bar = Bar(DockStyle.Top);
            incidentRun = BtnMain(I18n.T("사건 찾기"), delegate { RunIncidents(); });
            bar.Controls.Add(incidentRun);
            bar.Controls.Add(Btn(I18n.T("자세히"), delegate { ShowIncidentDetail(); }));
            bar.Controls.Add(Gap());
            bar.Controls.Add(Btn(I18n.T("조치함"), delegate { SetIncidentStatus("acted"); }));
            bar.Controls.Add(Btn(I18n.T("해결됨"), delegate { SetIncidentStatus("resolved"); }));
            bar.Controls.Add(Btn(I18n.T("무시"), delegate { SetIncidentStatus("ignored"); }));
            bar.Controls.Add(BtnLink(I18n.T("미조치로 되돌리기"), delegate { SetIncidentStatus("open"); }));
            bar.Controls.Add(BtnLink(I18n.T("엮는 규칙"), delegate { ShowIncidentRules(); }));
            incidentSummary = Lbl(I18n.T("판정은 백신과 Windows 기록에서 가져오고, 여기서는 엮기만 합니다. 기록을 읽기만 하고 아무것도 바꾸지 않습니다."));
            bar.Controls.Add(incidentSummary);

            page.Controls.Add(incidentList);
            page.Controls.Add(bar);
            return page;
        }

        /// <summary>이벤트 기록을 다시 읽고(몇 초 걸림) 사건을 엮습니다.</summary>
        void RunIncidents()
        {
            if (busy) { Info(I18n.T("다른 점검이 진행 중입니다. 끝난 뒤에 다시 시도하세요.")); return; }
            busy = true;
            incidentRun.Enabled = false;
            string what = I18n.T("사건 찾기");
            status.Text = what + I18n.T("… 이벤트 기록을 읽는 중");
            BackgroundWorker w = new BackgroundWorker();
            w.DoWork += delegate(object s, DoWorkEventArgs e)
            {
                AppConfig cfg = AppConfig.Load(Program.ConfigDir);
                e.Result = Hardening.IncidentSignals(cfg.DetectRules);
            };
            w.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
            {
                busy = false;
                if (IsDisposed) return;
                incidentRun.Enabled = true;
                if (e.Error != null) { status.Text = what + I18n.T(" 실패: ") + e.Error.Message; return; }
                eventSignals = (List<Signal>)e.Result;
                eventSignalsAt = DateTime.Now;
                RebuildIncidents();
                UsageLog.Add(UsageLog.Incidents, "-", "signals=" + eventSignals.Count + ";shown=" + (incidentList == null ? 0 : incidentList.Items.Count));
                status.Text = what + I18n.T(" 완료 (") + DateTime.Now.ToString("HH:mm:ss") + ")";
            };
            w.RunWorkerAsync();
        }

        /// <summary>지금 가진 신호를 모읍니다: 이벤트 기록 + 개인정보 이동 기록 + 실시간 감시 기록 + 마지막 검사 결과.</summary>
        List<Signal> CollectSignals()
        {
            List<Signal> all = new List<Signal>();
            if (eventSignals != null) all.AddRange(eventSignals);
            if (piiTracker != null)
                foreach (PiiMove m in piiTracker.Recent(PiiTracker.KeepMoves))
                {
                    if (!m.Outbound || m.Kind == "delete" || m.Kind == "drive+" || m.Kind == "drive-") continue;
                    if ((DateTime.Now - m.When).TotalDays > EventRules.Days) continue;
                    all.Add(new Signal(SignalKind.PiiOut, m.When, m.Path, m.Place + " ← " + (m.Path == SendWatch.TextMark ? I18n.T("복사한 글자") : System.IO.Path.GetFileName(m.Path)) + " (" + m.Summary + ")"));
                }
            if (guardList != null)
                foreach (ListViewItem it in guardList.Items)
                {
                    GuardEvent ev = it.Tag as GuardEvent;
                    if (ev == null || ev.Verdict != Verdict.Danger) continue;
                    all.Add(new Signal(SignalKind.DangerFile, ev.When, ev.Subject, ev.Subject));
                }
            if (lastAudit != null)
                foreach (ThreatItem t in lastAudit.Threats)
                    if (t.Verdict == Verdict.Danger && t.File != null)
                        all.Add(new Signal(SignalKind.DangerFile, lastAudit.Finished, t.File.Path, t.File.Path));
            return all;
        }

        void RebuildIncidents()
        {
            if (incidentList == null) return;
            List<Signal> all = CollectSignals();
            incidents = IncidentRules.Correlate(all);
            incidentStore.Apply(incidents);
            ShowIncidents(all.Count);
        }

        void ShowIncidents(int signalCount)
        {
            incidentList.BeginUpdate();
            incidentList.Items.Clear();
            int open = 0;
            foreach (Incident i in incidents)
            {
                bool done = i.Status == "resolved" || i.Status == "ignored";
                if (i.Status == "open") open++;
                string badge = i.Status == "resolved" ? I18n.T("해결") : i.Status == "ignored" ? I18n.T("참고") : i.Severity >= 2 ? I18n.T("위험") : I18n.T("주의");
                ListViewItem it = new ListViewItem(badge);
                it.SubItems.Add(Lang.T(i.Title) + (i.MoreTitles.Count > 0 ? I18n.T(" 외 ") + i.MoreTitles.Count + I18n.T("가지") : ""));
                it.SubItems.Add(Lang.T(i.Why));
                it.SubItems.Add(I18n.T("신호 ") + i.Signals.Count + I18n.T("개"));
                it.SubItems.Add(i.First.Date == i.Last.Date ? i.First.ToString("yyyy-MM-dd HH:mm") + (i.Last > i.First.AddMinutes(1) ? " ~ " + i.Last.ToString("HH:mm") : "")
                    : i.First.ToString("MM-dd HH:mm") + " ~ " + i.Last.ToString("MM-dd HH:mm"));
                it.SubItems.Add(Lang.T(IncidentRules.StatusLabel(i.Status)) + (done || i.Status == "acted" ? " · " + i.StatusAt.ToString("MM-dd HH:mm") : ""));
                it.Tag = i;
                incidentList.Items.Add(it);
            }
            incidentList.EndUpdate();
            if (eventSignals != null) Empty(incidentList, I18n.T("함께 봐야 할 사건이 없습니다"), I18n.T("신호 ") + signalCount + I18n.T("개를 엮어 봤지만 서로 이어지는 조합이 없었습니다."));
            incidentSummary.Text = I18n.T("신호 ") + signalCount + I18n.T("개 · 사건 ") + incidents.Count + I18n.T("건(미조치 ") + open + I18n.T("건)")
                + (eventSignals == null ? I18n.T(" · 이벤트 기록은 아직 읽지 않음 — '사건 찾기'를 누르세요") : I18n.T(" · 이벤트 기록 읽은 시각 ") + eventSignalsAt.ToString("HH:mm"))
                + I18n.T(" · 최근 ") + EventRules.Days + I18n.T("일을 봅니다");
            if (incidentNav != null) { incidentNav.Count = open; incidentNav.Invalidate(); }
        }

        Incident SelectedIncident()
        {
            return incidentList.SelectedItems.Count == 0 ? null : incidentList.SelectedItems[0].Tag as Incident;
        }

        void SetIncidentStatus(string status)
        {
            Incident i = SelectedIncident();
            if (i == null) { Info(I18n.T("먼저 사건을 고르세요.")); return; }
            incidentStore.Set(i, status);
            ShowIncidents(CollectSignals().Count);
        }

        void ShowIncidentDetail()
        {
            Incident i = SelectedIncident();
            if (i == null) return;
            UsageLog.Add("detail", "incident", null);
            StringBuilder sb = new StringBuilder();
            sb.Append(Lang.T(i.Title)).Append("\r\n");
            sb.Append(I18n.T("심각도: ")).Append(i.Severity >= 2 ? I18n.T("위험") : I18n.T("주의")).Append(I18n.T(" · 상태: ")).Append(Lang.T(IncidentRules.StatusLabel(i.Status)));
            if (i.Status != "open") sb.Append(" (").Append(i.StatusAt.ToString("yyyy-MM-dd HH:mm")).Append(")");
            sb.Append("\r\n\r\n").Append(I18n.T("왜 사건으로 묶었나")).Append("\r\n  · ").Append(Lang.T(i.Why)).Append("\r\n");
            for (int k = 0; k < i.MoreWhy.Count; k++) sb.Append("  · ").Append(Lang.T(i.MoreTitles[k])).Append(": ").Append(Lang.T(i.MoreWhy[k])).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("일어난 순서")).Append("\r\n");
            List<Signal> ordered = new List<Signal>(i.Signals);
            ordered.Sort(delegate(Signal a, Signal b) { return a.State != b.State ? (a.State ? 1 : -1) : a.When.CompareTo(b.When); });
            foreach (Signal s in ordered)
                sb.Append("  · ").Append(s.State ? I18n.T("(지금 상태)   ") : s.When.ToString("MM-dd HH:mm:ss")).Append("  ").Append(Lang.T(IncidentRules.KindLabel(s.Kind))).Append("  ").Append(s.Text).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("권장 순서")).Append("\r\n");
            for (int k = 0; k < i.Steps.Count; k++) sb.Append("  ").Append(k + 1).Append(". ").Append(Lang.T(i.Steps[k])).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("조치를 마쳤으면 '조치함', 다시 엮어도 문제가 없으면 '해결됨', 내가 한 일이면 '무시'로 표시하세요. 표시는 이 PC에 기억됩니다."));
            ShowText(I18n.T("사건 상세"), sb.ToString());
        }

        void ShowIncidentRules()
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("사건으로 묶는 조합")).Append("\r\n");
            sb.Append(I18n.T("  · 악성코드 탐지 뒤 하루 안에 이벤트 로그가 지워짐\r\n  · 악성코드 탐지 앞뒤 한 시간 안에 새 서비스가 설치됨\r\n  · 사용자·임시 폴더에서 실행되는 서비스 설치와 하루 안의 로그 삭제\r\n  · 원격 데스크톱이 켜진 상태에서 네트워크 로그온 실패가 한 시간에 10번 이상\r\n  · 개인정보 파일이 나가는 길목에 놓였고 하루 안에 악성코드·수상한 서비스·의심 스크립트 기록이 있음\r\n  · 개인정보 파일 5개 이상이 10분 안에 나가는 길목으로 옮겨짐\r\n  · 실시간 보호가 켜진 백신이 없는데 수상한 서비스·스크립트·위험 판정 파일이 있음")).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("신호를 가져오는 곳")).Append("\r\n");
            sb.Append(I18n.T("  · Microsoft Defender 탐지 기록, 서비스 설치 기록, 로그 삭제 기록, 로그온 실패 기록, PowerShell 경고 기록(Windows 이벤트 로그)\r\n  · 개인정보 이동 기록('개인정보' 화면)\r\n  · 실시간 감시와 검사에서 위험 판정을 받은 파일\r\n  · 지금 상태: 백신 실시간 보호, 원격 데스크톱")).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("한계")).Append("\r\n");
            sb.Append(I18n.T("  · 다른 백신(V3 등)의 탐지 기록은 Windows 이벤트 로그에 남지 않아 가져오지 못합니다.\r\n  · 로그온 실패 기록은 관리자 권한으로 실행해야 읽습니다.\r\n  · 조합이 맞아도 실제 침입이라는 뜻은 아닙니다. 함께 확인할 까닭이 있다는 뜻입니다.\r\n  · 정해 둔 조합만 찾습니다. 여기에 없다고 아무 일도 없었다는 뜻은 아닙니다."));
            ShowText(I18n.T("사건을 엮는 규칙"), sb.ToString());
        }
    }
}
