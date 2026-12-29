// 첫 화면의 '하나씩 살펴보기'와 조치 줄 정리.
// 검사 결과를 한 항목씩 쉬운 말로 보여 주고, 그 자리에서 조치·허용·화면 열기·건너뛰기를 고르게 합니다.
// 실제 조치와 허용은 기존 길(체크한 항목 조치·허용)을 그대로 타므로 확인 창과 되돌리기가 같습니다.
using System;
using System.Collections.Generic;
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
        Button reviewButton, dangerButton;
        /// <summary>'하나씩 살펴보기' 창에서 누른 조치·허용을 실행하는 중인지(그 창이 확인 창 노릇을 하므로 다시 묻지 않음).</summary>
        bool reviewing;
        /// <summary>이번에 프로그램을 켠 뒤 '하나씩 살펴보기'에서 이미 본 항목(다음에 누르면 안 본 것부터).</summary>
        readonly Dictionary<string, bool> reviewSeen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        /// <summary>조치 줄(버튼의 개수 표시, 아래 한 줄 요약)을 지금 결과에 맞춥니다.</summary>
        void RefreshRemedyBar()
        {
            if (reviewButton == null) return;
            AuditResult a = lastAudit;
            int left = 0, danger = 0;
            int[] ways = new int[3];
            if (a != null)
            {
                ways = Remedy.CountWays(a.Threats);
                foreach (ThreatItem t in a.Threats)
                {
                    if (t.Resolved) continue;
                    left++;
                    if (t.Verdict == Verdict.Danger && !Remedy.IsUsageChoice(t)) danger++;
                }
            }
            reviewButton.Text = I18n.T("하나씩 살펴보기") + (left > 0 ? " (" + left + ")" : "");
            reviewButton.Enabled = left > 0;
            try { if (optionsTip == null) optionsTip = new ToolTip(); optionsTip.SetToolTip(reviewButton, I18n.T("남은 항목을 하나씩 쉬운 말로 보여 주고, 그 자리에서 조치·문제 아님·건너뛰기를 고르게 합니다. 무엇부터 할지 모르겠으면 이것만 누르세요.")); } catch { }
            dangerButton.Text = I18n.T("위험 항목 모두 조치") + (a != null ? " (" + danger + ")" : "");
            dangerButton.Enabled = a == null || danger > 0;
            if (a == null) return;
            // 목록 위 한 줄: 검사가 끝났으면 "무엇을 얼마나 할 수 있는지"를 적습니다(점수와 위험·주의 개수는 위의 큰 글씨에 이미 있음).
            if (!a.Cancelled)
            {
                double sec = Math.Max(0, (a.Finished - a.Started).TotalSeconds);
                string tail = a.Threats.Count == 0 ? Lang.T(I18n.T("발견한 문제가 없습니다.")) : left == 0 ? I18n.T("모든 항목을 처리했습니다.") : Remedy.WaySummary(ways);
                auditStatus.Text = sec >= 90
                    ? string.Format(I18n.T("{0} 완료 · 파일 {1}개 · {2:0.0}분 — {3}"), Lang.T(a.ModeText), a.FilesChecked.ToString("N0"), sec / 60, tail)
                    : string.Format(I18n.T("{0} 완료 · 파일 {1}개 · {2:0}초 — {3}"), Lang.T(a.ModeText), a.FilesChecked.ToString("N0"), sec, tail);
            }
            // 아래 줄: 읽지 못한 영역 같은 알림이 있을 때만 적습니다.
            string notes = a.Notes.Count == 0 ? "" : Lang.English ? a.Notes.Count + " notice(s), such as areas that could not be read, are in 'Full results'."
                : I18n.T("읽지 못한 영역 등 알림 ") + a.Notes.Count + I18n.T("건은 '전체 결과'에 있습니다.");
            auditSummary.Text = notes;
            auditSummary.Visible = notes.Length > 0;
        }

        ListViewItem RowOf(ThreatItem t)
        {
            foreach (ListViewItem it in threatList.Items) if (ReferenceEquals(it.Tag, t)) return it;
            return null;
        }

        /// <summary>이 줄 하나만 체크한 상태로 동작을 실행하고, 다른 줄의 체크는 원래대로 돌려놓습니다.</summary>
        void WithOnlyChecked(ThreatItem t, MethodInvoker act)
        {
            List<ThreatItem> was = new List<ThreatItem>();
            foreach (ListViewItem it in threatList.Items) { if (it.Checked) was.Add((ThreatItem)it.Tag); it.Checked = ReferenceEquals(it.Tag, t); }
            reviewing = true;
            try { act(); }
            finally
            {
                reviewing = false;
                foreach (ListViewItem it in threatList.Items)
                {
                    ThreatItem other = (ThreatItem)it.Tag;
                    it.Checked = !ReferenceEquals(other, t) && !other.Resolved && was.Contains(other);
                }
            }
        }

        /// <summary>남은 항목을 한 번에 하나씩 보여 줍니다. 위험이 먼저, 이번에 아직 안 본 것이 먼저입니다.</summary>
        void ReviewThreats()
        {
            if (lastAudit == null) { Info(I18n.T("먼저 검사를 실행하세요.")); return; }
            List<ThreatItem> queue = new List<ThreatItem>();
            foreach (ThreatItem t in lastAudit.Threats) if (!t.Resolved && RowOf(t) != null) queue.Add(t);
            if (queue.Count == 0) { Info(I18n.T("살펴볼 항목이 없습니다.")); return; }
            queue.Sort(delegate(ThreatItem x, ThreatItem y)
            {
                bool sx = reviewSeen.ContainsKey(Remedy.KeyOf(x)), sy = reviewSeen.ContainsKey(Remedy.KeyOf(y));
                if (sx != sy) return sx ? 1 : -1;
                int vx = x.Verdict == Verdict.Danger ? 0 : 1, vy = y.Verdict == Verdict.Danger ? 0 : 1;
                return vx.CompareTo(vy);
            });
            int total = queue.Count, index = 0, fixedCount = 0, allowed = 0, skipped = 0, seen = 0;
            while (index < queue.Count)
            {
                ThreatItem t = queue[index];
                ListViewItem row = RowOf(t);
                if (row == null || t.Resolved) { index++; continue; }
                threatList.SelectedItems.Clear();
                row.Selected = true;
                try { row.EnsureVisible(); } catch { }
                reviewSeen[Remedy.KeyOf(t)] = true;
                string choice = AskReview(t, index + 1, total);
                if (choice == "stop") break;
                if (choice == "next") { skipped++; index++; continue; }
                if (choice == "seen")
                {
                    // 기록 항목: 같은 내용은 다시 묻지 않도록 적어 둡니다(새 기록이 생기면 다시 보임). '조치·복구'에서 취소할 수 있습니다.
                    try
                    {
                        Allow.Add(Remedy.SeenKey(t), I18n.Canon(t.Category) + " | " + I18n.Canon(t.Title) + " (" + I18n.Canon(I18n.T("확인한 기록")) + ")");
                        lastAudit.Threats.Remove(t);
                        lastAudit.Allowed.Add(t);
                        threatList.Items.Remove(row);
                        Remedy.Rescore(lastAudit);
                        RefreshAuditHeader();
                        seen++;
                    }
                    catch (Exception e) { Warn(I18n.T("허용 목록에 저장하지 못했습니다: ") + e.Message); skipped++; }
                    index++;
                    continue;
                }
                if (choice == "fix")
                {
                    WithOnlyChecked(t, delegate { RemediateThreats(false); });
                    if (t.Resolved) { fixedCount++; index++; }
                    continue;       // 확인 창에서 '아니요'를 눌렀으면 같은 항목을 다시 보여 줍니다
                }
                if (choice == "allow")
                {
                    WithOnlyChecked(t, delegate { AllowChecked(); });
                    if (RowOf(t) == null || t.Resolved) { allowed++; index++; }
                    continue;
                }
                if (choice == "open")
                {
                    // 바꿀 화면을 열고 멈춥니다. 바꾼 뒤 다시 누르면 안 본 항목부터 이어집니다.
                    OpenThreatAction();
                    status.Text = I18n.T("바꿀 화면을 열었습니다. 바꾼 뒤 [하나씩 살펴보기]를 다시 누르면 다음 항목부터 이어집니다.");
                    RefreshRemedyBar();
                    return;
                }
                if (choice == "show")
                {
                    try { if (t.Setting != null && !string.IsNullOrEmpty(t.Setting.OpenCommand)) Hardening.Open(t.Setting.OpenCommand); }
                    catch (Exception e) { Warn(I18n.T("열지 못했습니다: ") + e.Message); }
                    continue;
                }
            }
            RefreshRemedyBar();
            status.Text = string.Format(I18n.T("살펴보기 끝 — 조치 {0} · 문제 아님 {1} · 확인 {2} · 건너뜀 {3}"), fixedCount, allowed, seen, skipped) + " (" + DateTime.Now.ToString("HH:mm:ss") + ")";
        }

        /// <summary>한 항목을 쉬운 말로 풀어 쓴 글(살펴보기 창과 상세 창이 함께 씀).</summary>
        string PlainText(ThreatItem t)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("무엇인가요\r\n"));
            foreach (string part in (t.Detail ?? "").Split(new string[] { " / " }, StringSplitOptions.RemoveEmptyEntries)) sb.Append("  · ").Append(part.Trim()).Append("\r\n");
            if (t.Setting != null && !string.IsNullOrEmpty(t.Setting.Plain))
                sb.Append("\r\n").Append(I18n.T("쉬운 말 풀이\r\n")).Append("  ").Append(t.Setting.Plain.Replace("\r\n", "\r\n  ")).Append("\r\n");
            if (!string.IsNullOrEmpty(t.Advice)) sb.Append("\r\n").Append(I18n.T("권하는 것\r\n")).Append("  ").Append(t.Advice).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("할 수 있는 것\r\n"));
            Remedy.Way way = Remedy.WayOf(t);
            if (way == Remedy.Way.Auto)
            {
                sb.Append("  · ").Append(I18n.T("[조치하기] — 이 프로그램이 대신 합니다: ")).Append(Remedy.Describe(Remedy.KindOf(t))).Append("\r\n");
                if (Remedy.KindOf(t) == RemedyKind.FixSetting)
                {
                    sb.Append("    ").Append(SettingFix.Describe(t.Setting.Id)).Append("\r\n");
                    if (SettingFix.NeedsAdmin(t.Setting.Id) && !env.IsAdmin) sb.Append("    ").Append(I18n.T("관리자 권한이 필요해 Windows 승인 창이 한 번 뜹니다.")).Append("\r\n");
                }
                string effect = Remedy.Effect(t);
                if (effect.Length > 0) sb.Append("    ").Append(effect).Append("\r\n");
                sb.Append("    ").Append(I18n.T("불편해지면 '조치·복구' 화면에서 되돌릴 수 있습니다.")).Append("\r\n");
            }
            else if (way == Remedy.Way.Manual)
                sb.Append("  · ").Append(I18n.T("[바꿀 화면 열기] — 이 프로그램이 대신 바꾸지 않는 항목입니다. 화면을 열어 드리니 위의 안내대로 직접 바꾸세요.")).Append("\r\n");
            else
                sb.Append("  · ").Append(I18n.T("[확인했음] — 바꿀 설정이 없는 기록입니다. 읽어 보고 누르면 같은 기록은 다시 묻지 않습니다. 새 기록이 생기면 다시 알려 드립니다.")).Append("\r\n");
            string why;
            if (way != Remedy.Way.Review && Remedy.CanAllow(t, out why))
                sb.Append("  · ").Append(I18n.T("[문제 아님] — 알고 쓰는 것이라 그대로 둘 때. 다음 검사부터 문제로 세지 않습니다('허용 목록'에서 취소).")).Append("\r\n");
            return sb.ToString();
        }

        /// <summary>살펴보기 창 하나. 돌려주는 값: fix, allow, seen, open, show, next, stop.</summary>
        string AskReview(ThreatItem t, int number, int total)
        {
            using (Form f = BuildReview(t, number, total))
            {
                DateTime shown = DateTime.Now;
                f.ShowDialog(this);
                // 사용 기록: 항목의 종류와 판정, 고른 것, 읽는 데 걸린 시간. 항목의 이름은 적지 않습니다.
                UsageLog.Add("review", UsageLog.Name(t.Category) ?? UsageLog.Other, "verdict=" + (t.Verdict == Verdict.Danger ? 2 : 1) + ";sec=" + (long)Math.Max(0, (DateTime.Now - shown).TotalSeconds)
                    + ";n=" + number + ";of=" + total + ";choice=" + (string)f.Tag);
                return (string)f.Tag;
            }
        }

        /// <summary>살펴보기 창을 만듭니다(누른 결과는 Tag에 담김). 화면 점검에서도 이 창을 만들어 글자가 잘리는지 봅니다.</summary>
        Form BuildReview(ThreatItem t, int number, int total)
        {
            Form f = new ReviewForm();
            f.Tag = "stop";
            f.Text = I18n.T("하나씩 살펴보기") + "  " + number + " / " + total;
            f.Font = Font;
            f.StartPosition = FormStartPosition.CenterParent;
            f.ClientSize = new Size(Math.Min(S(760), Math.Max(S(480), Width - S(30))), Math.Min(S(540), Math.Max(S(340), Height - S(30))));
            f.MinimizeBox = false; f.MaximizeBox = false;
            f.ShowInTaskbar = false;
            f.Icon = Icon;
            f.BackColor = Theme.Card;
            f.Padding = new Padding(S(16), S(12), S(12), S(10));
            Theme.TitleBar(f);

            Label head = new Label();
            head.Dock = DockStyle.Top;
            head.AutoSize = false;
            head.Font = new Font(Font.FontFamily, Font.Size + 2f * Theme.FontSim, FontStyle.Bold);
            head.ForeColor = t.Verdict == Verdict.Danger ? Theme.DangerInk : Theme.Navy;
            head.Text = "[" + Labels.Of(t.Verdict) + "] " + t.Title;
            head.AutoEllipsis = true;
            head.Height = head.Font.Height + S(8);
            Label sub = new Label();
            sub.Dock = DockStyle.Top;
            sub.AutoSize = false;
            sub.AutoEllipsis = true;
            sub.ForeColor = Theme.InkSoft;
            sub.Text = number + " / " + total + "  ·  " + t.Category + "  ·  " + Remedy.RowLabel(t);
            sub.Height = Font.Height + S(10);

            TextBox box = new TextBox();
            box.BorderStyle = BorderStyle.None;
            box.ForeColor = Theme.Ink;
            box.Multiline = true;
            box.ReadOnly = true;
            box.ScrollBars = ScrollBars.Vertical;
            box.Dock = DockStyle.Fill;
            box.BackColor = Theme.Card;
            box.Text = PlainText(t);
            box.Select(0, 0);
            box.TabStop = false;

            FlowLayoutPanel bar = Bar(DockStyle.Bottom);
            Remedy.Way way = Remedy.WayOf(t);
            Button main;
            if (way == Remedy.Way.Auto) main = BtnMain(I18n.T("조치하기"), delegate { f.Tag = "fix"; f.Close(); });
            else if (way == Remedy.Way.Manual) main = BtnMain(I18n.T("바꿀 화면 열기"), delegate { f.Tag = "open"; f.Close(); });
            else main = BtnMain(I18n.T("확인했음"), delegate { f.Tag = "seen"; f.Close(); });
            bar.Controls.Add(main);
            if (way == Remedy.Way.Review && t.Setting != null && !string.IsNullOrEmpty(t.Setting.OpenCommand))
                bar.Controls.Add(Btn(I18n.T("관련 화면 열기"), delegate { f.Tag = "show"; f.Close(); }));
            string why;
            if (way != Remedy.Way.Review && Remedy.CanAllow(t, out why)) bar.Controls.Add(Btn(I18n.T("문제 아님"), delegate { f.Tag = "allow"; f.Close(); }));
            bar.Controls.Add(Btn(I18n.T("건너뛰기"), delegate { f.Tag = "next"; f.Close(); }));
            bar.Controls.Add(BtnLink(I18n.T("그만 보기"), delegate { f.Tag = "stop"; f.Close(); }));

            f.Controls.Add(box);
            f.Controls.Add(sub);
            f.Controls.Add(head);
            f.Controls.Add(bar);
            f.KeyPreview = true;
            f.KeyDown += delegate(object o, KeyEventArgs ke) { if (ke.KeyCode == Keys.Escape) { ke.Handled = true; f.Tag = "stop"; f.Close(); } };
            f.Shown += delegate { try { main.Focus(); } catch { } };
            return f;
        }
    }

    /// <summary>'하나씩 살펴보기' 창. 화면 점검에서 화면 밖에 만들 때는 초점을 가져가지 않습니다.</summary>
    class ReviewForm : Form
    {
        protected override bool ShowWithoutActivation { get { return MainForm.UiChecking; } }
    }
}
