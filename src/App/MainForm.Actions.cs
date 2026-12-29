// '조치·복구' 화면: 이 프로그램이 바꾼 것을 한곳에서 보고 되돌립니다.
// 격리한 파일, 끈 자동 실행, 바꾼 PC 설정, 허용한 항목, 제거한 프로그램을 시간순 한 목록으로 보여 줍니다.
// 각 화면('자동 실행', 'PC 설정', 허용 목록)의 켜기·되돌리기는 그대로 있고, 여기는 같은 기록을 모아 보는 곳입니다.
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
        ListView actionList;
        Label actionNote;
        string actionFilter = "";
        /// <summary>이 시각 뒤에 한 조치는 목록을 채울 때 미리 체크해 둡니다(방금 한 조치를 바로 되돌릴 수 있게).</summary>
        DateTime actionPrecheck = DateTime.MaxValue;
        ActionLog actionLog;

        ActionLog Actions { get { return actionLog ?? (actionLog = new ActionLog(Program.DataDir)); } }

        TabPage BuildActionsTab()
        {
            TabPage page = new TabPage("조치·복구");
            actionList = Grid(true, I18n.T("종류"), 90, I18n.T("대상"), 300, I18n.T("바뀐 것"), 460, I18n.T("때"), 130, I18n.T("상태"), 110);
            Cards(actionList, I18n.T("조치한 것이 없습니다"), I18n.T("격리한 파일, 끈 자동 실행, 바꾼 PC 설정, 허용한 항목이 여기에 한데 모입니다. 조치한 뒤 불편해졌다면 여기서 되돌립니다."), 0, 1, new int[] { 2 }, new int[] { 4, 3 }, -1);
            FlowLayoutPanel bar = Bar(DockStyle.Top);
            bar.Controls.Add(BtnMain(I18n.T("체크한 항목 되돌리기"), delegate { UndoCheckedActions(); }));
            bar.Controls.Add(Gap());
            bar.Controls.Add(BtnLink(I18n.T("모두"), delegate { SetActionFilter(""); }));
            bar.Controls.Add(BtnLink(I18n.T("격리"), delegate { SetActionFilter(ActionRow.File); }));
            bar.Controls.Add(BtnLink(I18n.T("자동 실행"), delegate { SetActionFilter(ActionRow.Autorun); }));
            bar.Controls.Add(BtnLink(I18n.T("PC 설정"), delegate { SetActionFilter(ActionRow.Setting); }));
            bar.Controls.Add(BtnLink(I18n.T("허용"), delegate { SetActionFilter(ActionRow.Allow); }));
            actionNote = Lbl("");
            FlowLayoutPanel foot = Bar(DockStyle.Bottom);
            foot.Controls.Add(BtnLink(I18n.T("격리 폴더 열기"), delegate { OpenFolder(quarantine.Directory); }));
            foot.Controls.Add(actionNote);
            page.Controls.Add(actionList);
            page.Controls.Add(bar);
            page.Controls.Add(foot);
            return page;
        }

        /// <summary>화면 예시(--demo)용 줄. 실제 기록이 아닙니다.</summary>
        void DemoActions()
        {
            actionList.Items.Add(new ListViewItem(new string[] { I18n.T("격리"), "invoice_2026.pdf.exe", @"원래 자리에서 빼서 보관 중 — C:\Users\user\Downloads\invoice_2026.pdf.exe · 위험 (점수 70)", "2026-12-19 10:53", I18n.T("되돌릴 수 있음") }));
            actionList.Items.Add(new ListViewItem(new string[] { I18n.T("자동 실행"), "UpdaterHelper", "Windows를 켤 때 자동으로 시작되지 않게 끔 — HKCU\\...\\Run", "2026-12-19 10:53", I18n.T("되돌릴 수 있음") }));
            actionList.Items.Add(new ListViewItem(new string[] { I18n.T("PC 설정"), I18n.T("원격 데스크톱"), "원격 데스크톱 연결을 거부로 바꿈", "2026-12-18 21:10", I18n.T("되돌릴 수 있음") }));
            actionList.Items.Add(new ListViewItem(new string[] { I18n.T("허용"), "key_macro.exe", I18n.T("검사에서 문제로 세지 않음(PC에서 바뀐 것은 없음)"), "2026-12-18 20:02", I18n.T("되돌릴 수 있음") }));
            ListViewItem gone = new ListViewItem(new string[] { I18n.T("PC 설정"), I18n.T("Windows 방화벽"), "공용 네트워크의 방화벽을 켬", "2026-12-15 09:30", I18n.T("되돌림") });
            gone.ForeColor = Theme.InkSoft;
            actionList.Items.Add(gone);
            actionNote.Text = I18n.T("조치한 것 ") + 5 + I18n.T("개 · 되돌릴 수 있는 것 ") + 4 + I18n.T("개");
        }

        void SetActionFilter(string kind) { actionFilter = kind; RefreshActions(); }

        /// <summary>격리 목록이 바뀌면 부르던 이름. 이제 '조치·복구' 목록을 다시 채웁니다.</summary>
        void RefreshQuarantine() { RefreshActions(); }

        /// <summary>기록 네 곳을 읽어 한 목록으로 합칩니다. 읽지 못한 기록은 건너뛰고 그 사실을 알림 줄에 적습니다.</summary>
        List<ActionRow> CollectActions(out string problem)
        {
            problem = "";
            List<QuarantineItem> files = null;
            List<FixRecord> fixes = null;
            List<AllowEntry> allowed = null;
            List<ActionEntry> log = null;
            try { files = quarantine.List(); } catch (Exception e) { problem += I18n.T("격리 기록을 읽지 못했습니다: ") + e.Message + " "; }
            try { fixes = new FixHistory(Program.DataDir).Load(); } catch (Exception e) { problem += I18n.T("내역을 읽지 못했습니다: ") + e.Message + " "; }
            try { allowed = Allow.List(); } catch (Exception e) { problem += e.Message + " "; }
            try
            {
                log = Actions.Load();
                // 작업 관리자 같은 다른 곳에서 이미 다시 켠 자동 실행은 기록에서 지웁니다(되돌릴 것이 없음).
                if (Theme.OnWindows)
                    for (int i = log.Count - 1; i >= 0; i--)
                    {
                        ActionEntry e = log[i];
                        if (e.Kind == ActionEntry.AutorunOff && !Autoruns.IsDisabled(e.A, e.B, e.C)) { Actions.Remove(e.Key); log.RemoveAt(i); }
                    }
            }
            catch (Exception e) { problem += e.Message + " "; }
            List<PiiOkEntry> ok = null;
            try { if (PiiOk.Shared != null) ok = PiiOk.Shared.All(); } catch (Exception e) { problem += e.Message + " "; }
            return ActionCenter.Build(files, fixes, allowed, log, ok);
        }

        void RefreshActions()
        {
            if (actionList == null) return;
            if (Program.Demo && !Theme.OnWindows && !demoLive) return;      // 화면 예시의 줄을 그대로 둡니다
            string problem;
            List<ActionRow> all = CollectActions(out problem);
            List<ActionRow> rows = ActionCenter.Filter(all, actionFilter);
            actionList.BeginUpdate();
            actionList.Items.Clear();
            foreach (ActionRow r in rows)
            {
                ListViewItem it = new ListViewItem(ActionCenter.KindText(r.Kind));
                it.SubItems.Add(r.Title);
                it.SubItems.Add(r.Detail);
                it.SubItems.Add(r.When == DateTime.MinValue ? "" : r.When.ToString("yyyy-MM-dd HH:mm"));
                it.SubItems.Add(ActionCenter.StateText(r.State));
                it.Tag = r;
                if (r.State != ActionState.CanUndo) it.ForeColor = Theme.InkSoft;
                else if (r.When >= actionPrecheck) it.Checked = true;
                actionList.Items.Add(it);
            }
            actionList.EndUpdate();
            actionNote.Text = (problem.Length > 0 ? problem : "")
                + I18n.T("조치한 것 ") + all.Count + I18n.T("개 · 되돌릴 수 있는 것 ") + ActionCenter.Count(all, ActionState.CanUndo) + I18n.T("개")
                + (string.IsNullOrEmpty(actionFilter) ? "" : I18n.T(" · 지금 보는 종류: ") + ActionCenter.KindText(actionFilter) + " " + rows.Count + I18n.T("개"))
                + I18n.T(" · 격리한 파일은 실행할 수 없는 형태로 보관하고, 이 프로그램은 파일을 영구 삭제하지 않습니다.");
        }

        /// <summary>방금 조치한 것을 '조치·복구' 목록에 미리 체크해 둡니다.</summary>
        void MarkRecentActions(DateTime since)
        {
            actionPrecheck = since;
            actionFilter = "";
            RefreshActions();
        }

        void NoteAutorun(AutorunEntry e, bool enabled)
        {
            if (e == null || string.IsNullOrEmpty(e.ToggleValue)) return;
            try
            {
                ActionEntry a;
                using (I18n.Korean()) a = ActionLog.Autorun(e.Name, e.Location, e.ToggleHive, e.ToggleKey, e.ToggleValue, DateTime.Now);
                if (enabled) Actions.Remove(a.Key); else Actions.Add(a);
            }
            catch (Exception) { }
        }

        void UndoCheckedActions()
        {
            List<ActionRow> sel = new List<ActionRow>();
            int notUndoable = 0;
            // 체크한 줄이 없으면 고른(눌러 둔) 줄을 되돌립니다. 한 줄만 되돌릴 때는 줄을 누르고 버튼만 누르면 됩니다.
            System.Collections.IEnumerable picked = actionList.CheckedItems.Count > 0 ? (System.Collections.IEnumerable)actionList.CheckedItems : actionList.SelectedItems;
            foreach (ListViewItem it in picked)
            {
                ActionRow r = it.Tag as ActionRow;
                if (r == null) continue;
                if (r.State == ActionState.CanUndo) sel.Add(r); else notUndoable++;
            }
            if (sel.Count == 0)
            {
                Info(notUndoable > 0 ? I18n.T("체크한 항목은 이미 되돌렸거나 되돌릴 수 없는 것입니다.") : I18n.T("되돌릴 줄을 체크하거나 누른 뒤에 다시 눌러 주세요."));
                return;
            }
            StringBuilder plan = new StringBuilder();
            bool admin = false;
            int shown = 0;
            foreach (ActionRow r in sel)
            {
                if (r.Kind == ActionRow.Setting && r.Ref is FixRecord && SettingFix.NeedsAdmin(((FixRecord)r.Ref).Id) && !env.IsAdmin) admin = true;
                if (shown++ >= 12) continue;
                plan.Append("  · [").Append(ActionCenter.KindText(r.Kind)).Append("] ").Append(r.Title).Append("\r\n      ").Append(ActionCenter.UndoEffect(r)).Append("\r\n");
            }
            if (sel.Count > 12) plan.Append(I18n.T("  … 외 ")).Append(sel.Count - 12).Append(I18n.T("개\r\n"));
            if (!Ask(I18n.T("아래 ") + sel.Count + I18n.T("개를 조치 전으로 되돌립니다.\r\n\r\n") + plan
                + (admin ? I18n.T("\r\nPC 설정을 되돌리는 데 관리자 권한이 필요해 Windows 승인 창이 뜹니다(설정마다 한 번).") : "")
                + I18n.T("\r\n\r\n계속할까요?"))) return;

            StringBuilder failed = new StringBuilder();
            int done = 0;
            bool settingChanged = false, autorunChanged = false;
            List<ActionRow> undone = new List<ActionRow>();
            Cursor = Cursors.WaitCursor;
            try
            {
                foreach (ActionRow r in sel)
                {
                    try
                    {
                        if (r.Kind == ActionRow.File) { quarantine.Restore(((QuarantineItem)r.Ref).Id); done++; undone.Add(r); }
                        else if (r.Kind == ActionRow.Allow) { if (Allow.Remove(((AllowEntry)r.Ref).Key)) { done++; undone.Add(r); } }
                        else if (r.Kind == ActionRow.PiiOk) { if (PiiOk.Shared != null && PiiOk.Shared.Remove(((PiiOkEntry)r.Ref).Sha)) done++; }
                        else if (r.Kind == ActionRow.Autorun)
                        {
                            ActionEntry e = (ActionEntry)r.Ref;
                            Autoruns.SetEnabled(e.A, e.B, e.C, true);
                            Actions.Remove(e.Key);
                            foreach (AutorunEntry a in autoruns)
                                if (a.CanToggle && a.ToggleHive == e.A && a.ToggleKey == e.B && a.ToggleValue == e.C) a.Enabled = true;
                            autorunChanged = true;
                            done++;
                            undone.Add(r);
                        }
                        else if (r.Kind == ActionRow.Setting)
                        {
                            bool denied;
                            FixOutcome o = FixRunner.Undo((FixRecord)r.Ref, Program.DataDir, Application.ExecutablePath, out denied);
                            if (o.Ok) { done++; settingChanged = true; undone.Add(r); }
                            else failed.Append("  · ").Append(r.Title).Append(" — ").Append(o.Message).Append("\r\n");
                        }
                    }
                    catch (UnauthorizedAccessException) { failed.Append("  · ").Append(r.Title).Append(I18n.T(" — 관리자 권한이 필요합니다('환경' 화면에서 관리자 권한으로 다시 실행한 뒤 되돌리세요).\r\n")); }
                    catch (Exception e) { failed.Append("  · ").Append(r.Title).Append(" — ").Append(e.Message).Append("\r\n"); }
                }
                if (settingChanged)
                {
                    List<HardeningItem> fresh = CollectHardeningNow();
                    ShowHardening(fresh);
                    if (lastAudit != null) lastAudit.Hardening = fresh;
                }
                if (autorunChanged) FillAutoruns();
            }
            finally { Cursor = Cursors.Default; }
            actionPrecheck = DateTime.MaxValue;
            RefreshActions();
            int reopened = ReflectUndoOnHome(undone);
            UsageLog.Add(UsageLog.Undo, "-", "done=" + done + ";failed=" + CountLines(failed) + ";reopened=" + reopened);
            status.Text = I18n.T("되돌림 ") + done + I18n.T("개") + " (" + DateTime.Now.ToString("HH:mm:ss") + ")";
            Info(I18n.T("되돌림 ") + done + I18n.T("개") + (failed.Length > 0 ? I18n.T("\r\n\r\n되돌리지 못한 항목:\r\n") + failed : "")
                + (done == 0 ? "" : reopened > 0
                    ? "\r\n\r\n" + string.Format(I18n.T("'점검' 화면에도 바로 반영했습니다: {0}개 항목이 다시 '남은 항목'으로 돌아갔고 종합 점수는 {1}점입니다."), reopened, lastAudit.Score)
                    : "\r\n\r\n" + I18n.T("'점검' 화면에는 지금 결과에 해당하는 항목이 없어 바뀐 것이 없습니다. 다음 검사 때 지금 상태대로 나옵니다."))
                + (autorunChanged ? "\r\n" + I18n.T("켠 자동 실행은 다음 로그온부터 적용됩니다.") : ""));
        }

        /// <summary>
        /// 되돌린 것을 '점검' 화면의 지난 검사 결과에 바로 반영합니다: 해결로 표시했던 항목은 다시 남은 항목으로,
        /// 허용을 취소한 항목은 목록으로 돌아오고, 점수와 개수를 다시 셉니다. 다시 검사할 필요가 없게 하려는 것입니다.
        /// 돌아간 항목 수를 돌려줍니다(지난 검사 결과가 없거나 검사 중이면 0).
        /// </summary>
        int ReflectUndoOnHome(List<ActionRow> undone)
        {
            if (lastAudit == null || undone.Count == 0) return 0;
            if (auditWorker != null && auditWorker.IsBusy) return 0;
            int reopened = 0;
            foreach (ActionRow r in undone)
            {
                if (r.Kind == ActionRow.File) reopened += Remedy.ReopenFile(lastAudit, ((QuarantineItem)r.Ref).OriginalPath);
                else if (r.Kind == ActionRow.Autorun) { ActionEntry e = (ActionEntry)r.Ref; reopened += Remedy.ReopenAutorun(lastAudit, e.A, e.B, e.C); }
                else if (r.Kind == ActionRow.Setting)
                {
                    string id = ((FixRecord)r.Ref).Id;
                    reopened += Remedy.ReopenSetting(lastAudit, lastAudit.Hardening == null ? null : lastAudit.Hardening.Find(delegate(HardeningItem x) { return x.Id == id; }));
                }
                else if (r.Kind == ActionRow.Allow) reopened += Remedy.ReopenAllowed(lastAudit, ((AllowEntry)r.Ref).Key);
            }
            if (reopened == 0) return 0;
            Remedy.Rescore(lastAudit);
            FillThreatList(lastAudit);
            // 목록 위 한 줄에 되돌린 사실을 적습니다(무엇이 왜 다시 나타났는지 알 수 있게).
            auditStatus.Text = string.Format(I18n.T("되돌린 {0}개를 남은 항목으로 다시 올렸습니다 — {1}"), reopened, Remedy.WaySummary(Remedy.CountWays(lastAudit.Threats)));
            return reopened;
        }

    }
}
