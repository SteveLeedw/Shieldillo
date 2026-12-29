// '조치·복구' 화면에 보일 줄을 만듭니다: 이 프로그램이 바꾼 것(격리한 파일, 끈 자동 실행, 바꾼 PC 설정, 허용한 항목, 제거한 프로그램)을
// 기록 네 곳에서 읽어 시간순 한 목록으로 합칩니다. 화면은 이 목록을 그대로 보여 주고, 줄마다 되돌립니다.
using System;
using System.Collections.Generic;
using SecurityCheck.Core;

namespace SecurityCheck.Engine
{
    public enum ActionState { CanUndo, Undone, Never }

    public class ActionRow
    {
        public const string File = "file", Autorun = "autorun", Setting = "setting", Allow = "allow", Program = "program", PiiOk = "piiok";

        public string Kind = "";
        public DateTime When;
        public string Title = "", Detail = "";
        public ActionState State;
        /// <summary>되돌릴 때 쓸 원래 기록(QuarantineItem, FixRecord, AllowEntry, ActionEntry).</summary>
        public object Ref;
    }

    public static class ActionCenter
    {
        public static string KindText(string kind)
        {
            switch (kind)
            {
                case ActionRow.File: return I18n.T("격리");
                case ActionRow.Autorun: return I18n.T("자동 실행");
                case ActionRow.Setting: return I18n.T("PC 설정");
                case ActionRow.Allow: return I18n.T("허용");
                case ActionRow.Program: return I18n.T("제거");
                case ActionRow.PiiOk: return I18n.T("제외함");      // 배지 칸이 좁아 짧게: 개인정보 검사에서 제외한 파일
                default: return kind ?? "";
            }
        }

        public static string StateText(ActionState s)
        {
            return s == ActionState.CanUndo ? I18n.T("되돌릴 수 있음") : s == ActionState.Undone ? I18n.T("되돌림") : I18n.T("되돌릴 수 없음");
        }

        /// <summary>되돌리면 무슨 일이 일어나는지 한 줄(확인 창에 씀).</summary>
        public static string UndoEffect(ActionRow r)
        {
            switch (r.Kind)
            {
                case ActionRow.File: return I18n.T("파일을 원래 위치로 되돌립니다(위험·주의로 판정됐던 파일일 수 있습니다).");
                case ActionRow.Autorun: return I18n.T("Windows를 켤 때 다시 자동으로 시작되게 켭니다.");
                case ActionRow.Setting:
                    // 기록이 손상돼 풀어 쓰지 못해도 확인 창이 죽지 않게 합니다.
                    try { if (r.Ref is FixRecord) return SettingFix.DescribeUndo((FixRecord)r.Ref); } catch (Exception) { }
                    return I18n.T("설정을 조치 전의 값으로 되돌립니다.");
                case ActionRow.Allow: return I18n.T("허용을 취소합니다. 다음 검사부터 다시 문제로 셉니다.");
                case ActionRow.PiiOk: return I18n.T("확인 표시를 지웁니다. 다음 개인정보 검사부터 다시 개인정보 파일로 나옵니다.");
                default: return "";
            }
        }

        static string FileName(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            int cut = path.LastIndexOfAny(new char[] { '\\', '/' });
            return cut >= 0 && cut < path.Length - 1 ? path.Substring(cut + 1) : path;
        }

        /// <summary>기록 네 곳을 한 목록으로 합쳐 최근 것부터 돌려줍니다. 어느 목록이든 null이면 없는 것으로 봅니다.</summary>
        public static List<ActionRow> Build(IList<QuarantineItem> files, IList<FixRecord> fixes, IList<AllowEntry> allowed, IList<ActionEntry> log)
        {
            return Build(files, fixes, allowed, log, null);
        }

        /// <summary>piiOk: '개인정보 아님'으로 확인해 둔 파일(개인정보 화면에서 표시한 것). 허용과 같은 자리에 보여 줍니다.</summary>
        public static List<ActionRow> Build(IList<QuarantineItem> files, IList<FixRecord> fixes, IList<AllowEntry> allowed, IList<ActionEntry> log, IList<PiiOkEntry> piiOk)
        {
            List<ActionRow> rows = new List<ActionRow>();
            if (piiOk != null)
                foreach (PiiOkEntry e in piiOk)
                {
                    ActionRow r = new ActionRow();
                    r.Kind = ActionRow.PiiOk; r.When = e.When; r.Ref = e; r.State = ActionState.CanUndo;
                    r.Title = string.IsNullOrEmpty(e.Name) ? e.Sha.Substring(0, Math.Min(12, e.Sha.Length)) : e.Name;
                    r.Detail = I18n.T("개인정보 검사와 이동 알림에서 뺌(파일 내용이 바뀌면 다시 검사)");
                    rows.Add(r);
                }
            if (files != null)
                foreach (QuarantineItem q in files)
                {
                    ActionRow r = new ActionRow();
                    r.Kind = ActionRow.File; r.When = q.When; r.Ref = q; r.State = ActionState.CanUndo;
                    r.Title = FileName(q.OriginalPath);
                    r.Detail = I18n.T("원래 자리에서 빼서 보관 중 — ") + q.OriginalPath + (string.IsNullOrEmpty(q.Reason) ? "" : " · " + I18n.Show(q.Reason));
                    rows.Add(r);
                }
            if (fixes != null)
                foreach (FixRecord f in fixes)
                {
                    ActionRow r = new ActionRow();
                    r.Kind = ActionRow.Setting; r.When = f.When; r.Ref = f;
                    r.State = f.Undone ? ActionState.Undone : f.Undo.Count > 0 ? ActionState.CanUndo : ActionState.Never;
                    r.Title = I18n.Show(f.Title);
                    r.Detail = I18n.Show(f.Summary);
                    rows.Add(r);
                }
            if (allowed != null)
                foreach (AllowEntry a in allowed)
                {
                    ActionRow r = new ActionRow();
                    r.Kind = ActionRow.Allow; r.When = a.When; r.Ref = a; r.State = ActionState.CanUndo;
                    r.Title = string.IsNullOrEmpty(a.Label) ? a.Key : I18n.Show(a.Label);
                    r.Detail = I18n.T("검사에서 문제로 세지 않음(PC에서 바뀐 것은 없음)");
                    rows.Add(r);
                }
            if (log != null)
                foreach (ActionEntry e in log)
                {
                    ActionRow r = new ActionRow();
                    r.When = e.When; r.Ref = e; r.Title = e.Title;
                    if (e.Kind == ActionEntry.AutorunOff)
                    {
                        r.Kind = ActionRow.Autorun; r.State = ActionState.CanUndo;
                        r.Detail = I18n.T("Windows를 켤 때 자동으로 시작되지 않게 끔") + (string.IsNullOrEmpty(e.Detail) ? "" : " — " + I18n.Show(e.Detail));
                    }
                    else if (e.Kind == ActionEntry.Uninstall)
                    {
                        r.Kind = ActionRow.Program; r.State = ActionState.Never;
                        r.Detail = I18n.T("제거 프로그램을 실행함") + (string.IsNullOrEmpty(e.Detail) ? "" : " — " + I18n.Show(e.Detail));
                    }
                    else continue;
                    rows.Add(r);
                }
            rows.Sort(delegate(ActionRow a, ActionRow b)
            {
                int c = b.When.CompareTo(a.When);
                if (c != 0) return c;
                c = string.CompareOrdinal(a.Kind, b.Kind);
                return c != 0 ? c : string.CompareOrdinal(a.Title, b.Title);
            });
            return rows;
        }

        /// <summary>한 종류만 고릅니다. kind가 비어 있으면 모두.</summary>
        public static List<ActionRow> Filter(IList<ActionRow> rows, string kind)
        {
            List<ActionRow> list = new List<ActionRow>();
            // '허용'을 고르면 '개인정보 아님'으로 확인해 둔 것도 함께 보여 줍니다(둘 다 "문제로 세지 않게 한 것").
            foreach (ActionRow r in rows) if (string.IsNullOrEmpty(kind) || r.Kind == kind || (kind == ActionRow.Allow && r.Kind == ActionRow.PiiOk)) list.Add(r);
            return list;
        }

        public static int Count(IList<ActionRow> rows, ActionState state)
        {
            int n = 0;
            foreach (ActionRow r in rows) if (r.State == state) n++;
            return n;
        }
    }
}
