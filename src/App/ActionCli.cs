// '조치·복구'의 되돌리기를 실제 Windows에서 시험합니다(시험·확인용).  --action-test --out <결과 파일>
// 임시 폴더에 만든 무해한 시험 파일과, 실제로는 없는 자동 실행 이름(Shieldillo-test-…)만 씁니다. 끝나면 모두 지웁니다.
// 화면 문구가 아니어서 번역 대상에서 뺐습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    static class ActionCli
    {
        public static int Run(string outFile)
        {
            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 조치·복구 시험 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            int pass = 0, fail = 0;
            string work = Path.Combine(Path.GetTempPath(), "shieldillo-action-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string testValue = "Shieldillo-test-" + Guid.NewGuid().ToString("N").Substring(0, 8);
            bool approvalWritten = false;
            try
            {
                string data = Path.Combine(work, "data"), docs = Path.Combine(work, "files");
                Directory.CreateDirectory(data); Directory.CreateDirectory(docs);
                QuarantineStore store = new QuarantineStore(Path.Combine(data, "Quarantine"));
                AllowList allow = new AllowList(data);
                ActionLog actions = new ActionLog(data);

                // 1. 파일 격리 → 목록에 보임 → 되돌리면 같은 내용으로 원래 자리에
                string file = Path.Combine(docs, "harmless-tool.txt");
                string body = "Shieldillo action test. Harmless text file. " + Guid.NewGuid().ToString("N");
                File.WriteAllText(file, body, new UTF8Encoding(false));
                store.Add(file, "시험");
                List<ActionRow> rows = ActionCenter.Build(store.List(), null, null, null);
                TrackCli.Line(log, ref pass, ref fail, !File.Exists(file) && rows.Count == 1 && rows[0].Kind == ActionRow.File && rows[0].State == ActionState.CanUndo && rows[0].Title == "harmless-tool.txt",
                    "1. 파일을 격리하면 원래 자리에서 사라지고 '조치·복구' 목록에 한 줄로 보임");
                store.Restore(((QuarantineItem)rows[0].Ref).Id);
                TrackCli.Line(log, ref pass, ref fail, File.Exists(file) && File.ReadAllText(file, Encoding.UTF8) == body && ActionCenter.Build(store.List(), null, null, null).Count == 0,
                    "2. 되돌리면 같은 내용으로 원래 자리에 돌아오고 목록에서 빠짐");

                // 2. 허용 → 목록에 보임 → 취소
                allow.Add("file|test-" + testValue, "harmless-tool.txt");
                rows = ActionCenter.Build(null, null, new AllowList(data).List(), null);
                bool shown = rows.Count == 1 && rows[0].Kind == ActionRow.Allow && rows[0].Title == "harmless-tool.txt";
                bool removed = allow.Remove(((AllowEntry)rows[0].Ref).Key);
                TrackCli.Line(log, ref pass, ref fail, shown && removed && new AllowList(data).Count == 0, "3. 허용한 항목이 목록에 보이고, 되돌리면 허용 목록에서 빠짐");

                // 3. 자동 실행 끄기 기록 → Windows 값으로 확인 → 다시 켜기. 실제 자동 실행 항목이 아닌, 없는 이름에 대한 '사용 안 함' 표시만 씁니다.
                if (!Platform.IsWindows) TrackCli.Line(log, ref pass, ref fail, true, "4~6. (Windows가 아니어서 자동 실행 시험은 건너뜀)");
                else
                {
                    Autoruns.SetEnabled("HKCU", "Run", testValue, false);
                    approvalWritten = true;
                    actions.Add(ActionLog.Autorun(testValue, @"HKCU\...\Run", "HKCU", "Run", testValue, DateTime.Now));
                    rows = ActionCenter.Build(null, null, null, new ActionLog(data).Load());
                    TrackCli.Line(log, ref pass, ref fail, Autoruns.IsDisabled("HKCU", "Run", testValue) && rows.Count == 1 && rows[0].Kind == ActionRow.Autorun && rows[0].State == ActionState.CanUndo,
                        "4. 자동 실행을 끄면 Windows에 '사용 안 함'으로 적히고 목록에 보임 (시험용 이름 " + testValue + ")");
                    ActionEntry e = (ActionEntry)rows[0].Ref;
                    Autoruns.SetEnabled(e.A, e.B, e.C, true);
                    actions.Remove(e.Key);
                    TrackCli.Line(log, ref pass, ref fail, !Autoruns.IsDisabled("HKCU", "Run", testValue) && new ActionLog(data).Load().Count == 0,
                        "5. 기록만 가지고 되돌리면 Windows 값이 '사용'으로 바뀌고 목록에서 빠짐");
                    // 다른 곳(작업 관리자)에서 이미 켠 항목은 기록이 남아 있어도 '되돌릴 것'이 아님을 알아봄
                    actions.Add(ActionLog.Autorun(testValue, @"HKCU\...\Run", "HKCU", "Run", testValue, DateTime.Now));
                    TrackCli.Line(log, ref pass, ref fail, !Autoruns.IsDisabled("HKCU", "Run", testValue), "6. 기록은 있는데 Windows에서는 이미 켜져 있는 경우를 알아봄(화면은 이런 기록을 지움)");
                    Autoruns.RemoveApproval("HKCU", "Run", testValue);
                    approvalWritten = false;
                    TrackCli.Line(log, ref pass, ref fail, !Autoruns.HasApproval("HKCU", "Run", testValue), "7. 시험용 값을 레지스트리에서 지움(남긴 것 없음)");
                }

                // 4. 제거 기록은 되돌릴 수 없음으로
                actions = new ActionLog(Path.Combine(work, "data2"));
                Directory.CreateDirectory(Path.Combine(work, "data2"));
                actions.Add(ActionLog.Removed("시험 프로그램", "제거 프로그램 종료(코드 0)", DateTime.Now));
                rows = ActionCenter.Build(null, null, null, actions.Load());
                TrackCli.Line(log, ref pass, ref fail, rows.Count == 1 && rows[0].State == ActionState.Never && rows[0].Kind == ActionRow.Program, "8. 프로그램 제거는 '되돌릴 수 없음'으로 보임");
            }
            catch (Exception e) { fail++; log.Append("[실패] 예외: " + e.GetType().Name + " " + e.Message + "\r\n"); }
            finally
            {
                if (approvalWritten) { try { Autoruns.RemoveApproval("HKCU", "Run", testValue); } catch (Exception) { } }
                try { if (Directory.Exists(work)) Directory.Delete(work, true); } catch (Exception) { }
            }
            log.Append("\r\n결과: 통과 " + pass + " · 실패 " + fail + "\r\n");
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch (Exception) { return 3; }
            return fail == 0 ? 0 : 1;
        }
    }
}
