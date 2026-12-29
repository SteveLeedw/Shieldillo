// 조치 시험 실행(--fix-drill 결과파일). 설정을 일부러 약하게 만들었다가 고치는 시험이라, Windows Sandbox 안에서만 실행됩니다.
// Windows Sandbox의 사용자 이름은 늘 WDAGUtilityAccount입니다. 그 밖의 PC에서는 아무것도 바꾸지 않고 거부 사유만 적고 끝납니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    static class FixDrillRun
    {
        public static bool InSandbox
        {
            get { return string.Equals(Environment.UserName, "WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase); }
        }

        /// <summary>종료 코드: 0 모두 통과, 1 실패 있음, 2 Sandbox가 아니라서 거부, 3 실행 오류.</summary>
        public static int Run(string outFile)
        {
            string header = "Shieldillo " + Program.Version + " 조치 시험 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                + " · 사용자 " + Environment.UserName + " · 관리자 권한 " + (Platform.IsAdmin ? "있음" : "없음") + " · " + Environment.OSVersion;
            try
            {
                if (!Platform.IsWindows || !InSandbox)
                {
                    Write(outFile, header + "\r\n거부: 이 시험은 설정을 일부러 약하게 만들었다가 고치므로 Windows Sandbox 안에서만 실행합니다. 이 PC의 설정은 건드리지 않았습니다.\r\n");
                    return 2;
                }
                string shareDir = Path.Combine(Path.GetTempPath(), "ShieldilloDrillShare");
                Directory.CreateDirectory(shareDir);
                List<DrillStep> log = FixDrill.Run(new SystemSettings(), shareDir);
                Write(outFile, FixDrill.Report(log, header));
                foreach (DrillStep step in log) if (!step.Ok) return 1;
                return 0;
            }
            catch (Exception e)
            {
                try { Write(outFile, header + "\r\n실행 오류: " + e.GetType().Name + " — " + e.Message + "\r\n"); } catch { }
                return 3;
            }
        }

        static void Write(string path, string text) { File.WriteAllText(path, text, new UTF8Encoding(false)); }
    }
}
