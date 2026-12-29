// 관리자 권한 관련: 현재 권한 확인, 관리자 권한으로 다시 실행, 시스템 복원 지점 요청, 제거 프로그램 실행.
// 복원 지점은 이 프로그램이 직접 Windows 기능을 부릅니다. 숨긴 PowerShell 같은 것은 쓰지 않습니다.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public static class Platform
    {
        public static bool IsWindows { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

        public static bool IsAdmin
        {
            get
            {
                if (!IsWindows) return false;
                try
                {
                    using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
                catch { return false; }
            }
        }

        /// <summary>같은 프로그램을 관리자 권한으로 다시 엽니다(Windows 승인 창이 뜹니다). 사용자가 거절하면 false.</summary>
        public static bool RelaunchAsAdmin(string exePath)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exePath);
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                return true;
            }
            catch (Win32Exception) { return false; }
        }

        /// <summary>복원 지점 이름으로 쓸 수 있게 다듬습니다: 따옴표·줄바꿈을 빼고 60자까지.</summary>
        public static string RestorePointName(string description)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            foreach (char c in description ?? "")
                if (c != '"' && c != '\'' && c != '\\' && !char.IsControl(c)) sb.Append(c);
            string name = sb.ToString().Trim();
            if (name.Length == 0) name = "Shieldillo";
            return name.Length > 60 ? name.Substring(0, 60) : name;
        }

        /// <summary>
        /// 시스템 복원 지점 생성을 Windows에 요청합니다(승인 창이 뜹니다).
        /// 이 프로그램을 관리자 권한으로 한 번 더 띄워 Windows의 시스템 복원 기능(WMI SystemRestore)을 직접 부릅니다. 다른 프로그램(PowerShell 등)은 쓰지 않습니다.
        /// true는 오류 없이 끝났다는 뜻입니다. Windows는 24시간 안에 이미 만든 복원 지점이 있으면 새로 만들지 않고 넘어갈 수 있습니다.
        /// </summary>
        public static bool RequestRestorePoint(string description, string exePath, out string error)
        {
            error = null;
            string name = RestorePointName(description);
            try
            {
                if (IsAdmin)
                {
                    if (CreateRestorePointHere(name)) return true;
                    error = I18n.T("복원 지점을 만들지 못했습니다(시스템 보호가 꺼져 있을 수 있습니다).");
                    return false;
                }
                ProcessStartInfo psi = new ProcessStartInfo(exePath, "--restore-point \"" + name + "\"");
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                using (Process p = Process.Start(psi))
                {
                    p.WaitForExit();
                    if (p.ExitCode == 0) return true;
                    error = I18n.T("복원 지점을 만들지 못했습니다(시스템 보호가 꺼져 있을 수 있습니다).");
                    return false;
                }
            }
            catch (Win32Exception)
            {
                error = I18n.T("관리자 권한 승인이 취소됐습니다.");
                return false;
            }
            catch (Exception e)
            {
                error = e.Message;
                return false;
            }
        }

        /// <summary>지금 권한으로 복원 지점을 만듭니다(관리자 권한 필요). 실패하면 false.</summary>
        public static bool CreateRestorePointHere(string description)
        {
            try
            {
                System.Management.ManagementScope scope = new System.Management.ManagementScope(@"\\.\root\default");
                using (System.Management.ManagementClass restore = new System.Management.ManagementClass(scope, new System.Management.ManagementPath("SystemRestore"), null))
                using (System.Management.ManagementBaseObject args = restore.GetMethodParameters("CreateRestorePoint"))
                {
                    args["Description"] = RestorePointName(description);
                    args["RestorePointType"] = 12;      // MODIFY_SETTINGS
                    args["EventType"] = 100;            // BEGIN_SYSTEM_CHANGE
                    using (System.Management.ManagementBaseObject result = restore.InvokeMethod("CreateRestorePoint", args, null))
                        return result != null && Convert.ToInt64(result["ReturnValue"]) == 0;
                }
            }
            catch { return false; }
        }

        /// <summary>프로그램의 공식 제거 명령을 실행하고 끝날 때까지 기다립니다. 종료 코드를 돌려주고, 실행하지 못하면 예외를 던집니다.</summary>
        public static int RunUninstaller(InstalledProgram program)
        {
            CommandSpec c = UninstallCommand.Parse(program.UninstallString);
            if (c == null) throw new InvalidOperationException(I18n.T("제거 명령이 등록돼 있지 않습니다."));
            ProcessStartInfo psi = new ProcessStartInfo(c.File, c.Arguments);
            psi.UseShellExecute = true;     // 제거 프로그램이 필요하면 스스로 관리자 권한을 요청합니다.
            using (Process p = Process.Start(psi))
            {
                if (p == null) return 0;
                p.WaitForExit();
                return p.ExitCode;
            }
        }
    }
}
