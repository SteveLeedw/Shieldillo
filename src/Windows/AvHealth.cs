// Microsoft Defender의 상태를 Windows 관리 기능(WMI)으로 읽습니다. 읽기만 하고, PowerShell을 쓰지 않습니다.
using System;
using System.Collections.Generic;
using System.Management;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public static class AvHealth
    {
        const string Scope = @"root\Microsoft\Windows\Defender";

        public static DefenderStatus Read()
        {
            DefenderStatus d = new DefenderStatus();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(Scope, "SELECT * FROM MSFT_MpComputerStatus"))
                using (ManagementObjectCollection found = s.Get())
                    foreach (ManagementBaseObject o in found)
                    {
                        d.AntivirusEnabled = Bool(o, "AntivirusEnabled");
                        d.RealTimeEnabled = Bool(o, "RealTimeProtectionEnabled");
                        d.TamperProtected = Bool(o, "IsTamperProtected");
                        d.RunningMode = Text(o, "AMRunningMode");
                        d.SignatureAgeDays = Int(o, "AntivirusSignatureAge");
                        d.QuickScanAgeDays = Int(o, "QuickScanAge");
                    }
            }
            catch (Exception e) { d.Error = e.GetType().Name; return d; }
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(Scope, "SELECT * FROM MSFT_MpPreference"))
                using (ManagementObjectCollection found = s.Get())
                    foreach (ManagementBaseObject o in found)
                    {
                        d.ControlledFolderAccess = Int(o, "EnableControlledFolderAccess");
                        List<string> all = new List<string>();
                        bool hidden = false;
                        foreach (string name in new string[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension" })
                        {
                            string[] values = null;
                            try { values = o[name] as string[]; } catch (ManagementException) { }
                            if (values == null) continue;
                            foreach (string v in values)
                            {
                                // 관리자가 아니면 Windows가 목록 대신 안내 문구를 돌려줍니다
                                if (v != null && v.StartsWith("N/A", StringComparison.OrdinalIgnoreCase)) hidden = true;
                                else if (!string.IsNullOrEmpty(v)) all.Add(v);
                            }
                        }
                        d.ExclusionsHidden = hidden;
                        d.Exclusions = hidden ? null : all;
                    }
            }
            catch (Exception) { d.ExclusionsHidden = true; }
            return d;
        }

        static bool? Bool(ManagementBaseObject o, string name)
        {
            try { object v = o[name]; return v == null ? (bool?)null : Convert.ToBoolean(v); } catch (Exception) { return null; }
        }

        static int? Int(ManagementBaseObject o, string name)
        {
            try { object v = o[name]; if (v == null) return null; long n = Convert.ToInt64(v); return n > int.MaxValue ? int.MaxValue : (int)n; } catch (Exception) { return null; }
        }

        static string Text(ManagementBaseObject o, string name)
        {
            try { return Convert.ToString(o[name]); } catch (Exception) { return null; }
        }
    }
}
