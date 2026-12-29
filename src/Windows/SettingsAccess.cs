// PC 설정 조치가 Windows를 실제로 읽고 쓰는 부분, 그리고 관리자 권한이 필요한 조치를
// 권한 창 한 번으로 묶어 실행하는 부분.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Text;
using Microsoft.Win32;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public class SystemSettings : ISystemSettings
    {
        const string FirewallKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";
        static readonly string[] FirewallProfiles = { "DomainProfile", "StandardProfile", "PublicProfile" };
        static readonly string[] NetshProfiles = { "domainprofile", "privateprofile", "publicprofile" };

        static RegistryKey Base(bool machine)
        {
            return RegistryKey.OpenBaseKey(machine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser, RegistryView.Registry64);
        }

        public int? GetDword(bool machine, string key, string name)
        {
            using (RegistryKey root = Base(machine))
            using (RegistryKey k = root.OpenSubKey(key))
            {
                if (k == null) return null;
                object v = k.GetValue(name);
                if (v == null) return null;
                try { return Convert.ToInt32(v); } catch { return null; }
            }
        }

        public void SetDword(bool machine, string key, string name, int value)
        {
            using (RegistryKey root = Base(machine))
            using (RegistryKey k = root.CreateSubKey(key))
            {
                if (k == null) throw new InvalidOperationException(I18n.T("레지스트리 키를 열지 못했습니다: ") + key);
                k.SetValue(name, value, RegistryValueKind.DWord);
            }
        }

        public void DeleteValue(bool machine, string key, string name)
        {
            using (RegistryKey root = Base(machine))
            using (RegistryKey k = root.OpenSubKey(key, true))
            {
                if (k != null) k.DeleteValue(name, false);
            }
        }

        public bool?[] GetFirewall()
        {
            bool?[] on = new bool?[3];
            for (int i = 0; i < 3; i++)
            {
                int? v = GetDword(true, FirewallKey + FirewallProfiles[i], "EnableFirewall");
                on[i] = v.HasValue ? (bool?)(v.Value != 0) : null;
            }
            return on;
        }

        /// <summary>Windows의 방화벽 관리 명령(netsh)으로 켜고 끕니다. 레지스트리만 바꾸면 서비스를 다시 시작하기 전까지 적용되지 않습니다.</summary>
        public void SetFirewall(int profile, bool on)
        {
            string netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
            ProcessStartInfo psi = new ProcessStartInfo(netsh, "advfirewall set " + NetshProfiles[profile] + " state " + (on ? "on" : "off"));
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            using (Process p = Process.Start(psi))
            {
                string output = p.StandardOutput.ReadToEnd();
                p.WaitForExit();
                if (p.ExitCode != 0) throw new InvalidOperationException(I18n.T("방화벽 설정을 바꾸지 못했습니다(netsh 종료 코드 ") + p.ExitCode + "): " + output.Trim());
            }
        }

        static ManagementObject GuestAccount()
        {
            using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT * FROM Win32_UserAccount WHERE LocalAccount=True"))
            using (ManagementObjectCollection found = s.Get())
                foreach (ManagementBaseObject o in found)
                    if (Convert.ToString(o["SID"]).EndsWith("-501", StringComparison.Ordinal)) return (ManagementObject)o;
            return null;
        }

        public bool? GuestEnabled()
        {
            using (ManagementObject g = GuestAccount()) return g == null ? (bool?)null : !Convert.ToBoolean(g["Disabled"]);
        }

        public void SetGuestEnabled(bool on)
        {
            using (ManagementObject g = GuestAccount())
            {
                if (g == null) throw new InvalidOperationException(I18n.T("Guest 계정을 찾지 못했습니다."));
                g["Disabled"] = !on;
                g.Put();
            }
        }

        public List<ShareInfo> Shares() { return ListShares(); }

        /// <summary>일반 공유 폴더 목록. Type 0이 디스크 공유이고, C$·ADMIN$ 같은 관리 공유는 Type이 달라 빠집니다. print$는 프린터 드라이버용이라 뺍니다.</summary>
        public static List<ShareInfo> ListShares()
        {
            List<ShareInfo> list = new List<ShareInfo>();
            using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name, Path, Description, Type FROM Win32_Share"))
            using (ManagementObjectCollection found = s.Get())
                foreach (ManagementBaseObject o in found)
                {
                    if (Convert.ToUInt32(o["Type"]) != 0) continue;
                    string name = Convert.ToString(o["Name"]);
                    if (string.Equals(name, "print$", StringComparison.OrdinalIgnoreCase)) continue;
                    ShareInfo share = new ShareInfo();
                    share.Name = name;
                    share.Path = Convert.ToString(o["Path"]);
                    share.Description = Convert.ToString(o["Description"]);
                    list.Add(share);
                }
            return list;
        }

        public void RemoveShare(string name)
        {
            using (ManagementObject share = new ManagementObject("Win32_Share.Name='" + name.Replace("'", "''") + "'"))
            {
                object code = share.InvokeMethod("Delete", null);
                if (Convert.ToUInt32(code) != 0) throw new InvalidOperationException(I18n.T("공유 '") + name + I18n.T("'을(를) 해제하지 못했습니다(코드 ") + code + ").");
            }
        }

        public void AddShare(ShareInfo info)
        {
            using (ManagementClass cls = new ManagementClass("Win32_Share"))
            {
                object code = cls.InvokeMethod("Create", new object[] { info.Path, info.Name, 0, null, info.Description ?? "", null, null });
                if (Convert.ToUInt32(code) != 0) throw new InvalidOperationException(I18n.T("공유 '") + info.Name + I18n.T("'을(를) 다시 만들지 못했습니다(코드 ") + code + ").");
            }
        }
    }

    /// <summary>조치 한 건의 결과.</summary>
    public class FixOutcome
    {
        public string Id;
        public bool Ok;
        public string Message;
    }

    /// <summary>
    /// 조치를 실행합니다. 관리자 권한이 필요한 것은 이 프로그램을 관리자 권한으로 한 번 더 띄워 한꺼번에 처리하므로
    /// Windows의 승인 창은 한 번만 뜹니다. 결과는 파일로 주고받습니다.
    /// </summary>
    public static class FixRunner
    {
        /// <summary>
        /// items: 조치할 항목의 (id, 제목). 반환: 항목별 결과. denied는 사용자가 승인 창에서 거절했는지.
        /// </summary>
        public static List<FixOutcome> Apply(IList<KeyValuePair<string, string>> items, string dataDir, string exePath, out bool denied)
        {
            denied = false;
            List<FixOutcome> results = new List<FixOutcome>();
            List<KeyValuePair<string, string>> direct = new List<KeyValuePair<string, string>>(), elevated = new List<KeyValuePair<string, string>>();
            bool admin = Platform.IsAdmin;
            foreach (KeyValuePair<string, string> it in items)
                if (SettingFix.NeedsAdmin(it.Key) && !admin) elevated.Add(it); else direct.Add(it);

            if (direct.Count > 0) results.AddRange(ApplyHere(direct, dataDir));
            if (elevated.Count > 0)
            {
                List<string> ids = new List<string>();
                foreach (KeyValuePair<string, string> it in elevated) ids.Add(it.Key);
                List<FixOutcome> got = RunElevated("--apply-fix " + string.Join(",", ids.ToArray()), dataDir, exePath, out denied);
                foreach (KeyValuePair<string, string> it in elevated)
                {
                    FixOutcome found = got.Find(delegate(FixOutcome o) { return o.Id == it.Key; });
                    if (found == null)
                    {
                        found = new FixOutcome();
                        found.Id = it.Key; found.Ok = false;
                        found.Message = denied ? I18n.T("관리자 권한 승인이 취소됐습니다.") : I18n.T("결과를 받지 못했습니다.");
                    }
                    results.Add(found);
                }
            }
            return results;
        }

        /// <summary>지금 이 프로세스의 권한으로 조치하고 내역에 적습니다.</summary>
        public static List<FixOutcome> ApplyHere(IList<KeyValuePair<string, string>> items, string dataDir)
        {
            List<FixOutcome> results = new List<FixOutcome>();
            SystemSettings settings = new SystemSettings();
            FixHistory history = new FixHistory(dataDir);
            foreach (KeyValuePair<string, string> it in items)
            {
                FixOutcome o = new FixOutcome();
                o.Id = it.Key;
                try
                {
                    FixRecord r = SettingFix.Apply(it.Key, it.Value, settings);
                    if (r.Undo.Count > 0) history.Add(r);
                    o.Ok = true; o.Message = I18n.Show(r.Summary);
                }
                catch (UnauthorizedAccessException) { o.Ok = false; o.Message = I18n.T("권한이 없습니다(관리자 권한 필요)."); }
                catch (System.Security.SecurityException) { o.Ok = false; o.Message = I18n.T("권한이 없습니다(관리자 권한 필요)."); }
                catch (Exception e) { o.Ok = false; o.Message = e.Message; }
                results.Add(o);
            }
            return results;
        }

        /// <summary>기록 한 건을 되돌립니다. 관리자 권한이 필요하면 승인 창이 뜹니다.</summary>
        public static FixOutcome Undo(FixRecord record, string dataDir, string exePath, out bool denied)
        {
            denied = false;
            if (!SettingFix.NeedsAdmin(record.Id) || Platform.IsAdmin) return UndoHere(record.Key, dataDir);
            List<FixOutcome> got = RunElevated("--undo-fix " + record.Key, dataDir, exePath, out denied);
            if (got.Count > 0) return got[0];
            FixOutcome o = new FixOutcome();
            o.Id = record.Id; o.Ok = false; o.Message = denied ? I18n.T("관리자 권한 승인이 취소됐습니다.") : I18n.T("결과를 받지 못했습니다.");
            return o;
        }

        public static FixOutcome UndoHere(string key, string dataDir)
        {
            FixOutcome o = new FixOutcome();
            FixHistory history = new FixHistory(dataDir);
            FixRecord r = history.Find(key);
            o.Id = r == null ? key : r.Id;
            if (r == null) { o.Ok = false; o.Message = I18n.T("조치 내역에서 찾지 못했습니다."); return o; }
            if (r.Undone) { o.Ok = false; o.Message = I18n.T("이미 되돌린 조치입니다."); return o; }
            try
            {
                SettingFix.Undo(r, new SystemSettings());
                history.MarkUndone(key);
                o.Ok = true; o.Message = I18n.T("되돌렸습니다.");
            }
            catch (UnauthorizedAccessException) { o.Ok = false; o.Message = I18n.T("권한이 없습니다(관리자 권한 필요)."); }
            catch (System.Security.SecurityException) { o.Ok = false; o.Message = I18n.T("권한이 없습니다(관리자 권한 필요)."); }
            catch (Exception e) { o.Ok = false; o.Message = e.Message; }
            return o;
        }

        // ----- 관리자 권한으로 띄운 쪽과 결과 주고받기 -----

        public static void WriteResults(string file, IList<FixOutcome> results)
        {
            StringBuilder sb = new StringBuilder();
            foreach (FixOutcome o in results)
                sb.Append(o.Id).Append('\t').Append(o.Ok ? "ok" : "fail").Append('\t').Append((o.Message ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ')).Append("\r\n");
            File.WriteAllText(file, sb.ToString(), new UTF8Encoding(false));
        }

        public static List<FixOutcome> ReadResults(string file)
        {
            List<FixOutcome> list = new List<FixOutcome>();
            if (!File.Exists(file)) return list;
            foreach (string line in File.ReadAllLines(file, Encoding.UTF8))
            {
                string[] p = line.Split('\t');
                if (p.Length < 2) continue;
                FixOutcome o = new FixOutcome();
                o.Id = p[0]; o.Ok = p[1] == "ok"; o.Message = p.Length > 2 ? p[2] : "";
                list.Add(o);
            }
            return list;
        }

        static List<FixOutcome> RunElevated(string command, string dataDir, string exePath, out bool denied)
        {
            denied = false;
            Directory.CreateDirectory(dataDir);
            string resultFile = Path.Combine(dataDir, "fix-result-" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exePath, command + " --data \"" + dataDir.TrimEnd('\\') + "\" --fix-result \"" + resultFile + "\"");
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (!p.WaitForExit(120000)) { try { p.Kill(); } catch { } }
                }
                return ReadResults(resultFile);
            }
            catch (Win32Exception) { denied = true; return new List<FixOutcome>(); }
            finally { try { if (File.Exists(resultFile)) File.Delete(resultFile); } catch { } }
        }
    }
}
