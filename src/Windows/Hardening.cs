// PC 설정(취약점) 점검: 이 PC의 실제 설정값을 읽어 Core의 판단 로직에 넘깁니다. 모두 읽기 전용입니다.
// 값을 읽지 못한 항목은 "확인 불가"로 남깁니다. 읽지 못한 것을 양호로 표시하지 않습니다.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Win32;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public static class Hardening
    {
        static int? Dword(RegistryHive hive, string key, string value)
        {
            try
            {
                using (RegistryKey root = RegistryKey.OpenBaseKey(hive, hive == RegistryHive.LocalMachine ? RegistryView.Registry64 : RegistryView.Default))
                using (RegistryKey k = root.OpenSubKey(key))
                {
                    if (k == null) return null;
                    object v = k.GetValue(value);
                    if (v is int) return (int)v;
                    int parsed;
                    if (v is string && int.TryParse((string)v, out parsed)) return parsed;
                    return null;
                }
            }
            catch { return null; }
        }

        static string Str(RegistryHive hive, string key, string value)
        {
            try
            {
                using (RegistryKey root = RegistryKey.OpenBaseKey(hive, hive == RegistryHive.LocalMachine ? RegistryView.Registry64 : RegistryView.Default))
                using (RegistryKey k = root.OpenSubKey(key))
                {
                    if (k == null) return null;
                    object v = k.GetValue(value);
                    return v == null ? null : v.ToString();
                }
            }
            catch { return null; }
        }

        static bool KeyExists(RegistryHive hive, string key)
        {
            try
            {
                using (RegistryKey root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
                using (RegistryKey k = root.OpenSubKey(key))
                    return k != null;
            }
            catch { return false; }
        }

        /// <summary>보안 센터에 등록된 백신 목록. 조회에 실패하면 error에 이유를 적습니다.</summary>
        public static List<AvProductInfo> AvProductList(out string error)
        {
            return SecurityCenter("AntiVirusProduct", out error);
        }

        static List<AvProductInfo> SecurityCenter(string cls, out string error)
        {
            error = null;
            List<AvProductInfo> list = new List<AvProductInfo>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM " + cls))
                using (ManagementObjectCollection found = s.Get())
                {
                    foreach (ManagementBaseObject o in found)
                    {
                        AvProductInfo p = new AvProductInfo();
                        p.Name = Convert.ToString(o["displayName"]);
                        try { p.State = Convert.ToUInt32(o["productState"]); } catch { }
                        p.RealTimeOn = ((p.State >> 12) & 0xF) == 1;
                        p.UpToDate = ((p.State >> 4) & 0xF) == 0;
                        list.Add(p);
                    }
                }
            }
            catch (Exception e) { error = e.GetType().Name; }
            return list;
        }

        /// <summary>도메인에 가입된(회사가 관리하는) PC인지. 확인하지 못하면 false.</summary>
        public static bool IsDomainJoined()
        {
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT PartOfDomain FROM Win32_ComputerSystem"))
                using (ManagementObjectCollection found = s.Get())
                    foreach (ManagementBaseObject o in found) return Convert.ToBoolean(o["PartOfDomain"]);
            }
            catch { }
            return false;
        }

        static DateTime? LatestHotfix()
        {
            DateTime? latest = null;
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT InstalledOn FROM Win32_QuickFixEngineering"))
                using (ManagementObjectCollection found = s.Get())
                {
                    foreach (ManagementBaseObject o in found)
                    {
                        DateTime? d = ParseHotfixDate(Convert.ToString(o["InstalledOn"]));
                        if (d.HasValue && (!latest.HasValue || d.Value > latest.Value)) latest = d;
                    }
                }
            }
            catch { }
            return latest;
        }

        /// <summary>업데이트 설치 날짜 문자열 해석. Windows는 "M/d/yyyy", "yyyyMMdd", 16진수 시각 값 세 가지로 적습니다.</summary>
        public static DateTime? ParseHotfixDate(string raw)
        {
            string s = (raw ?? "").Trim();
            if (s.Length == 0) return null;
            DateTime d;
            string[] formats = { "M/d/yyyy", "MM/dd/yyyy", "yyyyMMdd", "yyyy-MM-dd", "M/d/yyyy h:mm:ss tt" };
            if (DateTime.TryParseExact(s, formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out d)) return d;
            long ft;
            if (s.Length == 16 && long.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ft))
            {
                try { return DateTime.FromFileTime(ft); } catch { }
            }
            if (DateTime.TryParse(s, CultureInfo.CurrentCulture, DateTimeStyles.None, out d)) return d;
            return null;
        }

        static void LocalAccounts(out bool? guestEnabled, out List<string> noPassword, out string error)
        {
            guestEnabled = null;
            noPassword = new List<string>();
            error = null;
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name, SID, Disabled, PasswordRequired FROM Win32_UserAccount WHERE LocalAccount=True"))
                using (ManagementObjectCollection found = s.Get())
                {
                    guestEnabled = false;
                    foreach (ManagementBaseObject o in found)
                    {
                        string sid = Convert.ToString(o["SID"]);
                        bool disabled = Convert.ToBoolean(o["Disabled"]);
                        if (disabled) continue;
                        if (sid.EndsWith("-501", StringComparison.Ordinal)) { guestEnabled = true; continue; }
                        if (!Convert.ToBoolean(o["PasswordRequired"])) noPassword.Add(Convert.ToString(o["Name"]));
                    }
                }
            }
            catch (Exception e) { error = e.GetType().Name; }
        }

        /// <summary>시스템 드라이브의 BitLocker 상태값(셸 속성). 관리자 권한 없이 읽을 수 있습니다. 읽지 못하면 null.</summary>
        static int? BitLockerState(out string error)
        {
            error = null;
            object shell = null, ns = null, self = null;
            try
            {
                string drive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.System)).TrimEnd('\\');
                shell = Com.Create("Shell.Application");
                ns = Com.Call(shell, "NameSpace", drive);
                if (ns == null) { error = I18n.T("드라이브 열기 실패"); return null; }
                self = Com.Get(ns, "Self");
                object v = Com.Call(self, "ExtendedProperty", "System.Volume.BitLockerProtection");
                if (v == null) { error = I18n.T("속성 없음"); return null; }
                return Convert.ToInt32(v);
            }
            catch (Exception e) { error = e.GetType().Name; return null; }
            finally { Com.Release(self); Com.Release(ns); Com.Release(shell); }
        }

        static List<int> ListeningPorts(out string error)
        {
            error = null;
            try
            {
                List<int> ports = new List<int>();
                foreach (IPEndPoint ep in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners())
                    if (!IPAddress.IsLoopback(ep.Address) && !ports.Contains(ep.Port)) ports.Add(ep.Port);
                ports.Sort();
                return ports;
            }
            catch (Exception e) { error = e.GetType().Name; return null; }
        }

        public static string HostsPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts"); }
        }

        /// <summary>모든 항목을 점검합니다. installedNames는 설치된 프로그램 이름 목록(없으면 null).</summary>
        public static List<HardeningItem> Run(IList<string> installedNames) { return Run(installedNames, null); }

        /// <summary>PC 설정 점검과 이벤트 기록 점검을 함께 실행합니다. rules는 PowerShell 기록에 적용할 명령줄 규칙(없으면 null).</summary>
        /// <summary>
        /// 공유 폴더 안에 개인정보가 든 문서가 있는지 봅니다. 공유마다 문서 300개, 모두 합쳐 8초까지만 읽습니다(전체 점검이 늘어지지 않게).
        /// </summary>
        static HardeningItem SharedPii(IList<ShareInfo> shares)
        {
            DateTime until = DateTime.UtcNow.AddSeconds(8);
            List<string> found = new List<string>();
            int files = 0, hits = 0;
            bool cut = false;
            foreach (ShareInfo share in shares)
            {
                if (string.IsNullOrEmpty(share.Path) || !System.IO.Directory.Exists(share.Path)) continue;
                int budget = 300;
                List<string> roots = new List<string>();
                roots.Add(share.Path);
                SecurityCheck.Engine.PiiScanResult r = new SecurityCheck.Engine.PiiScanner().Run(roots, null,
                    delegate { return DateTime.UtcNow > until || budget <= 0; }, delegate(string f, int scanned, int n) { budget--; });
                files += r.Scanned;
                if (r.Cancelled) cut = true;
                foreach (SecurityCheck.Engine.PiiFile f in r.Files)
                {
                    if (f.Found.Sensitive == 0) continue;
                    hits++;
                    if (found.Count < 3) found.Add(share.Name + "\\" + System.IO.Path.GetFileName(f.Path) + " (" + f.Found.Describe() + ")");
                }
            }
            HardeningItem h = new HardeningItem();
            h.Id = "pii-share"; h.Area = I18n.T("네트워크"); h.Title = I18n.T("공유 폴더 안의 개인정보");
            h.OpenCommand = "fsmgmt.msc"; h.Weight = 6;
            string scope = I18n.T("확인한 문서 ") + files + I18n.T("개") + (cut ? I18n.T(" (일부만 확인)") : "");
            if (hits == 0) { h.Status = cut ? CheckStatus.Info : CheckStatus.Good; h.Detail = I18n.T("공유 폴더에서 신분·금융 번호가 든 문서를 찾지 못함 — ") + scope; return h; }
            h.Status = CheckStatus.Caution;
            h.Detail = I18n.T("신분·금융 번호가 든 문서 ") + hits + I18n.T("개: ") + string.Join(", ", found.ToArray()) + (hits > found.Count ? I18n.T(" 외") : "") + " — " + scope;
            h.Advice = I18n.T("같은 네트워크의 다른 PC가 이 문서를 열 수 있습니다. 문서를 공유 폴더 밖으로 옮기거나 공유를 해제하세요. '개인정보' 화면에서 폴더를 골라 자세히 검사할 수 있습니다.");
            return h;
        }

        public static List<HardeningItem> Run(IList<string> installedNames, IList<DetectRule> rules)
        {
            List<HardeningItem> items = new List<HardeningItem>();
            if (!Platform.IsWindows) return items;
            const RegistryHive LM = RegistryHive.LocalMachine, CU = RegistryHive.CurrentUser;
            DateTime today = DateTime.Now;

            // 악성코드 방어
            string avError;
            List<AvProductInfo> avs = AvProductList(out avError);
            items.Add(HardeningRules.Antivirus(avs, avError));
            items.Add(HardeningRules.SmartScreen(
                Str(LM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled"),
                Dword(LM, @"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen")));
            items.Add(HardeningRules.PowerShellPolicy(
                Str(LM, @"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy"),
                Str(CU, @"Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy")));

            // 업데이트
            bool noAuto = Dword(LM, @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate") == 1;
            bool reboot = KeyExists(LM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            items.Add(HardeningRules.Updates(LatestHotfix(), today, noAuto, reboot));
            int build = 0;
            int.TryParse(Str(LM, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber") ?? "", out build);
            items.Add(HardeningRules.OsSupport(build, today));
            items.Add(HardeningRules.EndOfLifePrograms(installedNames));

            // 계정
            items.Add(HardeningRules.Uac(
                Dword(LM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"),
                Dword(LM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin")));
            bool? guest; List<string> noPw; string acctError;
            LocalAccounts(out guest, out noPw, out acctError);
            items.Add(HardeningRules.Accounts(guest, noPw, acctError));
            items.Add(HardeningRules.WDigest(Dword(LM, @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")));
            items.Add(HardeningRules.LsaProtection(Dword(LM, @"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")));

            // 네트워크
            const string fw = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";
            string fwError;
            bool otherFw = false;
            foreach (AvProductInfo p in SecurityCenter("FirewallProduct", out fwError)) if (p.RealTimeOn) otherFw = true;
            items.Add(HardeningRules.Firewall(Dword(LM, fw + "DomainProfile", "EnableFirewall"), Dword(LM, fw + "StandardProfile", "EnableFirewall"), Dword(LM, fw + "PublicProfile", "EnableFirewall"), otherFw));
            items.Add(HardeningRules.Smb1(
                Dword(LM, @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"),
                Dword(LM, @"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")));
            items.Add(HardeningRules.RemoteDesktop(
                Dword(LM, @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"),
                Dword(LM, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication")));
            items.Add(HardeningRules.RemoteAssistance(Dword(LM, @"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp")));
            List<ShareInfo> shareList = null;
            try { shareList = SystemSettings.ListShares(); items.Add(HardeningRules.Shares(shareList, null)); }
            catch (Exception e) { items.Add(HardeningRules.Shares(null, e.GetType().Name)); }
            try { if (shareList != null && shareList.Count > 0) items.Add(SharedPii(shareList)); }
            catch (Exception) { }
            string portError;
            items.Add(HardeningRules.ListeningPorts(ListeningPorts(out portError), portError));
            try { items.Add(HardeningRules.Hosts(HostsAnalyzer.Analyze(File.ReadAllText(HostsPath)), null)); }
            catch (FileNotFoundException) { items.Add(HardeningRules.Hosts(new List<HostsEntry>(), null)); }
            catch (Exception e) { items.Add(HardeningRules.Hosts(null, e.GetType().Name)); }
            const string inet = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            items.Add(HardeningRules.Proxy(Dword(CU, inet, "ProxyEnable"), Str(CU, inet, "ProxyServer"), Str(CU, inet, "AutoConfigURL")));

            // 장치
            int? autorun = Dword(LM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun");
            if (!autorun.HasValue) autorun = Dword(CU, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun");
            items.Add(HardeningRules.Autoplay(autorun, Dword(CU, @"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers", "DisableAutoplay")));
            items.Add(HardeningRules.SecureBoot(Dword(LM, @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")));
            string blError;
            int? bl = BitLockerState(out blError);
            items.Add(HardeningRules.BitLocker(bl, blError));

            // 이벤트 기록(과거에 일어난 일의 흔적). 하나를 못 읽어도 나머지 항목은 그대로 둡니다.
            try
            {
                Func<string, int> score = null;
                if (rules != null)
                    score = delegate(string text)
                    {
                        int total = 0;
                        foreach (HeuristicHit hit in Heuristics.AnalyzeCommandLine(text, rules)) total += hit.Points;
                        return total;
                    };
                items.AddRange(EventLogs.Run(score, Scoring.CautionAt));
                items.AddRange(AvRules.Check(AvHealth.Read(), AvProducts.ActiveOther()));
            }
            catch { }
            return items;
        }

        /// <summary>사건 묶기에 쓸 신호: 이벤트 기록(시각 포함) + 지금 상태(백신 꺼짐, 원격 데스크톱 켜짐). 읽기만 합니다.</summary>
        public static List<Signal> IncidentSignals(IList<DetectRule> rules)
        {
            List<Signal> list = new List<Signal>();
            if (!Platform.IsWindows) return list;
            try
            {
                Func<string, int> score = null;
                if (rules != null)
                    score = delegate(string text)
                    {
                        int total = 0;
                        foreach (HeuristicHit hit in Heuristics.AnalyzeCommandLine(text, rules)) total += hit.Points;
                        return total;
                    };
                EventLogs.Run(score, Scoring.CautionAt);
                list.AddRange(EventLogs.LastSignals);
            }
            catch { }
            try
            {
                string error;
                List<AvProductInfo> av = AvProductList(out error);
                bool on = false;
                if (av != null) foreach (AvProductInfo p in av) if (p.RealTimeOn) on = true;
                if (error == null && !on)
                {
                    Signal s = new Signal(SignalKind.ProtectionOff, DateTime.Now, "av", I18n.T("실시간 보호가 켜진 백신 없음"));
                    s.State = true;
                    list.Add(s);
                }
            }
            catch { }
            try
            {
                int? deny = Dword(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
                if (deny.HasValue && deny.Value == 0)
                {
                    Signal s = new Signal(SignalKind.RemoteOpen, DateTime.Now, "rdp", I18n.T("원격 데스크톱 켜져 있음"));
                    s.State = true;
                    list.Add(s);
                }
            }
            catch { }
            return list;
        }

        /// <summary>항목의 관련 설정 화면을 엽니다. 예: "ms-settings:windowsupdate", "firewall.cpl", "control.exe /name …".</summary>
        public static void Open(string command)
        {
            if (string.IsNullOrEmpty(command)) return;
            string c = Environment.ExpandEnvironmentVariables(command);
            int sp = c.IndexOf(' ');
            System.Diagnostics.ProcessStartInfo psi = (sp > 0 && !c.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase))
                ? new System.Diagnostics.ProcessStartInfo(c.Substring(0, sp), c.Substring(sp + 1))
                : new System.Diagnostics.ProcessStartInfo(c);
            psi.UseShellExecute = true;
            System.Diagnostics.Process.Start(psi);
        }
    }
}
