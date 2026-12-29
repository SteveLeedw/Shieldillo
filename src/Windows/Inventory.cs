// 설치된 프로그램(레지스트리의 제거 정보)과 거기에 딸린 서비스·드라이버를 읽습니다. 읽기 전용입니다.
using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public static class Inventory
    {
        const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        const string ServicesKey = @"SYSTEM\CurrentControlSet\Services";

        public static List<InstalledProgram> ListPrograms(AppConfig cfg)
        {
            List<InstalledProgram> list = new List<InstalledProgram>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            ReadHive(RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM", list, seen);
            ReadHive(RegistryHive.LocalMachine, RegistryView.Registry32, I18n.T("HKLM(32비트)"), list, seen);
            ReadHive(RegistryHive.CurrentUser, RegistryView.Default, "HKCU", list, seen);

            List<ServiceEntry> services = ListServices();
            foreach (InstalledProgram p in list)
            {
                p.IsSecurityProgram = cfg.IsSecurityProgram(p.Name, p.Publisher);
                if (IsSpecificFolder(p.InstallLocation))
                    foreach (ServiceEntry s in services)
                        if (PathRules.IsUnder(s.ImagePath, p.InstallLocation)) p.Services.Add(s);
            }
            list.Sort(delegate(InstalledProgram a, InstalledProgram b) { return string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase); });
            return list;
        }

        static void ReadHive(RegistryHive hive, RegistryView view, string label, List<InstalledProgram> list, Dictionary<string, bool> seen)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view))
                using (RegistryKey root = baseKey.OpenSubKey(UninstallKey))
                {
                    if (root == null) return;
                    foreach (string sub in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey k = root.OpenSubKey(sub))
                            {
                                if (k == null) continue;
                                string name = Str(k, "DisplayName");
                                if (name.Length == 0) continue;
                                object sys = k.GetValue("SystemComponent");
                                if (sys is int && (int)sys == 1) continue;
                                if (Str(k, "ParentKeyName").Length > 0) continue;   // 업데이트 항목

                                InstalledProgram p = new InstalledProgram();
                                p.Name = name;
                                p.Publisher = Str(k, "Publisher");
                                p.Version = Str(k, "DisplayVersion");
                                p.UninstallString = Str(k, "UninstallString");
                                p.QuietUninstallString = Str(k, "QuietUninstallString");
                                p.InstallDate = RegistryDate.Format(Str(k, "InstallDate"));
                                p.RegistryKey = label + "\\" + sub;
                                p.InstallLocation = Str(k, "InstallLocation").Trim('"').TrimEnd('\\');
                                if (p.InstallLocation.Length == 0)
                                {
                                    p.InstallLocation = GuessLocation(Str(k, "DisplayIcon"), p.UninstallString);
                                    p.LocationGuessed = p.InstallLocation.Length > 0;
                                }
                                string id = p.Name + "|" + p.Version + "|" + p.InstallLocation;
                                if (seen.ContainsKey(id)) continue;
                                seen[id] = true;
                                list.Add(p);
                            }
                        }
                        catch { /* 읽을 수 없는 항목은 건너뜁니다 */ }
                    }
                }
            }
            catch { /* 이 레지스트리 보기를 열 수 없음 */ }
        }

        static string Str(RegistryKey k, string name)
        {
            object v = k.GetValue(name);
            return v == null ? "" : v.ToString().Trim();
        }

        /// <summary>설치 경로가 비어 있을 때 아이콘 경로나 제거 프로그램 경로의 폴더로 추정합니다.</summary>
        static string GuessLocation(string displayIcon, string uninstallString)
        {
            string icon = (displayIcon ?? "").Trim().Trim('"');
            int comma = icon.LastIndexOf(',');
            if (comma > 2) icon = icon.Substring(0, comma).Trim('"');
            string fromIcon = DirOf(icon);
            if (IsSpecificFolder(fromIcon)) return fromIcon;
            CommandSpec c = UninstallCommand.Parse(uninstallString);
            if (c != null)
            {
                string fromUn = DirOf(c.File);
                if (IsSpecificFolder(fromUn)) return fromUn;
            }
            return "";
        }

        static string DirOf(string file)
        {
            try
            {
                if (string.IsNullOrEmpty(file) || file.IndexOf('\\') < 0) return "";
                string d = Path.GetDirectoryName(file);
                return d == null ? "" : d.TrimEnd('\\');
            }
            catch { return ""; }
        }

        /// <summary>프로그램 하나의 폴더로 볼 만큼 구체적인 경로인지(드라이브 루트, Windows, Program Files 자체 등은 제외).</summary>
        public static bool IsSpecificFolder(string dir)
        {
            if (string.IsNullOrEmpty(dir) || dir.Length <= 3) return false;
            string[] broad = {
                Environment.GetEnvironmentVariable("WINDIR"),
                Environment.GetEnvironmentVariable("ProgramFiles"),
                Environment.GetEnvironmentVariable("ProgramFiles(x86)"),
                Environment.GetEnvironmentVariable("ProgramData"),
                Environment.GetEnvironmentVariable("USERPROFILE"),
                Environment.GetEnvironmentVariable("APPDATA"),
                Environment.GetEnvironmentVariable("LOCALAPPDATA"),
                Environment.GetEnvironmentVariable("CommonProgramFiles"),
                Environment.GetEnvironmentVariable("CommonProgramFiles(x86)")
            };
            foreach (string b in broad)
            {
                if (string.IsNullOrEmpty(b)) continue;
                if (string.Equals(b.TrimEnd('\\'), dir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return false;
            }
            string win = Environment.GetEnvironmentVariable("WINDIR");
            if (!string.IsNullOrEmpty(win) && PathRules.IsUnder(dir, win)) return false;
            return true;
        }

        public static List<ServiceEntry> ListServices()
        {
            List<ServiceEntry> list = new List<ServiceEntry>();
            try
            {
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey(ServicesKey))
                {
                    if (root == null) return list;
                    foreach (string sub in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey k = root.OpenSubKey(sub))
                            {
                                if (k == null) continue;
                                string image = Str(k, "ImagePath");
                                if (image.Length == 0) continue;
                                object t = k.GetValue("Type");
                                int type = t is int ? (int)t : 0;
                                ServiceEntry s = new ServiceEntry();
                                s.Name = sub;
                                s.DisplayName = Str(k, "DisplayName");
                                s.IsDriver = (type & 0x3) != 0;
                                s.ImagePath = NormalizeImagePath(image, Environment.GetEnvironmentVariable("WINDIR"));
                                list.Add(s);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return list;
        }

        /// <summary>서비스 ImagePath를 일반 파일 경로로 바꿉니다(\??\, \SystemRoot\, 따옴표, 인수 제거).</summary>
        public static string NormalizeImagePath(string image, string winDir)
        {
            string s = Environment.ExpandEnvironmentVariables((image ?? "").Trim());
            string win = (winDir ?? @"C:\Windows").TrimEnd('\\');
            if (s.StartsWith(@"\??\", StringComparison.Ordinal)) s = s.Substring(4);
            if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) s = win + s.Substring(11);
            else if (s.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || s.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase)) s = win + "\\" + s;
            CommandSpec c = UninstallCommand.Parse(s);
            return c == null ? s : c.File;
        }
    }
}
