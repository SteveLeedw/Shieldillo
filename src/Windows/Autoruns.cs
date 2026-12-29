// 자동 실행 지점 수집: 레지스트리 Run 키, 시작프로그램 폴더, 예약 작업, 자동 시작 서비스·드라이버, 시스템 설정(Winlogon 등).
// 악성코드는 PC를 다시 켜도 살아남으려고 이 자리들에 자신을 등록합니다. 수집은 읽기 전용입니다.
// 켜기·끄기는 작업 관리자의 "시작 앱"과 같은 방식(StartupApproved 값)으로 하므로 언제든 되돌릴 수 있습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.Windows
{
    /// <summary>COM 개체를 이름으로 호출하는 도우미(C# 5에서 참조 추가 없이 쓰기 위함).</summary>
    static class Com
    {
        public static object Create(string progId)
        {
            Type t = Type.GetTypeFromProgID(progId);
            if (t == null) throw new InvalidOperationException(progId + I18n.T(" 을(를) 쓸 수 없음"));
            return Activator.CreateInstance(t);
        }

        public static object Get(object o, string name, params object[] args)
        {
            return o.GetType().InvokeMember(name, BindingFlags.GetProperty, null, o, args);
        }

        public static object Call(object o, string name, params object[] args)
        {
            return o.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, o, args);
        }

        public static void Release(object o)
        {
            try { if (o != null && Marshal.IsComObject(o)) Marshal.ReleaseComObject(o); } catch { }
        }
    }

    public class ShortcutInfo
    {
        public string Target = "";
        public string Arguments = "";
    }

    public static class Shortcuts
    {
        /// <summary>바로 가기(.lnk)가 가리키는 파일과 인수. 읽지 못하면 null.</summary>
        public static ShortcutInfo Resolve(string lnkPath)
        {
            if (!Platform.IsWindows) return null;
            object shell = null, link = null;
            try
            {
                shell = Com.Create("WScript.Shell");
                link = Com.Call(shell, "CreateShortcut", lnkPath);
                ShortcutInfo s = new ShortcutInfo();
                s.Target = Convert.ToString(Com.Get(link, "TargetPath")) ?? "";
                s.Arguments = Convert.ToString(Com.Get(link, "Arguments")) ?? "";
                return s;
            }
            catch { return null; }
            finally { Com.Release(link); Com.Release(shell); }
        }
    }

    public static class Autoruns
    {
        const string RunBase = @"Software\Microsoft\Windows\CurrentVersion";
        const string ApprovedBase = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
        const string WinNt = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

        static List<string> SearchDirs()
        {
            List<string> dirs = new List<string>();
            string win = Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows";
            dirs.Add(Path.Combine(win, "System32"));
            dirs.Add(win);
            dirs.Add(Path.Combine(win, @"System32\WindowsPowerShell\v1.0"));
            dirs.Add(Path.Combine(win, "SysWOW64"));
            foreach (string p in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';'))
                if (p.Trim().Length > 2) dirs.Add(p.Trim());
            return dirs;
        }

        /// <summary>
        /// 모든 자동 실행 항목을 모아 판정까지 마칩니다.
        /// errors에는 읽지 못한 영역을 적습니다(읽지 못한 것을 "없음"으로 보이지 않게 하기 위함).
        /// </summary>
        public static List<AutorunEntry> Collect(Scanner scanner, AppConfig cfg, Action<string> progress, Func<bool> cancelled, List<string> errors)
        {
            List<AutorunEntry> list = new List<AutorunEntry>();
            if (!Platform.IsWindows) { errors.Add(I18n.T("Windows에서만 자동 실행 항목을 읽을 수 있습니다.")); return list; }
            List<string> dirs = SearchDirs();

            Say(progress, I18n.T("레지스트리 Run 키 읽는 중"));
            Guard(errors, I18n.T("레지스트리 Run 키"), delegate { ReadRunKeys(list); });
            Say(progress, I18n.T("시작프로그램 폴더 읽는 중"));
            Guard(errors, I18n.T("시작프로그램 폴더"), delegate { ReadStartupFolders(list); });
            Say(progress, I18n.T("예약 작업 읽는 중"));
            Guard(errors, I18n.T("예약 작업"), delegate { ReadTasks(list, errors); });
            Say(progress, I18n.T("서비스·드라이버 읽는 중"));
            Guard(errors, I18n.T("서비스·드라이버"), delegate { ReadServices(list); });
            Say(progress, I18n.T("시스템 설정 읽는 중"));
            Guard(errors, I18n.T("시스템 설정(Winlogon 등)"), delegate { ReadSystemHooks(list); });

            int n = 0;
            foreach (AutorunEntry e in list)
            {
                if (cancelled != null && cancelled()) break;
                if ((++n % 10) == 0) Say(progress, I18n.T("자동 실행 항목의 대상 파일 점검 중 (") + n + "/" + list.Count + ")");
                try { ResolveTarget(e, dirs, scanner); }
                catch (Exception ex) { e.Info = (e.Info.Length > 0 ? e.Info + " · " : "") + I18n.T("대상 확인 실패: ") + ex.GetType().Name; }
                AutorunRules.Evaluate(e, cfg.DetectRules);
            }
            return list;
        }

        static void Say(Action<string> progress, string text) { if (progress != null) progress(text); }

        static void Guard(List<string> errors, string area, Action body)
        {
            try { body(); }
            catch (Exception e) { errors.Add(area + I18n.T("을(를) 읽지 못함: ") + e.GetType().Name + " — " + e.Message); }
        }

        /// <summary>등록된 명령에서 실제로 실행되는 파일을 찾아 점검합니다.</summary>
        static void ResolveTarget(AutorunEntry e, List<string> dirs, Scanner scanner)
        {
            if (!string.IsNullOrEmpty(e.TargetPath))
            {
                // 수집 단계에서 이미 대상을 정한 항목(서비스 DLL 등)
                Check(e, e.TargetPath, scanner);
                return;
            }
            CommandSpec c = UninstallCommand.Parse(Environment.ExpandEnvironmentVariables(e.Command ?? ""));
            if (c == null) return;
            string exe = AutorunRules.ResolvePath(c.File, dirs, File.Exists);
            string target = exe;
            if (AutorunRules.IsHostProgram(exe))
            {
                string payload = AutorunRules.FindPayload(c.Arguments, File.Exists);
                if (payload != null) target = payload;
                else
                {
                    string n = PathRules.FileName(exe).ToLowerInvariant();
                    bool scriptHost = n.StartsWith("wscript") || n.StartsWith("cscript") || n.StartsWith("mshta") || n.StartsWith("powershell") || n.StartsWith("pwsh") || n.StartsWith("cmd");
                    if (scriptHost && (c.Arguments ?? "").Trim().Length > 0)
                        e.Hits.Add(new HeuristicHit(I18n.T("스크립트 실행기로 명령을 직접 실행(대상 파일을 특정할 수 없음)"), 10, null));
                }
            }
            Check(e, target, scanner);
        }

        static void Check(AutorunEntry e, string target, Scanner scanner)
        {
            e.TargetPath = target ?? "";
            if (e.TargetPath.Length == 0) return;
            if (!File.Exists(e.TargetPath)) { e.TargetMissing = true; return; }
            e.File = scanner.CheckSingle(e.TargetPath, false);
        }

        // ---------- 1. Run 키 ----------

        static void ReadRunKeys(List<AutorunEntry> list)
        {
            ReadRun(list, RegistryHive.CurrentUser, RegistryView.Default, RunBase + @"\Run", @"HKCU\…\Run", "HKCU", "Run");
            ReadRun(list, RegistryHive.CurrentUser, RegistryView.Default, RunBase + @"\RunOnce", @"HKCU\…\RunOnce", null, null);
            ReadRun(list, RegistryHive.LocalMachine, RegistryView.Registry64, RunBase + @"\Run", @"HKLM\…\Run", "HKLM", "Run");
            ReadRun(list, RegistryHive.LocalMachine, RegistryView.Registry64, RunBase + @"\RunOnce", @"HKLM\…\RunOnce", null, null);
            if (Environment.Is64BitOperatingSystem)
            {
                ReadRun(list, RegistryHive.LocalMachine, RegistryView.Registry32, RunBase + @"\Run", I18n.T(@"HKLM(32비트)\…\Run"), "HKLM", "Run32");
                ReadRun(list, RegistryHive.LocalMachine, RegistryView.Registry32, RunBase + @"\RunOnce", I18n.T(@"HKLM(32비트)\…\RunOnce"), null, null);
            }
            ReadRun(list, RegistryHive.CurrentUser, RegistryView.Default, RunBase + @"\Policies\Explorer\Run", @"HKCU\…\Policies\Explorer\Run", null, null);
            ReadRun(list, RegistryHive.LocalMachine, RegistryView.Registry64, RunBase + @"\Policies\Explorer\Run", @"HKLM\…\Policies\Explorer\Run", null, null);
        }

        static void ReadRun(List<AutorunEntry> list, RegistryHive hive, RegistryView view, string keyPath, string label, string toggleHive, string toggleKey)
        {
            using (RegistryKey root = RegistryKey.OpenBaseKey(hive, view))
            using (RegistryKey k = root.OpenSubKey(keyPath))
            {
                if (k == null) return;
                foreach (string name in k.GetValueNames())
                {
                    object v = k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    string cmd = v == null ? "" : v.ToString().Trim();
                    if (name.Length == 0 && cmd.Length == 0) continue;
                    AutorunEntry e = new AutorunEntry();
                    e.Kind = AutorunKind.RunKey;
                    e.Location = label;
                    e.Name = name.Length == 0 ? I18n.T("(기본값)") : name;
                    e.Command = cmd;
                    if (toggleHive != null && name.Length > 0)
                    {
                        e.CanToggle = true;
                        e.ToggleHive = toggleHive;
                        e.ToggleKey = toggleKey;
                        e.ToggleValue = name;
                        e.Enabled = !IsDisabled(toggleHive, toggleKey, name);
                    }
                    list.Add(e);
                }
            }
        }

        static RegistryKey OpenHive(string hive)
        {
            return hive == "HKLM"
                ? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                : RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
        }

        /// <summary>StartupApproved에 '사용 안 함'으로 적혀 있는지(값이 없으면 사용 중).</summary>
        public static bool IsDisabled(string hive, string key, string value)
        {
            try
            {
                using (RegistryKey root = OpenHive(hive))
                using (RegistryKey k = root.OpenSubKey(ApprovedBase + "\\" + key))
                {
                    if (k == null) return false;
                    return AutorunRules.IsDisabledValue(k.GetValue(value) as byte[]);
                }
            }
            catch { return false; }
        }

        /// <summary>
        /// 시작 항목을 켜거나 끕니다(작업 관리자의 "시작 앱"과 같은 값). 등록 자체는 지우지 않으므로 다시 켤 수 있습니다.
        /// 모든 사용자용 항목(HKLM)은 관리자 권한이 필요하며, 권한이 없으면 UnauthorizedAccessException이 납니다.
        /// </summary>
        public static void SetEnabled(AutorunEntry e, bool enabled)
        {
            if (!e.CanToggle) throw new InvalidOperationException(I18n.T("이 항목은 여기서 켜고 끌 수 없습니다."));
            try
            {
                using (RegistryKey root = OpenHive(e.ToggleHive))
                using (RegistryKey k = root.CreateSubKey(ApprovedBase + "\\" + e.ToggleKey))
                {
                    k.SetValue(e.ToggleValue, AutorunRules.MakeApprovedValue(enabled, DateTime.UtcNow), RegistryValueKind.Binary);
                }
            }
            catch (System.Security.SecurityException) { throw new UnauthorizedAccessException(I18n.T("관리자 권한이 필요합니다.")); }
            e.Enabled = enabled;
        }

        /// <summary>항목 정보 없이 하이브·키·값 이름만으로 켜거나 끕니다('조치·복구' 화면에서 기록만 가지고 되돌릴 때).</summary>
        public static void SetEnabled(string hive, string approvedKey, string valueName, bool enabled)
        {
            try
            {
                using (RegistryKey root = OpenHive(hive))
                using (RegistryKey k = root.CreateSubKey(ApprovedBase + "\\" + approvedKey))
                {
                    k.SetValue(valueName, AutorunRules.MakeApprovedValue(enabled, DateTime.UtcNow), RegistryValueKind.Binary);
                }
            }
            catch (System.Security.SecurityException) { throw new UnauthorizedAccessException(I18n.T("관리자 권한이 필요합니다.")); }
        }

        /// <summary>StartupApproved에 그 이름의 값이 있는지(시험용).</summary>
        public static bool HasApproval(string hive, string approvedKey, string valueName)
        {
            try
            {
                using (RegistryKey root = OpenHive(hive))
                using (RegistryKey k = root.OpenSubKey(ApprovedBase + "\\" + approvedKey))
                    return k != null && k.GetValue(valueName) != null;
            }
            catch { return false; }
        }

        /// <summary>StartupApproved에서 그 이름의 값을 지웁니다(시험이 만든 값을 치울 때만 씀).</summary>
        public static void RemoveApproval(string hive, string approvedKey, string valueName)
        {
            using (RegistryKey root = OpenHive(hive))
            using (RegistryKey k = root.OpenSubKey(ApprovedBase + "\\" + approvedKey, true))
                if (k != null) k.DeleteValue(valueName, false);
        }

        // ---------- 2. 시작프로그램 폴더 ----------

        static void ReadStartupFolders(List<AutorunEntry> list)
        {
            ReadStartupFolder(list, Environment.GetFolderPath(Environment.SpecialFolder.Startup), I18n.T("시작프로그램 폴더(내 계정)"), "HKCU");
            ReadStartupFolder(list, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), I18n.T("시작프로그램 폴더(모든 사용자)"), "HKLM");
        }

        static void ReadStartupFolder(List<AutorunEntry> list, string dir, string label, string toggleHive)
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
            foreach (string f in Directory.GetFiles(dir))
            {
                string name = Path.GetFileName(f);
                if (string.Equals(name, "desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                AutorunEntry e = new AutorunEntry();
                e.Kind = AutorunKind.StartupFolder;
                e.Location = label;
                e.Name = name;
                e.Command = "\"" + f + "\"";
                if (PathRules.Extension(f) == ".lnk")
                {
                    ShortcutInfo s = Shortcuts.Resolve(f);
                    if (s != null && s.Target.Length > 0) e.Command = "\"" + s.Target + "\"" + (s.Arguments.Length > 0 ? " " + s.Arguments : "");
                }
                e.CanToggle = true;
                e.ToggleHive = toggleHive;
                e.ToggleKey = "StartupFolder";
                e.ToggleValue = name;
                e.Enabled = !IsDisabled(toggleHive, "StartupFolder", name);
                list.Add(e);
            }
        }

        // ---------- 3. 예약 작업 ----------

        static void ReadTasks(List<AutorunEntry> list, List<string> errors)
        {
            int before = list.Count;
            try { ReadTasksCom(list); }
            catch (Exception e)
            {
                list.RemoveRange(before, list.Count - before);
                errors.Add(I18n.T("작업 스케줄러 서비스로 읽지 못해 작업 파일을 직접 읽음(") + e.GetType().Name + I18n.T("). 권한이 없는 작업은 빠질 수 있음"));
                ReadTasksFiles(list);
            }
        }

        static void ReadTasksCom(List<AutorunEntry> list)
        {
            object svc = Com.Create("Schedule.Service");
            try
            {
                Com.Call(svc, "Connect");
                object root = Com.Call(svc, "GetFolder", "\\");
                WalkTaskFolder(list, root, 0);
            }
            finally { Com.Release(svc); }
        }

        static void WalkTaskFolder(List<AutorunEntry> list, object folder, int depth)
        {
            try
            {
                object tasks = Com.Call(folder, "GetTasks", 1);   // 1 = 숨김 작업 포함
                int count = Convert.ToInt32(Com.Get(tasks, "Count"));
                for (int i = 1; i <= count; i++)
                {
                    object t = null;
                    try
                    {
                        t = Com.Get(tasks, "Item", i);
                        string path = Convert.ToString(Com.Get(t, "Path"));
                        bool enabled = Convert.ToBoolean(Com.Get(t, "Enabled"));
                        string xml = Convert.ToString(Com.Get(t, "Xml"));
                        AddTask(list, path, xml, enabled);
                    }
                    catch { /* 읽을 수 없는 작업은 건너뜁니다 */ }
                    finally { Com.Release(t); }
                }
                Com.Release(tasks);
                if (depth > 12) return;
                object subs = Com.Call(folder, "GetFolders", 0);
                int n = Convert.ToInt32(Com.Get(subs, "Count"));
                for (int i = 1; i <= n; i++)
                {
                    object sub = null;
                    try { sub = Com.Get(subs, "Item", i); WalkTaskFolder(list, sub, depth + 1); }
                    catch { }
                    finally { Com.Release(sub); }
                }
                Com.Release(subs);
            }
            finally { Com.Release(folder); }
        }

        static void ReadTasksFiles(List<AutorunEntry> list)
        {
            string root = Path.Combine(Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows", @"System32\Tasks");
            if (!Directory.Exists(root)) return;
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                try
                {
                    foreach (string f in Directory.GetFiles(dir))
                    {
                        try { AddTask(list, f.Substring(root.Length), File.ReadAllText(f), true); }
                        catch { }
                    }
                    foreach (string d in Directory.GetDirectories(dir)) stack.Push(d);
                }
                catch { }
            }
        }

        static void AddTask(List<AutorunEntry> list, string path, string xml, bool enabled)
        {
            TaskInfo info = AutorunRules.ParseTaskXml(xml);
            if (info == null) return;
            int slash = (path ?? "").LastIndexOf('\\');
            string folder = slash > 0 ? path.Substring(0, slash) : "\\";
            string name = slash >= 0 ? path.Substring(slash + 1) : path;
            foreach (TaskAction a in info.Actions)
            {
                AutorunEntry e = new AutorunEntry();
                e.Kind = AutorunKind.ScheduledTask;
                e.Location = I18n.T("작업 스케줄러 ") + folder;
                e.Name = name;
                string cmd = a.Command.IndexOf(' ') >= 0 && !a.Command.StartsWith("\"", StringComparison.Ordinal) ? "\"" + a.Command + "\"" : a.Command;
                e.Command = cmd + (a.Arguments.Length > 0 ? " " + a.Arguments : "");
                e.Author = info.Author;
                e.Enabled = enabled && info.Enabled;
                if (info.Triggers.Length > 0) e.Info = I18n.T("실행 시점: ") + info.Triggers;
                list.Add(e);
            }
        }

        // ---------- 4. 서비스·드라이버 ----------

        static void ReadServices(List<AutorunEntry> list)
        {
            string win = Environment.GetEnvironmentVariable("WINDIR");
            using (RegistryKey root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
            {
                if (root == null) return;
                foreach (string sub in root.GetSubKeyNames())
                {
                    try
                    {
                        using (RegistryKey k = root.OpenSubKey(sub))
                        {
                            if (k == null) continue;
                            object st = k.GetValue("Start");
                            int start = st is int ? (int)st : 3;
                            if (start > 2) continue;               // 수동(3)·사용 안 함(4)은 자동 실행이 아님
                            object ty = k.GetValue("Type");
                            int type = ty is int ? (int)ty : 0;
                            object img = k.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                            string image = img == null ? "" : img.ToString().Trim();
                            bool driver = (type & 0x3) != 0;
                            if (image.Length == 0)
                            {
                                if (!driver) continue;
                                image = @"System32\drivers\" + sub + ".sys";   // 경로가 없는 드라이버의 기본 위치
                            }
                            AutorunEntry e = new AutorunEntry();
                            e.Kind = driver ? AutorunKind.Driver : AutorunKind.Service;
                            e.Location = driver ? I18n.T("드라이버(부팅 시 로드)") : I18n.T("서비스(자동 시작)");
                            object dn = k.GetValue("DisplayName");
                            string display = dn == null ? "" : dn.ToString();
                            e.Name = sub + (display.Length > 0 && !display.StartsWith("@", StringComparison.Ordinal) && display != sub ? " (" + display + ")" : "");
                            e.Command = image;
                            string target = Inventory.NormalizeImagePath(image, win);
                            // svchost가 대신 실행하는 서비스는 실제 코드가 ServiceDll에 있습니다.
                            if (PathRules.FileName(target).ToLowerInvariant() == "svchost.exe")
                            {
                                using (RegistryKey p = k.OpenSubKey("Parameters"))
                                {
                                    object dll = p == null ? null : p.GetValue("ServiceDll");
                                    if (dll == null) dll = k.GetValue("ServiceDll");
                                    if (dll != null && dll.ToString().Trim().Length > 0)
                                    {
                                        target = Environment.ExpandEnvironmentVariables(dll.ToString().Trim());
                                        e.Command = image + "  →  " + target;
                                    }
                                }
                            }
                            e.TargetPath = target;
                            list.Add(e);
                        }
                    }
                    catch { }
                }
            }
        }

        // ---------- 5. 시스템 설정 ----------

        static readonly string[] AccessibilityTools = { "sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe", "atbroker.exe" };

        static void ReadSystemHooks(List<AutorunEntry> list)
        {
            foreach (RegistryView view in new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                if (view == RegistryView.Registry32 && !Environment.Is64BitOperatingSystem) continue;
                string tag = view == RegistryView.Registry32 ? I18n.T("(32비트)") : "";
                using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                {
                    if (view == RegistryView.Registry64)
                    {
                        using (RegistryKey k = root.OpenSubKey(WinNt + @"\Winlogon"))
                        {
                            if (k != null)
                            {
                                string shell = Convert.ToString(k.GetValue("Shell") ?? "").Trim();
                                if (shell.Length > 0 && !string.Equals(shell, "explorer.exe", StringComparison.OrdinalIgnoreCase))
                                    list.Add(Hook(@"HKLM\…\Winlogon", "Shell", shell, I18n.T("Windows 기본 셸(explorer.exe)이 다른 값으로 바뀜"), 60));
                                string userinit = Convert.ToString(k.GetValue("Userinit") ?? "").Trim().TrimEnd(',').Trim();
                                if (userinit.Length > 0 && !userinit.EndsWith(@"\system32\userinit.exe", StringComparison.OrdinalIgnoreCase) && !string.Equals(userinit, "userinit.exe", StringComparison.OrdinalIgnoreCase))
                                    list.Add(Hook(@"HKLM\…\Winlogon", "Userinit", userinit, I18n.T("로그온 초기화 프로그램(userinit.exe)에 다른 프로그램이 추가됨"), 60));
                            }
                        }
                    }
                    using (RegistryKey k = root.OpenSubKey(WinNt + @"\Windows"))
                    {
                        if (k != null)
                        {
                            string dlls = Convert.ToString(k.GetValue("AppInit_DLLs") ?? "").Trim();
                            object load = k.GetValue("LoadAppInit_DLLs");
                            if (dlls.Length > 0)
                                list.Add(Hook(@"HKLM" + tag + @"\…\Windows", "AppInit_DLLs", dlls,
                                    I18n.T("모든 프로그램에 끼워 넣는 DLL이 등록됨") + ((load is int && (int)load == 1) ? I18n.T("(사용 중)") : I18n.T("(현재 꺼져 있음)")), (load is int && (int)load == 1) ? 40 : 15));
                        }
                    }
                    using (RegistryKey k = root.OpenSubKey(WinNt + @"\Image File Execution Options"))
                    {
                        if (k != null)
                            foreach (string sub in k.GetSubKeyNames())
                            {
                                try
                                {
                                    using (RegistryKey s = k.OpenSubKey(sub))
                                    {
                                        string dbg = s == null ? "" : Convert.ToString(s.GetValue("Debugger") ?? "").Trim();
                                        if (dbg.Length == 0) continue;
                                        bool backdoor = Array.IndexOf(AccessibilityTools, sub.ToLowerInvariant()) >= 0;
                                        list.Add(Hook(@"HKLM" + tag + @"\…\Image File Execution Options\" + sub, "Debugger", dbg,
                                            backdoor ? I18n.T("로그온 화면의 접근성 도구를 다른 프로그램으로 바꿔치기(로그온 없이 실행되는 뒷문 수법)") : sub + I18n.T(" 실행을 가로채 다른 프로그램을 대신 실행"), backdoor ? 70 : 40));
                                    }
                                }
                                catch { }
                            }
                    }
                }
            }
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(WinNt + @"\Winlogon"))
            {
                if (k != null)
                {
                    string shell = Convert.ToString(k.GetValue("Shell") ?? "").Trim();
                    if (shell.Length > 0) list.Add(Hook(@"HKCU\…\Winlogon", "Shell", shell, I18n.T("내 계정의 Windows 셸이 따로 지정됨(기본은 값 없음)"), 60));
                }
            }
        }

        static AutorunEntry Hook(string location, string name, string command, string why, int points)
        {
            AutorunEntry e = new AutorunEntry();
            e.Kind = AutorunKind.SystemHook;
            e.Location = location;
            e.Name = name;
            e.Command = command;
            e.Hits.Add(new HeuristicHit(why, points, null));
            return e;
        }

        // ---------- 실시간 감시용: 가벼운 목록 ----------

        /// <summary>Run 키와 시작프로그램 폴더의 현재 항목(식별자 → 명령). 파일 점검 없이 목록만 읽습니다.</summary>
        public static Dictionary<string, string> QuickSnapshot()
        {
            Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (!Platform.IsWindows) return d;
            List<AutorunEntry> list = new List<AutorunEntry>();
            try { ReadRunKeys(list); } catch { }
            try { ReadStartupFolders(list); } catch { }
            foreach (AutorunEntry e in list) d[e.Location + " | " + e.Name] = e.Command ?? "";
            return d;
        }
    }
}
