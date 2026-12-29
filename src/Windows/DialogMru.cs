// 파일 선택 창의 최근 목록을 읽습니다(읽기만 함).
// Windows는 '열기/저장' 창에서 고른 파일과, 그 창을 쓴 프로그램·폴더를 사용자 레지스트리에 적어 둡니다:
//   HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\*   고른 파일(최근 20개)
//   HKCU\...\ComDlg32\LastVisitedPidlMRU                                                 프로그램 이름 + 마지막으로 본 폴더
// 끌어다 놓기로 올린 파일은 선택 창을 거치지 않으므로 여기에 없습니다.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SecurityCheck.Windows
{
    public static class DialogMru
    {
        const string Base = @"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32";

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern bool SHGetPathFromIDListW(IntPtr pidl, StringBuilder path);

        [DllImport("advapi32.dll")]
        static extern int RegQueryInfoKey(SafeRegistryHandle key, IntPtr cls, IntPtr clsLen, IntPtr reserved, IntPtr subKeys, IntPtr maxSubKey, IntPtr maxClass,
            IntPtr values, IntPtr maxValueName, IntPtr maxValue, IntPtr security, out long lastWrite);

        /// <summary>항목 식별자 목록(PIDL) 바이트를 파일 경로로 바꿉니다. 파일 시스템의 것이 아니면 null.</summary>
        static string PathOf(byte[] data, int offset)
        {
            if (data == null || data.Length - offset < 4) return null;
            int len = data.Length - offset;
            IntPtr mem = Marshal.AllocCoTaskMem(len + 4);
            try
            {
                Marshal.Copy(data, offset, mem, len);
                for (int i = 0; i < 4; i++) Marshal.WriteByte(mem, len + i, 0);
                StringBuilder sb = new StringBuilder(1024);
                return SHGetPathFromIDListW(mem, sb) && sb.Length > 0 ? sb.ToString() : null;
            }
            catch (Exception) { return null; }
            finally { Marshal.FreeCoTaskMem(mem); }
        }

        /// <summary>MRUListEx(최근 순서)에 따라 값 이름을 돌려줍니다.</summary>
        static List<string> Order(RegistryKey key)
        {
            List<string> names = new List<string>();
            byte[] order = key.GetValue("MRUListEx") as byte[];
            if (order != null)
                for (int i = 0; i + 4 <= order.Length; i += 4)
                {
                    int n = BitConverter.ToInt32(order, i);
                    if (n < 0) break;
                    names.Add(n.ToString());
                }
            return names;
        }

        /// <summary>선택 창에서 고른 파일, 최근 것부터 max개.</summary>
        public static List<string> RecentFiles(int max)
        {
            List<string> list = new List<string>();
            if (!Platform.IsWindows) return list;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(Base + @"\OpenSavePidlMRU\*"))
                {
                    if (key == null) return list;
                    foreach (string name in Order(key))
                    {
                        if (list.Count >= max) break;
                        string path = PathOf(key.GetValue(name) as byte[], 0);
                        if (path != null) list.Add(path);
                    }
                }
            }
            catch (Exception) { }
            return list;
        }

        /// <summary>최근 목록이 마지막으로 쓰인 시각(같은 파일을 다시 골라도 바뀝니다). 못 읽으면 0.</summary>
        public static long Stamp()
        {
            if (!Platform.IsWindows) return 0;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(Base + @"\OpenSavePidlMRU\*"))
                {
                    long t;
                    if (key == null) return 0;
                    return RegQueryInfoKey(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out t) == 0 ? t : 0;
                }
            }
            catch (Exception) { return 0; }
        }

        /// <summary>선택 창을 쓴 프로그램과 그 프로그램이 마지막으로 본 폴더, 최근 것부터.</summary>
        public static List<KeyValuePair<string, string>> LastVisited(int max)
        {
            List<KeyValuePair<string, string>> list = new List<KeyValuePair<string, string>>();
            if (!Platform.IsWindows) return list;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(Base + @"\LastVisitedPidlMRU"))
                {
                    if (key == null) return list;
                    foreach (string name in Order(key))
                    {
                        if (list.Count >= max) break;
                        byte[] data = key.GetValue(name) as byte[];
                        if (data == null) continue;
                        // 프로그램 이름(UTF-16, 0으로 끝남) 뒤에 폴더의 PIDL이 붙어 있습니다.
                        int end = -1;
                        for (int i = 0; i + 1 < data.Length; i += 2) if (data[i] == 0 && data[i + 1] == 0) { end = i; break; }
                        if (end <= 0) continue;
                        string exe = Encoding.Unicode.GetString(data, 0, end);
                        list.Add(new KeyValuePair<string, string>(exe, PathOf(data, end + 2) ?? ""));
                    }
                }
            }
            catch (Exception) { }
            return list;
        }
    }

    /// <summary>지금 앞에 나와 있는 창의 프로그램 이름을 읽습니다(읽기만 함. 다른 프로그램에 끼어들지 않습니다).</summary>
    public static class Foreground
    {
        [DllImport("user32.dll")]
        static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetWindowText(IntPtr window, StringBuilder text, int max);

        /// <summary>지금 앞에 있는 창의 제목(예: "받은편지함 - Gmail - Chrome"). 알 수 없으면 "".</summary>
        public static string Title()
        {
            if (!Platform.IsWindows) return "";
            try
            {
                IntPtr w = GetForegroundWindow();
                if (w == IntPtr.Zero) return "";
                StringBuilder sb = new StringBuilder(300);
                return GetWindowText(w, sb, sb.Capacity) > 0 ? sb.ToString() : "";
            }
            catch (Exception) { return ""; }
        }

        /// <summary>예: "chrome". 알 수 없으면 "".</summary>
        public static string ProcessName()
        {
            if (!Platform.IsWindows) return "";
            try
            {
                IntPtr w = GetForegroundWindow();
                if (w == IntPtr.Zero) return "";
                uint pid;
                GetWindowThreadProcessId(w, out pid);
                if (pid == 0) return "";
                using (System.Diagnostics.Process p = System.Diagnostics.Process.GetProcessById((int)pid)) return p.ProcessName ?? "";
            }
            catch (Exception) { return ""; }
        }
    }
}
