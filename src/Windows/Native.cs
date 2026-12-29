// Windows API 직접 호출 모음: 인터넷 표시(Zone.Identifier) 읽기, 프로세스 경로, 메모리·CPU 합계, 다운로드 폴더 위치.
// Windows가 아닌 환경에서는 호출하지 않도록 각 함수가 먼저 확인합니다.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public static class Native
    {

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref uint size);

        [StructLayout(LayoutKind.Sequential)]
        struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX status);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

        [DllImport("kernel32.dll")]
        static extern ulong GetTickCount64();

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);

        const uint GENERIC_READ = 0x80000000;
        const uint SHARE_ALL = 7;
        const uint OPEN_EXISTING = 3;
        const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        /// <summary>
        /// 파일에 붙은 인터넷 표시(Zone.Identifier)를 읽습니다. 표시가 없거나 읽을 수 없으면 false.
        /// 브라우저·메신저·메일 프로그램이 인터넷에서 받은 파일에 붙이는 표시입니다.
        /// </summary>
        public static bool ReadZone(string path, out int zone, out string source)
        {
            zone = -1;
            source = null;
            if (!Platform.IsWindows) return false;
            try
            {
                using (SafeFileHandle h = CreateFile(path + ":Zone.Identifier", GENERIC_READ, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero))
                {
                    if (h.IsInvalid) return false;
                    using (FileStream fs = new FileStream(h, FileAccess.Read))
                    {
                        byte[] buf = new byte[4096];
                        int n = 0, got;
                        while (n < buf.Length && (got = fs.Read(buf, n, buf.Length - n)) > 0) n += got;
                        string text = (n >= 2 && buf[0] == 0xFF && buf[1] == 0xFE)
                            ? Encoding.Unicode.GetString(buf, 2, n - 2)
                            : Encoding.UTF8.GetString(buf, 0, n);
                        return ZoneInfo.Parse(text, out zone, out source);
                    }
                }
            }
            catch { return false; }
        }

        /// <summary>자가 진단용: 파일에 인터넷 표시를 붙입니다(브라우저가 내려받은 파일에 하는 것과 같은 표시).</summary>
        public static bool WriteZoneForTest(string path, string content)
        {
            if (!Platform.IsWindows) return false;
            try
            {
                using (SafeFileHandle h = CreateFile(path + ":Zone.Identifier", 0x40000000, SHARE_ALL, IntPtr.Zero, 2, 0, IntPtr.Zero))
                {
                    if (h.IsInvalid) return false;
                    using (FileStream fs = new FileStream(h, FileAccess.Write))
                    {
                        byte[] b = Encoding.ASCII.GetBytes(content);
                        fs.Write(b, 0, b.Length);
                    }
                    return true;
                }
            }
            catch { return false; }
        }

        /// <summary>프로세스의 실행 파일 경로. 권한이 없어 알 수 없으면 null.</summary>
        public static string ProcessPath(int pid)
        {
            if (pid <= 4) return null;
            if (!Platform.IsWindows)
            {
                try { using (System.Diagnostics.Process p = System.Diagnostics.Process.GetProcessById(pid)) return p.MainModule.FileName; }
                catch { return null; }
            }
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (h == IntPtr.Zero) return null;
                StringBuilder sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, (int)size) : null;
            }
            catch { return null; }
            finally { if (h != IntPtr.Zero) CloseHandle(h); }
        }

        /// <summary>실제 메모리 전체와 사용 중인 양(바이트). 실패하면 false.</summary>
        public static bool Memory(out long total, out long used)
        {
            total = 0; used = 0;
            if (!Platform.IsWindows) return false;
            try
            {
                MEMORYSTATUSEX m = new MEMORYSTATUSEX();
                m.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
                if (!GlobalMemoryStatusEx(ref m)) return false;
                total = (long)m.ullTotalPhys;
                used = (long)(m.ullTotalPhys - m.ullAvailPhys);
                return true;
            }
            catch { return false; }
        }

        /// <summary>CPU 누적 시간(100나노초 단위). 두 번 재서 차이로 사용률을 계산합니다. busy = 전체 - 쉬는 시간.</summary>
        public static bool CpuTimes(out long busy, out long total)
        {
            busy = 0; total = 0;
            if (!Platform.IsWindows) return false;
            try
            {
                long idle, kernel, user;
                if (!GetSystemTimes(out idle, out kernel, out user)) return false;
                total = kernel + user;      // kernel에는 쉬는 시간이 포함돼 있습니다
                busy = total - idle;
                return true;
            }
            catch { return false; }
        }

        /// <summary>PC를 켠 뒤 지난 시간(시간 단위). 알 수 없으면 -1.</summary>
        public static double UptimeHours()
        {
            if (!Platform.IsWindows) return -1;
            try { return GetTickCount64() / 3600000.0; }
            catch { return -1; }
        }

        /// <summary>다운로드 폴더. 사용자가 위치를 옮겼어도 실제 위치를 돌려줍니다.</summary>
        public static string DownloadsFolder()
        {
            string fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            if (!Platform.IsWindows) return fallback;
            IntPtr p = IntPtr.Zero;
            try
            {
                int hr = SHGetKnownFolderPath(new Guid("374DE290-123F-4565-9164-39C4925E467B"), 0, IntPtr.Zero, out p);
                if (hr != 0 || p == IntPtr.Zero) return fallback;
                string s = Marshal.PtrToStringUni(p);
                return string.IsNullOrEmpty(s) ? fallback : s;
            }
            catch { return fallback; }
            finally { if (p != IntPtr.Zero) Marshal.FreeCoTaskMem(p); }
        }
    }
}
