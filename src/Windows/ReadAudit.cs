// 파일 읽기 감사: "어느 프로그램이 이 파일을 읽었는가"를 Windows가 보안 로그에 적게 하고, 그 기록을 읽습니다.
// Windows에 원래 있는 기능(개체 액세스 감사)을 켜는 것이고, 다른 프로그램에 끼어들거나 드라이버를 넣지 않습니다.
//   1) 감사 정책의 '파일 시스템' 항목을 '성공'으로 켭니다(auditpol이 하는 일과 같음).
//   2) 지켜볼 파일에 감사 항목(모든 사용자 · 읽기 · 성공)을 답니다. 파일 내용과 접근 권한은 바뀌지 않습니다.
//   3) 그 뒤 누가 그 파일을 읽으면 보안 로그에 4663번 기록이 남습니다(프로그램 경로 포함).
// 세 가지 모두 관리자 권한이 있어야 합니다. 끄면 단 항목을 지우고 정책을 원래대로 돌립니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public class ReadEvent
    {
        public DateTime When;
        public string Path = "", Process = "";
        public int Pid;
    }

    public static class ReadAudit
    {
        static readonly Guid FileSystem = new Guid("0CCE921D-69AE-11D9-BED3-505054503030");

        [StructLayout(LayoutKind.Sequential)]
        struct AUDIT_POLICY_INFORMATION
        {
            public Guid SubCategory;
            public uint Information;
            public Guid Category;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        static extern bool AuditQuerySystemPolicy([In] ref Guid subCategories, uint count, out IntPtr policy);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        static extern bool AuditSetSystemPolicy([In] ref AUDIT_POLICY_INFORMATION policy, uint count);

        [DllImport("advapi32.dll")]
        static extern void AuditFree(IntPtr buffer);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValue(string system, string name, out long luid);

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        struct TOKEN_PRIVILEGES
        {
            public int Count;
            public long Luid;
            public int Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, int length, IntPtr previous, IntPtr returned);

        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint QueryDosDevice(string device, StringBuilder target, int max);

        /// <summary>감사 설정을 다루는 권한(SeSecurityPrivilege)을 이 프로세스에서 켭니다. 관리자가 아니면 false.</summary>
        public static bool EnablePrivilege()
        {
            if (!Platform.IsWindows) return false;
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out token)) return false;       // ADJUST_PRIVILEGES | QUERY
            try
            {
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.Count = 1; tp.Attributes = 2;                                                           // SE_PRIVILEGE_ENABLED
                if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out tp.Luid)) return false;
                if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
                return Marshal.GetLastWin32Error() == 0;                                                  // 1300이면 그 권한이 없는 계정
            }
            finally { CloseHandle(token); }
        }

        /// <summary>감사 정책 '파일 시스템'의 지금 값: 1 성공, 2 실패, 3 둘 다, 0 없음. 못 읽으면 -1.</summary>
        public static int QueryPolicy()
        {
            if (!Platform.IsWindows) return -1;
            EnablePrivilege();
            Guid g = FileSystem;
            IntPtr p;
            if (!AuditQuerySystemPolicy(ref g, 1, out p) || p == IntPtr.Zero) return -1;
            try
            {
                AUDIT_POLICY_INFORMATION info = (AUDIT_POLICY_INFORMATION)Marshal.PtrToStructure(p, typeof(AUDIT_POLICY_INFORMATION));
                return (int)(info.Information & 3);
            }
            finally { AuditFree(p); }
        }

        public static bool SetPolicy(int value)
        {
            if (!Platform.IsWindows) return false;
            EnablePrivilege();
            AUDIT_POLICY_INFORMATION info = new AUDIT_POLICY_INFORMATION();
            info.SubCategory = FileSystem;
            info.Information = (value & 3) == 0 ? 4u : (uint)(value & 3);                                  // 4 = 감사 안 함
            return AuditSetSystemPolicy(ref info, 1);
        }

        static FileSystemAuditRule Rule()
        {
            return new FileSystemAuditRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.ReadData, AuditFlags.Success);
        }

        /// <summary>이 파일에 우리 감사 항목(모든 사용자 · 읽기 · 성공)이 달려 있는가.</summary>
        public static bool HasEntry(string path)
        {
            try
            {
                FileSecurity fs = new FileSecurity(path, AccessControlSections.Audit);
                SecurityIdentifier world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                foreach (FileSystemAuditRule r in fs.GetAuditRules(true, false, typeof(SecurityIdentifier)))
                    if (r.IdentityReference.Equals(world) && (r.AuditFlags & AuditFlags.Success) != 0 && (r.FileSystemRights & FileSystemRights.ReadData) != 0) return true;
            }
            catch (Exception) { }
            return false;
        }

        /// <summary>감사 항목을 답니다. 이미 있으면 그대로 두고 false. NTFS가 아니면(USB의 FAT 등) 달 수 없습니다.</summary>
        public static bool AddEntry(string path, out string error)
        {
            error = null;
            try
            {
                if (HasEntry(path)) return false;
                FileSecurity fs = new FileSecurity(path, AccessControlSections.Audit);
                fs.AddAuditRule(Rule());
                File.SetAccessControl(path, fs);
                return true;
            }
            catch (Exception e) { error = e.GetType().Name; return false; }
        }

        public static bool RemoveEntry(string path)
        {
            try
            {
                FileSecurity fs = new FileSecurity(path, AccessControlSections.Audit);
                fs.RemoveAuditRuleSpecific(Rule());
                File.SetAccessControl(path, fs);
                return true;
            }
            catch (Exception) { return false; }
        }

        static Dictionary<string, string> devices;

        /// <summary>"\Device\HarddiskVolume3\Users\…" 꼴을 "C:\Users\…"로 바꿉니다. 이미 드라이브 문자 꼴이면 그대로.</summary>
        public static string DosPath(string name)
        {
            if (string.IsNullOrEmpty(name) || !name.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase)) return name ?? "";
            if (devices == null)
            {
                Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (string drive in Environment.GetLogicalDrives())
                    {
                        string letter = drive.TrimEnd('\\');
                        StringBuilder sb = new StringBuilder(600);
                        if (QueryDosDevice(letter, sb, sb.Capacity) > 0) map[sb.ToString()] = letter;
                    }
                }
                catch (Exception) { }
                devices = map;
            }
            foreach (KeyValuePair<string, string> d in devices)
                if (name.StartsWith(d.Key + "\\", StringComparison.OrdinalIgnoreCase)) return d.Value + name.Substring(d.Key.Length);
            return name;
        }

        /// <summary>보안 로그에서 그 시각 뒤의 파일 읽기 기록(4663)을 오래된 것부터 돌려줍니다. 관리자 권한이 없으면 denied가 true.</summary>
        public static List<ReadEvent> EventsSince(DateTime sinceLocal, out bool denied)
        {
            List<ReadEvent> list = new List<ReadEvent>();
            denied = false;
            if (!Platform.IsWindows) return list;
            long ms = (long)Math.Max(5000, (DateTime.Now - sinceLocal).TotalMilliseconds + 2000);
            EventBatch batch = EventLogs.Query("Security", "(EventID=4663)", ms, 4000);
            if (batch.Denied) { denied = true; return list; }
            foreach (EventLite e in batch.Events)
            {
                if (e.When <= sinceLocal) continue;
                if (!string.Equals(e.Get("ObjectType"), "File", StringComparison.OrdinalIgnoreCase)) continue;
                int mask = 0;
                string raw = e.Get("AccessMask");
                try { mask = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? Convert.ToInt32(raw.Substring(2), 16) : int.Parse(raw); } catch (Exception) { }
                if ((mask & 1) == 0) continue;                                                             // 읽기(ReadData)만
                ReadEvent r = new ReadEvent();
                r.When = e.When; r.Path = DosPath(e.Get("ObjectName")); r.Process = e.Get("ProcessName");
                string pid = e.Get("ProcessId");
                try { r.Pid = pid.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? Convert.ToInt32(pid.Substring(2), 16) : int.Parse(pid); } catch (Exception) { }
                list.Add(r);
            }
            list.Reverse();
            return list;
        }
    }

    /// <summary>감사를 켜고 끈 내역을 데이터 폴더에 적어 두고(무엇을 바꿨는지), 끌 때 그대로 되돌립니다.</summary>
    public static class ReadAuditSetup
    {
        static string StateFile(string dataDir) { return Path.Combine(dataDir, "read-audit.tsv"); }

        public static bool IsEnabled(string dataDir)
        {
            try { return dataDir != null && File.Exists(StateFile(dataDir)); } catch (Exception) { return false; }
        }

        static void Load(string dataDir, out int prior, out List<string> files)
        {
            prior = -1; files = new List<string>();
            try
            {
                foreach (string line in File.ReadAllLines(StateFile(dataDir), Encoding.UTF8))
                {
                    string[] f = line.Split('\t');
                    if (f.Length < 2) continue;
                    if (f[0] == "policy") int.TryParse(f[1], out prior);
                    else if (f[0] == "file") files.Add(f[1]);
                }
            }
            catch (Exception) { }
        }

        static void Save(string dataDir, int prior, List<string> files)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("policy\t").Append(prior).Append("\r\n");
            foreach (string f in files) sb.Append("file\t").Append(f).Append("\r\n");
            File.WriteAllText(StateFile(dataDir), sb.ToString(), new UTF8Encoding(false));
        }

        /// <summary>감사를 켭니다: 정책을 켜고(원래 값을 적어 둠) 파일들에 감사 항목을 답니다. 달아 준 파일 수를 돌려줍니다. 실패하면 -1과 까닭.</summary>
        public static int Enable(string dataDir, IList<string> files, out string error)
        {
            error = null;
            if (!Platform.IsAdmin) { error = I18n.T("관리자 권한이 필요합니다."); return -1; }
            int prior; List<string> mine;
            if (IsEnabled(dataDir)) Load(dataDir, out prior, out mine);
            else
            {
                prior = ReadAudit.QueryPolicy();
                mine = new List<string>();
                if (prior < 0) { error = I18n.T("감사 정책을 읽지 못했습니다."); return -1; }
            }
            if (!ReadAudit.SetPolicy(prior | 1)) { error = I18n.T("감사 정책을 켜지 못했습니다."); return -1; }
            Save(dataDir, prior, mine);
            return Sync(dataDir, files);
        }

        /// <summary>아직 감사 항목이 없는 파일에 답니다(새로 알게 된 개인정보 파일). 달아 준 수.</summary>
        public static int Sync(string dataDir, IList<string> files)
        {
            if (!Platform.IsAdmin || !IsEnabled(dataDir)) return 0;
            int prior; List<string> mine;
            Load(dataDir, out prior, out mine);
            Dictionary<string, bool> have = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (string f in mine) have[f] = true;
            int added = 0;
            foreach (string path in files)
            {
                string err;
                bool exists;
                try { exists = File.Exists(path); } catch (Exception) { exists = false; }
                if (!exists) continue;
                // 문서 프로그램이 저장하면서 파일을 새로 만들면 달아 둔 항목이 사라지므로, 적어 둔 파일도 다시 확인합니다.
                if (ReadAudit.AddEntry(path, out err)) { added++; if (!have.ContainsKey(path)) { have[path] = true; mine.Add(path); } }
            }
            if (added > 0) Save(dataDir, prior, mine);
            return added;
        }

        /// <summary>감사를 끕니다: 달았던 감사 항목을 지우고, 정책을 켜기 전 값으로 되돌립니다. 지운 파일 수.</summary>
        public static int Disable(string dataDir, out string error)
        {
            error = null;
            if (!IsEnabled(dataDir)) return 0;
            if (!Platform.IsAdmin) { error = I18n.T("관리자 권한이 필요합니다."); return -1; }
            int prior; List<string> mine;
            Load(dataDir, out prior, out mine);
            int removed = 0;
            foreach (string path in mine)
            {
                try { if (File.Exists(path) && ReadAudit.HasEntry(path) && ReadAudit.RemoveEntry(path)) removed++; } catch (Exception) { }
            }
            // 켜기 전에 이미 '성공' 감사가 켜져 있었다면 다른 용도로 쓰는 것이므로 건드리지 않습니다.
            if (prior >= 0 && (prior & 1) == 0 && !ReadAudit.SetPolicy(prior)) error = I18n.T("감사 정책을 되돌리지 못했습니다. 관리자 명령 창에서 auditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:disable 로 끌 수 있습니다.");
            try { File.Delete(StateFile(dataDir)); } catch (Exception) { }
            return removed;
        }
    }
}
