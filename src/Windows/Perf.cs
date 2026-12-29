// 성능 측정: 프로세스별 CPU·메모리·GPU·디스크 사용량을 일정 시간 동안 재서, 프로그램 단위로 묶어 보여 줍니다.
// Windows 성능 카운터를 읽기만 합니다. 성능 카운터를 쓸 수 없으면 프로세스 정보로 대신 재고, 그 사실을 표시합니다.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using Microsoft.Win32;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.Windows
{
    public class PerfSnapshot
    {
        public SystemPerf System = new SystemPerf();
        public List<ProcSample> Samples = new List<ProcSample>();
        public List<ProcGroup> Groups = new List<ProcGroup>();
        public List<string> Recommendations = new List<string>();
        public List<string> Errors = new List<string>();
    }

    public static class Perf
    {
        // 끝내면 Windows가 멈추거나 바로 꺼지는 프로세스
        static readonly string[] Critical = {
            "system", "idle", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "dwm",
            "fontdrvhost", "memory compression", "secure system", "lsaiso", "sihost", "ctfmon"
        };

        public static bool IsCritical(string processName)
        {
            return Array.IndexOf(Critical, (processName ?? "").ToLowerInvariant()) >= 0;
        }

        /// <summary>
        /// intervalMs 동안 사용량을 잽니다. scanner가 있으면 부담이 큰 프로그램의 실행 파일도 점검해 판단에 반영합니다.
        /// </summary>
        public static PerfSnapshot Measure(int intervalMs, Scanner scanner, int startupEnabled, int startupThirdParty, Func<bool> cancelled)
        {
            PerfSnapshot snap = new PerfSnapshot();
            SystemPerf sys = snap.System;
            sys.LogicalCores = Environment.ProcessorCount;

            long busy0, total0;
            bool cpuOk = Native.CpuTimes(out busy0, out total0);
            InstanceDataCollectionCollection proc0 = ReadCategory("Process");
            InstanceDataCollectionCollection gpu0 = ReadCategory("GPU Engine");
            Dictionary<int, TimeSpan> api0 = proc0 == null ? ApiTimes() : null;
            DateTime start = DateTime.UtcNow;

            int waited = 0;
            while (waited < intervalMs)
            {
                if (cancelled != null && cancelled()) return snap;
                Thread.Sleep(100);
                waited += 100;
            }

            long busy1, total1;
            if (cpuOk && Native.CpuTimes(out busy1, out total1) && total1 > total0)
                sys.CpuPercent = Math.Max(0, Math.Min(100, (busy1 - busy0) * 100.0 / (total1 - total0)));
            InstanceDataCollectionCollection proc1 = proc0 == null ? null : ReadCategory("Process");
            InstanceDataCollectionCollection gpu1 = gpu0 == null ? null : ReadCategory("GPU Engine");
            double seconds = Math.Max(0.1, (DateTime.UtcNow - start).TotalSeconds);

            if (proc0 != null && proc1 != null)
            {
                try { FromCounters(proc0, proc1, snap); sys.CpuSource = I18n.T("Windows 성능 카운터"); }
                catch (Exception e) { snap.Samples.Clear(); snap.Errors.Add(I18n.T("프로세스 성능 카운터 해석 실패: ") + e.GetType().Name); }
            }
            if (snap.Samples.Count == 0)
            {
                if (api0 == null) api0 = new Dictionary<int, TimeSpan>();
                FromApi(api0, seconds, snap);
                sys.CpuSource = I18n.T("프로세스 정보(권한이 없는 프로세스의 CPU는 확인 불가)");
            }
            if (sys.CpuPercent < 0)
            {
                double sum = 0;
                foreach (ProcSample s in snap.Samples) if (s.CpuPercent > 0) sum += s.CpuPercent;
                sys.CpuPercent = Math.Min(100, sum);
            }

            if (gpu0 != null && gpu1 != null)
            {
                try { ApplyGpu(gpu0, gpu1, snap); }
                catch (Exception e) { sys.GpuNote = I18n.T("GPU 카운터 해석 실패: ") + e.GetType().Name; }
            }
            else sys.GpuNote = Platform.IsWindows ? I18n.T("이 PC에서 GPU 성능 카운터를 읽을 수 없음") : I18n.T("Windows에서만 확인 가능");

            long mt, mu;
            if (Native.Memory(out mt, out mu)) { sys.MemTotal = mt; sys.MemUsed = mu; }
            sys.UptimeHours = Native.UptimeHours();
            sys.ProcessCount = snap.Samples.Count;
            ReadHardwareNames(sys);
            ReadDrives(sys);

            foreach (ProcSample s in snap.Samples)
                if (string.IsNullOrEmpty(s.Path)) s.Path = Native.ProcessPath(s.Pid) ?? "";
            snap.Groups = PerfRules.Group(snap.Samples, sys.MemTotal);
            int checkedFiles = 0;
            foreach (ProcGroup g in snap.Groups)
            {
                if (cancelled != null && cancelled()) break;
                bool heavy = g.CpuPercent >= 3 || g.GpuPercent >= 5 || g.MemBytes >= 200L * 1024 * 1024;
                if (scanner != null && g.Path.Length > 0 && (heavy || checkedFiles < 25) && checkedFiles < 80)
                {
                    try { if (File.Exists(g.Path)) { g.File = scanner.CheckSingle(g.Path, false); checkedFiles++; } }
                    catch { }
                }
                PerfRules.Judge(g, sys.MemTotal);
            }
            snap.Recommendations = PerfRules.Recommend(sys, snap.Groups, startupEnabled, startupThirdParty);
            return snap;
        }

        static InstanceDataCollectionCollection ReadCategory(string name)
        {
            if (!Platform.IsWindows) return null;
            try
            {
                if (!PerformanceCounterCategory.Exists(name)) return null;
                return new PerformanceCounterCategory(name).ReadCategory();
            }
            catch { return null; }
        }

        static InstanceData Find(InstanceDataCollectionCollection c, string counter, string instance)
        {
            InstanceDataCollection col = c[counter];
            if (col == null || !col.Contains(instance)) return null;
            return col[instance];
        }

        static void FromCounters(InstanceDataCollectionCollection a, InstanceDataCollectionCollection b, PerfSnapshot snap)
        {
            InstanceDataCollection ids = b["ID Process"];
            if (ids == null) throw new InvalidOperationException(I18n.T("ID Process 카운터 없음"));
            int cores = Math.Max(1, Environment.ProcessorCount);
            foreach (InstanceData d in ids.Values)
            {
                string inst = d.InstanceName;
                if (inst == "_Total" || inst == "Idle") continue;
                int pid = (int)d.RawValue;
                if (pid <= 0) continue;
                ProcSample s = new ProcSample();
                s.Pid = pid;
                int hash = inst.IndexOf('#');
                s.Name = hash > 0 ? inst.Substring(0, hash) : inst;
                InstanceData mem = Find(b, "Working Set - Private", inst);
                if (mem != null) s.MemBytes = mem.RawValue;
                // 두 번 잰 사이에 인스턴스 이름이 다른 프로세스로 넘어갔으면(번호 밀림) 계산하지 않습니다.
                InstanceData oldId = Find(a, "ID Process", inst);
                if (oldId != null && (int)oldId.RawValue == pid)
                {
                    InstanceData c0 = Find(a, "% Processor Time", inst), c1 = Find(b, "% Processor Time", inst);
                    if (c0 != null && c1 != null)
                    {
                        double v = CounterSample.Calculate(c0.Sample, c1.Sample) / cores;
                        if (!double.IsNaN(v) && !double.IsInfinity(v)) s.CpuPercent = Math.Max(0, Math.Min(100, v));
                    }
                    InstanceData i0 = Find(a, "IO Data Bytes/sec", inst), i1 = Find(b, "IO Data Bytes/sec", inst);
                    if (i0 != null && i1 != null)
                    {
                        double v = CounterSample.Calculate(i0.Sample, i1.Sample);
                        if (!double.IsNaN(v) && !double.IsInfinity(v) && v >= 0) s.IoBytesPerSec = (long)v;
                    }
                }
                snap.Samples.Add(s);
            }
        }

        static Dictionary<int, TimeSpan> ApiTimes()
        {
            Dictionary<int, TimeSpan> d = new Dictionary<int, TimeSpan>();
            foreach (Process p in Process.GetProcesses())
            {
                try { d[p.Id] = p.TotalProcessorTime; }
                catch { }
                finally { p.Dispose(); }
            }
            return d;
        }

        static void FromApi(Dictionary<int, TimeSpan> before, double seconds, PerfSnapshot snap)
        {
            int cores = Math.Max(1, Environment.ProcessorCount);
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 0) continue;
                    ProcSample s = new ProcSample();
                    s.Pid = p.Id;
                    s.Name = p.ProcessName;
                    try { s.MemBytes = p.WorkingSet64; } catch { }
                    try
                    {
                        TimeSpan now = p.TotalProcessorTime, old;
                        if (before.TryGetValue(p.Id, out old) && now >= old)
                            s.CpuPercent = Math.Max(0, Math.Min(100, (now - old).TotalSeconds / seconds / cores * 100));
                    }
                    catch { }
                    snap.Samples.Add(s);
                }
                catch { }
                finally { p.Dispose(); }
            }
        }

        /// <summary>GPU 카운터의 인스턴스 이름에서 PID와 엔진 종류를 뽑습니다. 예: pid_1234_luid_0x0_0x1_phys_0_eng_0_engtype_3D</summary>
        public static bool ParseGpuInstance(string instance, out int pid, out string engineType)
        {
            pid = 0;
            engineType = "";
            if (instance == null || !instance.StartsWith("pid_", StringComparison.OrdinalIgnoreCase)) return false;
            int end = instance.IndexOf('_', 4);
            if (end < 0 || !int.TryParse(instance.Substring(4, end - 4), out pid)) return false;
            int t = instance.IndexOf("engtype_", StringComparison.OrdinalIgnoreCase);
            if (t >= 0) engineType = instance.Substring(t + 8);
            return true;
        }

        static void ApplyGpu(InstanceDataCollectionCollection a, InstanceDataCollectionCollection b, PerfSnapshot snap)
        {
            InstanceDataCollection u0 = a["Utilization Percentage"], u1 = b["Utilization Percentage"];
            if (u0 == null || u1 == null) { snap.System.GpuNote = I18n.T("GPU 사용률 카운터 없음"); return; }
            // 프로세스별: 엔진 종류마다 합친 뒤 가장 큰 값(작업 관리자와 같은 방식).
            Dictionary<int, Dictionary<string, double>> perPid = new Dictionary<int, Dictionary<string, double>>();
            Dictionary<string, double> perType = new Dictionary<string, double>();
            foreach (InstanceData d in u1.Values)
            {
                int pid; string type;
                if (!ParseGpuInstance(d.InstanceName, out pid, out type)) continue;
                if (!u0.Contains(d.InstanceName)) continue;
                double v = CounterSample.Calculate(u0[d.InstanceName].Sample, d.Sample);
                if (double.IsNaN(v) || double.IsInfinity(v) || v <= 0) continue;
                Dictionary<string, double> types;
                if (!perPid.TryGetValue(pid, out types)) { types = new Dictionary<string, double>(); perPid[pid] = types; }
                double cur;
                types[type] = (types.TryGetValue(type, out cur) ? cur : 0) + v;
                perType[type] = (perType.TryGetValue(type, out cur) ? cur : 0) + v;
            }
            // 프로세스별 GPU 메모리 카운터("GPU Process Memory")는 읽지 않습니다. 시험한 PC에서 그래픽 카드 전체 용량보다
            // 큰 값이 나와(예: 8GB 카드에서 한 프로그램이 10GB) 믿을 수 없었습니다.
            foreach (ProcSample s in snap.Samples)
            {
                s.GpuPercent = 0;
                Dictionary<string, double> types;
                if (perPid.TryGetValue(s.Pid, out types))
                    foreach (double v in types.Values) if (v > s.GpuPercent) s.GpuPercent = Math.Min(100, v);
            }
            double total = 0;
            foreach (double v in perType.Values) if (v > total) total = v;
            snap.System.GpuPercent = Math.Min(100, total);
        }

        static void ReadHardwareNames(SystemPerf sys)
        {
            if (!Platform.IsWindows) return;
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0"))
                    if (k != null) sys.CpuName = Convert.ToString(k.GetValue("ProcessorNameString") ?? "").Trim();
            }
            catch { }
            try
            {
                List<string> names = new List<string>();
                using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher("SELECT Name FROM Win32_VideoController"))
                using (System.Management.ManagementObjectCollection found = s.Get())
                    foreach (System.Management.ManagementBaseObject o in found)
                    {
                        string n = Convert.ToString(o["Name"]);
                        if (!string.IsNullOrEmpty(n) && !names.Contains(n)) names.Add(n);
                    }
                sys.GpuName = string.Join(" / ", names.ToArray());
            }
            catch { }
        }

        static void ReadDrives(SystemPerf sys)
        {
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (d.DriveType != DriveType.Fixed || !d.IsReady || d.TotalSize <= 0) continue;
                        double free = d.AvailableFreeSpace * 100.0 / d.TotalSize;
                        string name = d.Name.TrimEnd('\\');
                        sys.Drives.Add(name + I18n.T(" 전체 ") + PerfRules.Size(d.TotalSize) + I18n.T(", 남음 ") + PerfRules.Size(d.AvailableFreeSpace) + " (" + free.ToString("0") + "%)");
                        if (sys.LowestFreePercent < 0 || free < sys.LowestFreePercent) { sys.LowestFreePercent = free; sys.LowestFreeDrive = name; }
                    }
                    catch { }
                }
            }
            catch { }
        }

        /// <summary>현재 실행 중인 모든 프로세스의 실행 파일 경로(중복 없이). 권한이 없어 알 수 없는 것은 빠집니다.</summary>
        public static List<string> RunningImagePaths()
        {
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            List<string> list = new List<string>();
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    string path = Native.ProcessPath(p.Id);
                    if (!string.IsNullOrEmpty(path) && !seen.ContainsKey(path)) { seen[path] = true; list.Add(path); }
                }
                catch { }
                finally { p.Dispose(); }
            }
            return list;
        }

        /// <summary>프로세스를 끝냅니다. 끝낸 수를 돌려주고, 끝내지 못한 것은 report에 적습니다.</summary>
        public static int Kill(IList<int> pids, out string report)
        {
            int done = 0;
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            int self = Process.GetCurrentProcess().Id;
            foreach (int pid in pids)
            {
                try
                {
                    using (Process p = Process.GetProcessById(pid))
                    {
                        if (pid == self) { sb.Append(I18n.T("이 프로그램 자신은 끝내지 않습니다.\r\n")); continue; }
                        if (IsCritical(p.ProcessName)) { sb.Append(p.ProcessName + I18n.T(": Windows 필수 프로세스라 끝내지 않습니다.\r\n")); continue; }
                        p.Kill();
                        done++;
                    }
                }
                catch (ArgumentException) { done++; }   // 이미 끝난 프로세스
                catch (Exception e) { sb.Append("PID " + pid + ": " + e.Message + "\r\n"); }
            }
            report = sb.ToString();
            return done;
        }
    }
}
