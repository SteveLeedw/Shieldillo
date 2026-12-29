// 백신 검사 두 가지: Microsoft Defender 명령줄 검사(MpCmdRun.exe)와 AMSI(설치된 백신에 검사 요청).
// 쓸 수 없는 환경이면 쓸 수 없다고 그대로 알립니다. 검사한 것처럼 꾸미지 않습니다.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public class DefenderRun
    {
        public bool Started;                 // MpCmdRun을 실행했는지
        public int ExitCode = -1;
        public string Output = "";
        public string Error;                 // 실행 자체가 실패한 이유
        public bool Cancelled;
        public List<DefenderDetection> Detections = new List<DefenderDetection>();
        /// <summary>검사가 끝났고 위협이 없다고 보고한 경우.</summary>
        public bool Clean { get { return Started && !Cancelled && ExitCode == 0 && !ToolFailed; } }
        /// <summary>검사가 끝났고 위협이 있다고 보고한 경우. 종료 코드 2는 "검사 실패"에도 쓰이므로 출력의 탐지 내용까지 확인합니다.</summary>
        public bool ThreatReported
        {
            get { return Started && !Cancelled && ExitCode == 2 && !ToolFailed && (Detections.Count > 0 || Output.IndexOf("LIST OF DETECTED THREATS", StringComparison.OrdinalIgnoreCase) >= 0); }
        }
        /// <summary>MpCmdRun이 검사를 하지 못하고 실패한 경우(Defender가 꺼져 있거나 다른 백신이 대신 동작 중일 때 등).</summary>
        public bool ToolFailed { get { return Output.IndexOf("Failed with hr", StringComparison.OrdinalIgnoreCase) >= 0; } }
        /// <summary>실패 코드(예: 0x80004005). 없으면 null.</summary>
        public string FailureCode
        {
            get
            {
                int i = Output.IndexOf("hr = ", StringComparison.OrdinalIgnoreCase);
                if (i < 0) return null;
                int end = i + 5;
                while (end < Output.Length && !char.IsWhiteSpace(Output[end]) && Output[end] != '.') end++;
                return Output.Substring(i + 5, end - i - 5);
            }
        }
    }

    /// <summary>Windows 보안 센터에 등록된 백신과 Defender 서비스 상태(읽기 전용 조회).</summary>
    public static class AvProducts
    {
        /// <summary>등록된 백신 목록. 예: "Microsoft Defender Antivirus — 실시간 보호 켜짐 (상태값 0x061100)". 조회 실패 시 그 이유 한 줄.</summary>
        public static List<string> Registered()
        {
            List<string> list = new List<string>();
            try
            {
                using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct"))
                using (System.Management.ManagementObjectCollection found = s.Get())
                {
                    foreach (System.Management.ManagementBaseObject o in found)
                    {
                        string name = Convert.ToString(o["displayName"]);
                        uint state = 0;
                        try { state = Convert.ToUInt32(o["productState"]); } catch { }
                        bool on = ((state >> 12) & 0xF) == 1;
                        list.Add(name + I18n.T(" — 실시간 보호 ") + (on ? I18n.T("켜짐") : I18n.T("꺼짐")) + I18n.T(" (상태값 0x") + state.ToString("X6") + ")");
                    }
                }
                if (list.Count == 0) list.Add(I18n.T("등록된 백신 없음"));
            }
            catch (Exception e) { list.Add(I18n.T("보안 센터 조회 불가: ") + e.GetType().Name); }
            return list;
        }

        /// <summary>실시간 보호가 켜진, Defender가 아닌 백신의 이름(없으면 null).</summary>
        public static string ActiveOther()
        {
            try
            {
                using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct"))
                using (System.Management.ManagementObjectCollection found = s.Get())
                    foreach (System.Management.ManagementBaseObject o in found)
                    {
                        string name = Convert.ToString(o["displayName"]);
                        uint state = 0;
                        try { state = Convert.ToUInt32(o["productState"]); } catch { }
                        if (((state >> 12) & 0xF) == 1 && name.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) < 0) return name;
                    }
            }
            catch (Exception) { }
            return null;
        }

        /// <summary>보안 센터에서 실시간 보호가 켜진 백신이 Windows Defender 하나뿐인가(다른 백신이 함께 켜져 있으면 false).</summary>
        public static bool DefenderRealtimeOn()
        {
            bool defender = false;
            try
            {
                using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct"))
                using (System.Management.ManagementObjectCollection found = s.Get())
                    foreach (System.Management.ManagementBaseObject o in found)
                    {
                        string name = Convert.ToString(o["displayName"]);
                        uint state = 0;
                        try { state = Convert.ToUInt32(o["productState"]); } catch { }
                        if (((state >> 12) & 0xF) != 1) continue;
                        if (name.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) >= 0) defender = true; else return false;
                    }
            }
            catch (Exception) { return false; }
            return defender;
        }

        /// <summary>Defender 서비스(WinDefend) 상태. 예: "Running / Auto". 조회 실패 시 "확인 불가".</summary>
        public static string DefenderService()
        {
            try
            {
                using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher("SELECT State, StartMode FROM Win32_Service WHERE Name='WinDefend'"))
                using (System.Management.ManagementObjectCollection found = s.Get())
                {
                    foreach (System.Management.ManagementBaseObject o in found)
                        return Convert.ToString(o["State"]) + " / " + Convert.ToString(o["StartMode"]);
                }
                return I18n.T("서비스 없음");
            }
            catch { return I18n.T("확인 불가"); }
        }
    }

    public static class Defender
    {
        /// <summary>MpCmdRun.exe 경로. 최신 플랫폼 버전을 먼저 찾고 없으면 기본 위치. 없으면 null.</summary>
        public static string FindMpCmdRun()
        {
            try
            {
                string data = Environment.GetEnvironmentVariable("ProgramData");
                if (!string.IsNullOrEmpty(data))
                {
                    string platform = Path.Combine(data, @"Microsoft\Windows Defender\Platform");
                    if (Directory.Exists(platform))
                    {
                        string[] dirs = Directory.GetDirectories(platform);
                        Array.Sort(dirs, CompareVersionDirs);
                        for (int i = dirs.Length - 1; i >= 0; i--)
                        {
                            string exe = Path.Combine(dirs[i], "MpCmdRun.exe");
                            if (File.Exists(exe)) return exe;
                        }
                    }
                }
                string pf = Environment.GetEnvironmentVariable("ProgramFiles");
                if (!string.IsNullOrEmpty(pf))
                {
                    string exe = Path.Combine(pf, @"Windows Defender\MpCmdRun.exe");
                    if (File.Exists(exe)) return exe;
                }
            }
            catch { }
            return null;
        }

        static int CompareVersionDirs(string a, string b)
        {
            Version va = ParseVersion(Path.GetFileName(a)), vb = ParseVersion(Path.GetFileName(b));
            return va.CompareTo(vb);
        }

        static Version ParseVersion(string name)
        {
            // 폴더 이름 예: 4.18.24090.11-0
            string s = name ?? "";
            int dash = s.IndexOf('-');
            if (dash > 0) s = s.Substring(0, dash);
            Version v;
            return Version.TryParse(s, out v) ? v : new Version(0, 0);
        }

        /// <summary>
        /// 파일이나 폴더 하나를 Defender로 검사합니다. -DisableRemediation 이라 Defender가 파일을 지우거나 격리하지 않습니다.
        /// 종료 코드 0은 위협 없음, 2는 위협 발견입니다. 그 밖의 코드는 검사 실패로 다룹니다.
        /// </summary>
        public static DefenderRun Scan(string mpCmdRun, string target, Func<bool> cancelled)
        {
            DefenderRun run = new DefenderRun();
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = mpCmdRun;
                psi.Arguments = "-Scan -ScanType 3 -File \"" + target.TrimEnd('\\') + "\" -DisableRemediation";
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                StringBuilder sb = new StringBuilder();
                using (Process p = new Process())
                {
                    p.StartInfo = psi;
                    p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                    p.Start();
                    run.Started = true;
                    p.BeginOutputReadLine();
                    while (!p.WaitForExit(300))
                    {
                        if (cancelled != null && cancelled())
                        {
                            try { p.Kill(); } catch { }
                            run.Cancelled = true;
                            break;
                        }
                    }
                    p.WaitForExit();
                    run.ExitCode = run.Cancelled ? -1 : p.ExitCode;
                }
                lock (sb) run.Output = sb.ToString();
                run.Detections = DefenderOutput.Parse(run.Output);
            }
            catch (Exception e)
            {
                run.Error = e.Message;
            }
            return run;
        }
    }

    /// <summary>무해한 표준 시험 문자열. 소스와 실행 파일이 백신에 걸리지 않도록 조각으로 두고 실행 중에만 합칩니다.</summary>
    public static class TestSamples
    {
        /// <summary>EICAR 표준 시험 문자열: 모든 백신이 탐지하기로 약속된 무해한 값.</summary>
        public static string Eicar()
        {
            string a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
            string b = "EICAR-STANDARD-";
            string c = "ANTIVIRUS-TEST-FILE!$H+H*";
            return a + b + c;
        }

        /// <summary>Microsoft가 공개한 AMSI 시험 문자열.</summary>
        public static string AmsiSample()
        {
            string a = "AMSI Test Sample: ";
            string b = "7e72c3ce-861b-4339-";
            string c = "8740-0ac1484c1386";
            return a + b + c;
        }
    }

    /// <summary>AMSI: Windows가 현재 등록된 백신(Defender 또는 다른 백신)에게 내용을 검사시키는 통로.</summary>
    public class AmsiScanner : IDisposable
    {
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
        static extern int AmsiInitialize(string appName, out IntPtr amsiContext);
        [DllImport("amsi.dll")]
        static extern void AmsiUninitialize(IntPtr amsiContext);
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
        static extern int AmsiScanBuffer(IntPtr amsiContext, byte[] buffer, uint length, string contentName, IntPtr amsiSession, out int result);

        IntPtr context = IntPtr.Zero;
        public bool Available { get; private set; }
        public string Detail { get; private set; }

        public AmsiScanner()
        {
            try
            {
                int hr = AmsiInitialize("Shieldillo", out context);
                Available = hr == 0 && context != IntPtr.Zero;
                if (!Available) Detail = I18n.T("초기화 실패 0x") + hr.ToString("X8");
            }
            catch (Exception e)
            {
                Available = false;
                Detail = e.GetType().Name;   // amsi.dll 이 없는 Windows 등
            }
        }

        /// <summary>버퍼를 검사합니다. 결과가 32768 이상이면 악성으로 탐지된 것입니다.</summary>
        public AvStatus ScanBuffer(byte[] data, string name, out string detail)
        {
            detail = null;
            if (!Available) { detail = Detail; return AvStatus.Unavailable; }
            if (data == null || data.Length == 0) { detail = I18n.T("빈 파일"); return AvStatus.Skipped; }
            try
            {
                int result;
                int hr = AmsiScanBuffer(context, data, (uint)data.Length, name, IntPtr.Zero, out result);
                if (hr != 0) { detail = I18n.T("검사 실패 0x") + hr.ToString("X8"); return AvStatus.Error; }
                detail = I18n.T("결과값 ") + result;
                return result >= 32768 ? AvStatus.Detected : AvStatus.Clean;
            }
            catch (Exception e)
            {
                detail = e.GetType().Name;
                return AvStatus.Error;
            }
        }

        public AvStatus ScanFile(string path, long maxBytes, out string detail)
        {
            detail = null;
            if (!Available) { detail = Detail; return AvStatus.Unavailable; }
            try
            {
                long len = new FileInfo(path).Length;
                if (len > maxBytes) { detail = I18n.T("크기 제한 초과"); return AvStatus.Skipped; }
                byte[] data;
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    data = new byte[fs.Length];
                    int off = 0;
                    while (off < data.Length)
                    {
                        int n = fs.Read(data, off, data.Length - off);
                        if (n <= 0) break;
                        off += n;
                    }
                }
                return ScanBuffer(data, path, out detail);
            }
            catch (Exception e)
            {
                detail = e.Message;
                return AvStatus.Error;
            }
        }

        /// <summary>
        /// 탐지 시험: 시험 문자열을 메모리에서 검사시켜, 이 PC의 백신이 AMSI로 실제 탐지를 하는지 확인합니다.
        /// 하나도 탐지하지 못하면 AMSI의 "탐지 없음"은 믿을 수 없으므로 판정에 쓰지 않습니다.
        /// </summary>
        public bool CanaryDetected(out string detail)
        {
            string d1, d2, d3;
            AvStatus s1 = ScanBuffer(Encoding.Unicode.GetBytes(TestSamples.AmsiSample()), "amsi-test-sample.ps1", out d1);
            AvStatus s2 = ScanBuffer(Encoding.ASCII.GetBytes(TestSamples.AmsiSample()), "amsi-test-sample.txt", out d2);
            AvStatus s3 = ScanBuffer(Encoding.ASCII.GetBytes(TestSamples.Eicar()), "eicar-test.com", out d3);
            detail = I18n.T("AMSI 시험 문자열(UTF-16) ") + Labels.Of(s1) + " [" + d1 + "], (ASCII) " + Labels.Of(s2) + " [" + d2 + "], EICAR " + Labels.Of(s3) + " [" + d3 + "]";
            return s1 == AvStatus.Detected || s2 == AvStatus.Detected || s3 == AvStatus.Detected;
        }

        public void Dispose()
        {
            if (context != IntPtr.Zero)
            {
                try { AmsiUninitialize(context); } catch { }
                context = IntPtr.Zero;
            }
            Available = false;
        }
    }
}
