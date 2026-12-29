// 화면 문제 진단용 숨은 기능: Ctrl+Shift+F12를 누르면 마우스 아래에 있는 창(컨트롤)이 무엇인지 아래 상태 줄에 보여 주고,
// 실행 파일 옆의 probe-log.txt에도 적습니다. 다시 누르면 꺼집니다. "보이는데 눌리지 않는" 문제를 찾을 때 씁니다.
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace SecurityCheck.App
{
    public partial class MainForm
    {
        [StructLayout(LayoutKind.Sequential)]
        struct ProbePoint { public int X, Y; }
        [StructLayout(LayoutKind.Sequential)]
        struct ProbeRect { public int Left, Top, Right, Bottom; }

        [DllImport("user32.dll")]
        static extern IntPtr WindowFromPoint(ProbePoint p);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetClassName(IntPtr handle, StringBuilder name, int max);
        [DllImport("user32.dll")]
        static extern bool GetWindowRect(IntPtr handle, out ProbeRect rect);
        [DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr handle, out uint processId);

        Timer probeTimer;
        string probeLast = "";

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == (Keys.Control | Keys.Shift | Keys.F12) && Theme.OnWindows) { ToggleProbe(); return true; }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        void ToggleProbe()
        {
            if (probeTimer != null) { probeTimer.Stop(); probeTimer.Dispose(); probeTimer = null; status.Text = "probe off"; return; }
            probeTimer = new Timer();
            probeTimer.Interval = 300;
            probeTimer.Tick += delegate { try { ProbeOnce(); } catch (Exception e) { status.Text = "probe: " + e.Message; } };
            probeTimer.Start();
        }

        void ProbeOnce()
        {
            ProbePoint p; p.X = Cursor.Position.X; p.Y = Cursor.Position.Y;
            IntPtr h = WindowFromPoint(p);
            StringBuilder cls = new StringBuilder(128);
            GetClassName(h, cls, cls.Capacity);
            ProbeRect r; GetWindowRect(h, out r);
            uint pid; GetWindowThreadProcessId(h, out pid);
            string proc = "?";
            try { proc = Process.GetProcessById((int)pid).ProcessName; } catch { }
            StringBuilder sb = new StringBuilder();
            sb.Append("probe (").Append(p.X).Append(',').Append(p.Y).Append(") ").Append(proc).Append(' ').Append(cls)
              .Append(" [").Append(r.Left).Append(',').Append(r.Top).Append('-').Append(r.Right).Append(',').Append(r.Bottom).Append("]");
            Control c = Control.FromHandle(h) ?? Control.FromChildHandle(h);
            int depth = 0;
            while (c != null && depth++ < 6)
            {
                string text = c.Text ?? "";
                if (text.Length > 24) text = text.Substring(0, 24);
                sb.Append(depth == 1 ? " = " : " < ").Append(c.GetType().Name).Append(" '").Append(text.Replace('\r', ' ').Replace('\n', ' ')).Append("'")
                  .Append(c.Enabled ? "" : " (disabled)");
                c = c.Parent;
            }
            string line = sb.ToString();
            status.Text = line;
            string key = h.ToString() + "|" + (p.X / 8) + "|" + (p.Y / 8);
            if (key == probeLast) return;
            probeLast = key;
            try { File.AppendAllText(Path.Combine(Application.StartupPath, "probe-log.txt"), DateTime.Now.ToString("HH:mm:ss") + " " + line + "\r\n", new UTF8Encoding(false)); } catch { }
        }
    }
}
