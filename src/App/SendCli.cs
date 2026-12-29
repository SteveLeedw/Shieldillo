// 보내기 흔적 기록을 실제 클립보드와 실제 최근 목록으로 시험합니다(시험·확인용).  --send-test --source <꾸며 낸 문서 폴더> --out <결과 파일>
// 주의: 시험하는 동안 클립보드 내용이 꾸며 낸 시험 글과 시험 파일로 바뀝니다(끝나면 짧은 안내 글이 남습니다).
// 선택 창 최근 목록은 읽기만 하고, 결과에는 개수와 프로그램 이름만 적습니다(파일 경로는 적지 않음). 화면 문구가 아니어서 번역 대상에서 뺐습니다.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    static class SendCli
    {
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool OpenClipboard(IntPtr owner);
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool CloseClipboard();
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool EmptyClipboard();
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern IntPtr SetClipboardData(uint format, IntPtr data);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern IntPtr GlobalAlloc(uint flags, UIntPtr bytes);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern IntPtr GlobalLock(IntPtr mem);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool GlobalUnlock(IntPtr mem);

        /// <summary>시험용 도우미 프로세스: 파일의 글자를 클립보드에 넣고, 닫지 않은 채 ms 동안 쥐고 있다가 닫습니다.  --clip-hold ms --source 글자파일</summary>
        public static int ClipHold(int ms, string textFile)
        {
            try
            {
                byte[] bytes = Encoding.Unicode.GetBytes(File.ReadAllText(textFile, Encoding.UTF8) + "\0");
                IntPtr mem = GlobalAlloc(2, (UIntPtr)(uint)bytes.Length);
                IntPtr p = GlobalLock(mem);
                System.Runtime.InteropServices.Marshal.Copy(bytes, 0, p, bytes.Length);
                GlobalUnlock(mem);
                if (!OpenClipboard(IntPtr.Zero)) return 1;
                EmptyClipboard();
                SetClipboardData(13, mem);          // CF_UNICODETEXT
                CloseClipboard();                   // 여기서 '클립보드가 바뀜' 알림이 나갑니다
                if (!OpenClipboard(IntPtr.Zero)) return 2;      // 곧바로 다시 열어 쥐고 있습니다(내용은 그대로)
                Thread.Sleep(ms);
                CloseClipboard();
                return 0;
            }
            catch (Exception) { return 1; }
        }

        static void Pump(int ms, Func<bool> done)
        {
            DateTime until = DateTime.UtcNow.AddMilliseconds(ms);
            while (DateTime.UtcNow < until)
            {
                Application.DoEvents();
                if (done != null && done()) return;
                Thread.Sleep(30);
            }
        }

        /// <summary>방금 선택 창에서 고른 파일이 Windows의 최근 목록에 실제로 남았는지 확인합니다(읽기만 함).  --expect-pick 경로 --out 결과</summary>
        public static int ExpectPick(string path, string outFile)
        {
            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 선택 창 기록 확인 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            List<string> recent = DialogMru.RecentFiles(20);
            int at = -1;
            for (int i = 0; i < recent.Count; i++) if (string.Equals(recent[i], path, StringComparison.OrdinalIgnoreCase)) { at = i; break; }
            log.Append("최근 목록에서의 위치: " + (at < 0 ? "없음" : (at + 1) + "번째") + " (목록 " + recent.Count + "개)\r\n");
            string folder = Path.GetDirectoryName(path) ?? "";
            List<string> apps = new List<string>();
            int n = 0;
            foreach (KeyValuePair<string, string> v in DialogMru.LastVisited(20))
            {
                n++;
                if (string.Equals(v.Value.TrimEnd('\\'), folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) apps.Add(n + "번째 " + SendRules.BareName(v.Key));
            }
            log.Append("그 폴더를 마지막으로 본 프로그램: " + (apps.Count == 0 ? "없음" : string.Join(", ", apps.ToArray())) + "\r\n");
            log.Append("지금 앞에 있는 창: " + SendRules.BareName(Foreground.ProcessName()) + "\r\n");
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return at >= 0 ? 0 : 1;
        }

        public static int Run(string source, string outFile)
        {
            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 보내기 흔적 시험 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            int pass = 0, fail = 0;
            ClipListener listener = null;
            try
            {
                string doc = null, textFile = null;
                foreach (string f in Directory.GetFiles(source))
                {
                    string name = Path.GetFileName(f);
                    if (name.EndsWith(".docx", StringComparison.OrdinalIgnoreCase) && !name.Contains("clean")) doc = f;
                    if (name.EndsWith("utf8.txt", StringComparison.OrdinalIgnoreCase)) textFile = f;
                }
                if (doc == null || textFile == null) throw new InvalidOperationException("시험 문서를 찾지 못함: " + source);
                string piiText = File.ReadAllText(textFile, Encoding.UTF8);

                // 1. 클립보드: 실제 클립보드에 넣어 보고 알림이 오는지
                PiiTracker tracker = new PiiTracker(null);
                SendWatch watch = new SendWatch();
                watch.Tracker = tracker; watch.AllApps = false;
                List<string> alerts = new List<string>();
                watch.Alert = delegate(PiiMove m, string message) { alerts.Add(message); };
                listener = new ClipListener();
                listener.Changed += delegate(IList<string> files, string text) { watch.OnClipboard(files, text, DateTime.UtcNow); };
                TrackCli.Line(log, ref pass, ref fail, listener.Listening, "1. 클립보드 알림 받기 등록");

                Func<int> count = delegate { return tracker.Recent(100).Count; };
                int before = count();
                Clipboard.SetText(piiText);
                Pump(3000, delegate { return count() > before; });
                List<PiiMove> r = tracker.Recent(1);
                bool ok = count() == before + 1 && r[0].Kind == "clip" && r[0].Path == SendWatch.TextMark && r[0].Summary.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(r[0].Summary, @"\d{6}-\d{7}");
                TrackCli.Line(log, ref pass, ref fail, ok, "2. 개인정보가 든 글자를 복사 → '클립보드에 복사' 기록, 번호는 남지 않음 (" + (r.Count > 0 ? r[0].Summary : "기록 없음") + ")");

                Thread.Sleep(3200);     // 같은 복사를 두 번 세지 않게 두는 간격을 넘깁니다
                before = count();
                System.Collections.Specialized.StringCollection drop = new System.Collections.Specialized.StringCollection();
                drop.Add(doc);
                Clipboard.SetFileDropList(drop);
                Pump(4000, delegate { return count() > before; });
                r = tracker.Recent(1);
                ok = count() == before + 1 && r[0].Kind == "clip" && string.Equals(r[0].Path, doc, StringComparison.OrdinalIgnoreCase);
                TrackCli.Line(log, ref pass, ref fail, ok, "3. 개인정보가 든 파일을 복사 → '클립보드에 복사' 기록 (" + (r.Count > 0 ? Path.GetFileName(r[0].Path) : "기록 없음") + ")");

                // 4. 복사한 채로 메신저 창이 앞에 옴(앞에 있는 창은 이 단계에서만 꾸며 낸 값)
                Func<string> real = watch.ForegroundApp;
                string realName = SendRules.BareName(real());
                Func<string> realTitle = watch.ForegroundTitle;
                watch.ForegroundApp = delegate { return "KakaoTalk"; };
                watch.ForegroundTitle = delegate { return "시험 대화방"; };
                before = count();
                watch.Poll(DateTime.UtcNow);
                r = tracker.Recent(1);
                ok = count() == before + 1 && r[0].Kind == "clipuse" && r[0].Place == SendRules.Label("KakaoTalk") + " · 시험 대화방" && alerts.Count == 1;
                TrackCli.Line(log, ref pass, ref fail, ok, "4. 복사한 채로 메신저 창이 앞에 옴(프로그램·창 제목은 꾸며 낸 값) → '복사한 채로 창 사용' + 창 제목 + 알림 1건 (" + (r.Count > 0 ? r[0].Place : "") + ")");
                watch.ForegroundApp = real;
                watch.ForegroundTitle = realTitle;

                Thread.Sleep(3200);
                before = count();
                Clipboard.SetText("Shieldillo clipboard test: nothing personal here 12345");
                Pump(1500, null);
                watch.ForegroundApp = delegate { return "chrome"; };
                watch.Poll(DateTime.UtcNow);
                watch.ForegroundApp = real;
                TrackCli.Line(log, ref pass, ref fail, count() == before, "5. 개인정보가 아닌 글자를 복사 → 기록 없음, 붙들고 있던 것도 놓음");
                log.Append("   (지금 앞에 있는 창의 프로그램: " + (realName.Length > 0 ? realName : "알 수 없음") + ")\r\n");

                // 다른 프로그램이 클립보드를 쥐고 있어 읽지 못하는 상황: 도우미 프로세스가 개인정보 글자를 넣고 닫은 뒤(이때 알림이 옴) 곧바로 다시 열어 1.6초 동안 쥐고 있습니다.
                // 그동안에는 읽을 수 없고, 풀린 뒤 다시 읽어 기록해야 합니다. 도우미가 다시 열기 전에 읽어 버리면 잠금을 겪지 않은 것이라 세 번까지 다시 해 봅니다.
                bool locked = false, recorded = false;
                int retriesSeen = 0;
                double took = 0;
                for (int attempt = 0; attempt < 3 && !locked; attempt++)
                {
                    Thread.Sleep(3200);
                    before = count();
                    int retriesBefore = listener.Retries;
                    DateTime holdStart = DateTime.UtcNow;
                    ProcessStartInfo child = new ProcessStartInfo(System.Reflection.Assembly.GetExecutingAssembly().Location, "--clip-hold 1600 --source \"" + textFile + "\"");
                    child.UseShellExecute = false;
                    using (Process p = Process.Start(child))
                    {
                        Pump(8000, delegate { return count() > before; });
                        p.WaitForExit(5000);
                    }
                    took = (DateTime.UtcNow - holdStart).TotalSeconds;
                    retriesSeen = listener.Retries - retriesBefore;
                    recorded = count() == before + 1;
                    locked = retriesSeen > 0;
                }
                TrackCli.Line(log, ref pass, ref fail, recorded && locked && listener.GaveUp == 0, "5-1. 다른 프로그램이 클립보드를 1.6초 쥐고 있는 동안에는 못 읽음 → 풀린 뒤 다시 읽어 기록 (" + took.ToString("0.0") + "초 뒤 기록, 다시 읽은 횟수 " + retriesSeen + ")");

                // 6. 파일 선택 창 최근 목록 읽기(읽기만 함)
                long stamp = DialogMru.Stamp();
                List<string> recent = DialogMru.RecentFiles(20);
                List<KeyValuePair<string, string>> visited = DialogMru.LastVisited(20);
                int exists = 0, folders = 0;
                foreach (string p in recent) if (File.Exists(p)) exists++;
                List<string> apps = new List<string>();
                foreach (KeyValuePair<string, string> v in visited)
                {
                    if (v.Value.Length > 0) folders++;
                    string label = SendRules.Label(v.Key);
                    if (!apps.Contains(label)) apps.Add(label);
                }
                ok = stamp != 0 && recent.Count > 0 && visited.Count > 0 && folders > 0;
                TrackCli.Line(log, ref pass, ref fail, ok, "6. 파일 선택 창 최근 목록 읽기 (고른 파일 " + recent.Count + "개 중 지금도 있는 것 " + exists + "개 · 선택 창을 쓴 프로그램 " + visited.Count + "개 중 폴더까지 읽힌 것 " + folders + "개)");
                log.Append("   선택 창을 쓴 프로그램: " + string.Join(", ", apps.ToArray()) + "\r\n");
                try { Clipboard.SetText("Shieldillo clipboard test finished"); } catch { }
            }
            catch (Exception e) { log.Append("오류: " + e + "\r\n"); fail++; }
            finally { if (listener != null) listener.Dispose(); }
            log.Append("\r\n결과: 통과 " + pass + " · 실패 " + fail + "\r\n");
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return fail == 0 ? 0 : 1;
        }
    }
}
