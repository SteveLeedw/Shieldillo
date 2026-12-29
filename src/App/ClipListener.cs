// 클립보드가 바뀔 때 알림을 받습니다(Windows가 제공하는 AddClipboardFormatListener. 다른 프로그램에 끼어들지 않습니다).
// 내용은 실시간 감시가 켜져 있고 '보내기 흔적 기록'을 켰을 때만 읽고, 개인정보 규칙으로 검사한 뒤 버립니다.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SecurityCheck.App
{
    class ClipListener : NativeWindow, IDisposable
    {
        const int WM_CLIPBOARDUPDATE = 0x031D;
        static readonly IntPtr HWND_MESSAGE = new IntPtr(-3);

        [DllImport("user32.dll", SetLastError = true)]
        static extern bool AddClipboardFormatListener(IntPtr window);

        [DllImport("user32.dll", SetLastError = true)]
        static extern bool RemoveClipboardFormatListener(IntPtr window);

        /// <summary>(복사된 파일 목록 또는 null, 복사된 글자 또는 null)</summary>
        public event Action<IList<string>, string> Changed;
        public bool Listening;

        public ClipListener()
        {
            CreateParams cp = new CreateParams();
            cp.Parent = HWND_MESSAGE;       // 화면에 보이지 않는, 알림만 받는 창
            CreateHandle(cp);
            try { Listening = AddClipboardFormatListener(Handle); } catch (EntryPointNotFoundException) { Listening = false; }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_CLIPBOARDUPDATE) { tries = 0; Read(); }
            base.WndProc(ref m);
        }

        [DllImport("user32.dll", SetLastError = true)] static extern bool OpenClipboard(IntPtr owner);
        [DllImport("user32.dll")] static extern bool CloseClipboard();
        [DllImport("user32.dll")] static extern IntPtr GetClipboardData(uint format);
        [DllImport("user32.dll")] static extern bool IsClipboardFormatAvailable(uint format);
        [DllImport("kernel32.dll")] static extern IntPtr GlobalLock(IntPtr mem);
        [DllImport("kernel32.dll")] static extern bool GlobalUnlock(IntPtr mem);
        [DllImport("kernel32.dll")] static extern UIntPtr GlobalSize(IntPtr mem);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern uint DragQueryFileW(IntPtr drop, uint index, System.Text.StringBuilder name, uint size);

        const uint CF_UNICODETEXT = 13, CF_HDROP = 15;
        /// <summary>검사할 글자 수 상한. 그보다 긴 글은 앞부분만 봅니다.</summary>
        const int MaxChars = 2 * 1024 * 1024;
        /// <summary>읽지 못했을 때 다시 해 보는 횟수와 간격. 합쳐서 3초쯤 기다립니다.</summary>
        public const int MaxTries = 15, RetryMs = 200;

        int tries;
        /// <summary>읽지 못해 다시 읽은 횟수(진단·시험용).</summary>
        public int Retries;
        /// <summary>끝내 읽지 못해 건너뛴 횟수(진단·시험용).</summary>
        public int GaveUp;
        Timer retry;

        /// <summary>
        /// 클립보드를 직접 열어 읽습니다. 다른 프로그램이 쥐고 있으면 바로 실패하므로(화면이 멈추지 않음) 0.2초 간격으로 다시 해 봅니다.
        /// 돌려주는 값: 읽었으면 true. files·text는 둘 다 null일 수 있습니다(그림처럼 글자도 파일도 아닌 것).
        /// </summary>
        bool TryRead(out IList<string> files, out string text)
        {
            files = null; text = null;
            if (!OpenClipboard(Handle)) return false;
            try
            {
                if (IsClipboardFormatAvailable(CF_HDROP))
                {
                    IntPtr drop = GetClipboardData(CF_HDROP);
                    if (drop == IntPtr.Zero) return true;
                    uint n = DragQueryFileW(drop, 0xFFFFFFFF, null, 0);
                    List<string> list = new List<string>();
                    for (uint i = 0; i < n && i < 2000; i++)
                    {
                        uint len = DragQueryFileW(drop, i, null, 0);
                        System.Text.StringBuilder sb = new System.Text.StringBuilder((int)len + 1);
                        if (DragQueryFileW(drop, i, sb, len + 1) > 0) list.Add(sb.ToString());
                    }
                    files = list;
                }
                else if (IsClipboardFormatAvailable(CF_UNICODETEXT))
                {
                    IntPtr mem = GetClipboardData(CF_UNICODETEXT);
                    if (mem == IntPtr.Zero) return true;
                    IntPtr p = GlobalLock(mem);
                    if (p == IntPtr.Zero) return true;
                    try
                    {
                        long chars = (long)GlobalSize(mem).ToUInt64() / 2;
                        if (chars > MaxChars) chars = MaxChars;
                        string s = Marshal.PtrToStringUni(p, (int)chars);
                        int end = s.IndexOf('\0');
                        text = end >= 0 ? s.Substring(0, end) : s;
                    }
                    finally { GlobalUnlock(mem); }
                }
                return true;
            }
            finally { CloseClipboard(); }
        }

        /// <summary>
        /// 클립보드를 읽어 넘깁니다. 복사한 프로그램이나 다른 프로그램이 아직 클립보드를 쥐고 있으면 읽지 못하므로 조금 뒤에 다시 해 봅니다.
        /// 끝내 못 읽으면 이번 것은 건너뜁니다("개인정보 아님"으로 넘기지 않음).
        /// </summary>
        void Read()
        {
            Action<IList<string>, string> h = Changed;
            if (h == null) return;
            IList<string> files = null;
            string text = null;
            bool ok;
            try { ok = TryRead(out files, out text); }
            catch (EntryPointNotFoundException) { return; }
            catch (ExternalException) { ok = false; }
            if (!ok)
            {
                if (tries++ >= MaxTries) { GaveUp++; return; }
                Retries++;
                if (retry == null)
                {
                    retry = new Timer();
                    retry.Interval = RetryMs;
                    retry.Tick += delegate { retry.Stop(); Read(); };
                }
                retry.Start();
                return;
            }
            try { h(files, text); } catch (Exception) { }
        }

        public void Dispose()
        {
            try { if (Listening && Handle != IntPtr.Zero) RemoveClipboardFormatListener(Handle); } catch { }
            Listening = false;
            if (retry != null) { try { retry.Stop(); retry.Dispose(); } catch { } retry = null; }
            try { DestroyHandle(); } catch { }
        }
    }
}
