// 보내기 흔적 감시: 파일 선택 창에서 개인정보 파일을 골랐는지, 개인정보가 클립보드에 복사됐는지를 기록합니다.
// 규칙은 Core/SendRules.cs. 여기서는 Windows에서 읽은 값을 규칙에 넣고 이동 기록에 남깁니다.
using System;
using System.Collections.Generic;
using System.IO;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.Engine
{
    public class SendWatch
    {
        public PiiTracker Tracker;
        /// <summary>브라우저·메신저·메일·전송 프로그램이 아니어도 기록할지(시험용. 평소에는 편집 프로그램에서 문서를 여는 것까지 쌓여 시끄럽습니다).</summary>
        public bool AllApps;
        /// <summary>알릴 일이 생겼을 때: (기록, 대상 경로, 알림 글).</summary>
        public Action<PiiMove, string> Alert;

        // Windows에서 읽는 부분은 바꿔 끼울 수 있게 둡니다(자가 진단에서 가짜 값을 넣음).
        public Func<long> Stamp = DialogMru.Stamp;
        public Func<int, List<string>> Recent = DialogMru.RecentFiles;
        public Func<int, List<KeyValuePair<string, string>>> LastVisited = DialogMru.LastVisited;
        public Func<string> ForegroundApp = Foreground.ProcessName;
        public Func<string> ForegroundTitle = Foreground.Title;
        public Func<string, PiiSummary> CheckFile = DefaultCheck;
        /// <summary>파일의 (만든 시각, 고친 시각) UTC. 없으면 null.</summary>
        public Func<string, DateTime[]> Times = DefaultTimes;
        public string SelfName = "shieldillo";
        /// <summary>진단용: 무엇을 보고 왜 기록했는지·안 했는지를 한 줄씩 넘깁니다(파일 내용과 복사한 글자는 넘기지 않음). 평소에는 비워 둡니다.</summary>
        public Action<string> Trace;

        void Say(string line)
        {
            Action<string> t = Trace;
            if (t != null) try { t(DateTime.Now.ToString("HH:mm:ss") + " " + line); } catch { }
        }

        public int Picks, Clips;
        bool primed;
        long lastStamp;
        List<string> lastFiles = new List<string>();
        readonly object gate = new object();

        class Hold
        {
            public string Path, Summary, Source;
            public int Sensitive;
            public DateTime At;
            public string Key;
            public readonly List<string> Reported = new List<string>();
        }
        Hold hold;
        string lastFront = "";
        string lastClipKey;
        DateTime lastClipAt;

        static PiiSummary DefaultCheck(string path)
        {
            bool unreadable;
            PiiFile f = PiiScanner.CheckFile(path, null, null, out unreadable);
            if (f == null) return null;
            // '개인정보 아님'으로 확인해 둔 파일(같은 내용)은 보내기 흔적에서도 뺍니다.
            PiiOk ok = PiiOk.Shared;
            if (ok != null && ok.Count > 0)
            {
                try { if (ok.Has(QuarantineStore.Sha256Of(path))) return null; }
                catch (System.IO.IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return f.Found;
        }

        static DateTime[] DefaultTimes(string path)
        {
            try
            {
                FileInfo info = new FileInfo(path);
                return info.Exists ? new DateTime[] { info.CreationTimeUtc, info.LastWriteTimeUtc } : null;
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        /// <summary>감시 스레드에서 1~2초마다 부릅니다.</summary>
        public void Poll(DateTime utcNow)
        {
            try { PollPicks(utcNow); } catch (Exception) { }
            try { PollHold(utcNow); } catch (Exception) { }
        }

        void PollPicks(DateTime utcNow)
        {
            long stamp = Stamp();
            if (primed && stamp == lastStamp) return;
            List<string> now = Recent(20);
            if (!primed) { primed = true; lastStamp = stamp; lastFiles = now; return; }   // 감시를 켜기 전의 기록은 알리지 않습니다
            List<string> picks = SendRules.NewPicks(lastFiles, now, stamp != lastStamp, 5);
            lastStamp = stamp; lastFiles = now;
            Say("pick: recent list changed, new entries " + picks.Count);
            if (picks.Count == 0) return;
            List<KeyValuePair<string, string>> visited = LastVisited(8);
            foreach (string path in picks)
            {
                DateTime[] t = Times(path);
                if (t == null) { Say("pick: skipped, not an existing file"); continue; }                        // 폴더이거나 이미 없는 파일
                if (SendRules.LooksSaved(utcNow, t[0], t[1])) { Say("pick: skipped, just saved"); continue; }    // 방금 저장한 파일: 나가는 것이 아님
                string ext = PathRules.Extension(path);
                if (!DocText.Supported(ext)) { Say("pick: skipped, type not read (" + ext + ")"); continue; }
                // 어느 프로그램이 골랐나: 그 프로그램이 마지막으로 본 폴더가 이 파일의 폴더와 같아야 믿습니다. 아니면 지금 앞에 있는 창으로 봅니다.
                int cut = path.LastIndexOfAny(new char[] { '\\', '/' });
                string folder = cut > 0 ? path.Substring(0, cut) : "", exe = null;
                foreach (KeyValuePair<string, string> v in visited)
                    if (string.Equals(v.Value.TrimEnd('\\'), folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) { exe = v.Key; break; }
                // 스토어 앱(메모장, 새 Outlook 등)은 선택 창을 Windows의 대행 프로그램(PickerHost)으로 띄워서 어느 앱인지 기록에 없습니다. 그때도 앞에 있는 창으로 짐작합니다.
                if (exe != null && SendRules.BareName(exe) == "pickerhost") exe = null;
                bool sure = exe != null;
                if (exe == null) exe = ForegroundApp();
                if (string.IsNullOrEmpty(exe) || SendRules.BareName(exe) == SelfName) { Say("pick: skipped, program unknown or this program"); continue; }
                if (SendRules.Classify(exe) == AppKind.Other && !AllApps) { Say("pick: skipped, " + SendRules.BareName(exe) + " is not a browser/messenger/mail/transfer program"); continue; }
                PiiSummary found = CheckFile(path);
                if (found == null || !found.Notable) { Say("pick: skipped, no personal data in the file (" + SendRules.BareName(exe) + ")"); continue; }
                Say("pick: recorded for " + SendRules.BareName(exe) + (sure ? "" : " (guessed)"));
                string label = SendRules.Label(exe) + (sure ? "" : " ?");
                // 고른 프로그램이 지금 앞에 있으면 창 제목을 함께 적습니다(어느 사이트·대화방이었는지 짐작할 단서).
                string title = SendRules.BareName(ForegroundApp()) == SendRules.BareName(exe) ? SendRules.ShortTitle(ForegroundTitle()) : "";
                PiiMove m = Tracker == null ? null : Tracker.Log("pick", path, label + (title.Length > 0 ? " · " + title : ""), found.Describe(), found.Sensitive);
                Picks++;
                if (Alert != null) Alert(m, label + I18n.T("의 파일 선택 창에서 개인정보가 든 파일을 골랐습니다 — 올리거나 첨부했을 수 있습니다 / ") + found.Describe() + " / " + found.SampleText(4)
                    + (title.Length > 0 ? I18n.T(" / 그때 앞에 있던 창: ") + title : "") + (sure ? "" : I18n.T(" / 프로그램은 그때 앞에 있던 창으로 짐작한 것입니다")));
            }
        }

        /// <summary>
        /// 클립보드가 바뀌었을 때 화면 스레드가 내용을 읽어 넘겨줍니다. files는 복사된 파일(없으면 null), text는 복사된 글자(없으면 null).
        /// 글자는 검사만 하고 어디에도 저장하지 않습니다.
        /// </summary>
        public void OnClipboard(IList<string> files, string text, DateTime utcNow)
        {
            string key = files != null && files.Count > 0 ? "f:" + string.Join("|", new List<string>(files).ToArray()) : text != null ? "t:" + text.Length + ":" + text.GetHashCode() : "";
            lock (gate)
            {
                // 프로그램은 복사 한 번에 알림을 여러 번 보내기도 합니다.
                if (key == lastClipKey && (utcNow - lastClipAt).TotalSeconds < 3) return;
                lastClipKey = key; lastClipAt = utcNow;
            }
            string source = ForegroundApp();
            Say("clip: clipboard changed (" + (files != null && files.Count > 0 ? files.Count + " file(s)" : text != null ? "text, " + text.Length + " chars" : "other") + "), front=" + SendRules.BareName(source));
            Hold h = null;
            if (files != null && files.Count > 0)
            {
                int n = 0;
                foreach (string path in files)
                {
                    if (++n > 20) break;
                    if (!DocText.Supported(PathRules.Extension(path)) || Times(path) == null) continue;
                    PiiSummary found = CheckFile(path);
                    if (found == null || !found.Notable) continue;
                    if (Tracker != null) Tracker.Log("clip", path, "", found.Describe(), found.Sensitive);
                    Clips++;
                    if (h == null) { h = new Hold(); h.Path = path; h.Summary = found.Describe(); h.Sensitive = found.Sensitive; }
                }
            }
            else if (!string.IsNullOrEmpty(text) && text.Length <= 400000)
            {
                PiiSummary found = PiiRules.Scan(text);
                // 글자는 신분·금융 번호가 있을 때만 봅니다(전화번호·메일 주소 한두 개를 복사하는 것은 흔한 일).
                if (found.Sensitive > 0)
                {
                    h = new Hold(); h.Path = TextMark; h.Summary = found.Describe(); h.Sensitive = found.Sensitive;
                    if (Tracker != null) Tracker.Log("clip", TextMark, "", h.Summary, h.Sensitive);
                    Clips++;
                }
            }
            if (h != null) { h.At = utcNow; h.Source = SendRules.BareName(source); h.Key = key; }
            Say(h != null ? "clip: personal data found, holding" : "clip: no personal data, hold released");
            lock (gate) hold = h;       // 개인정보가 아닌 것이 복사되면 붙들고 있던 것은 놓습니다
        }

        /// <summary>이동 기록에서 '복사한 글자'를 가리키는 표시(파일 경로 자리에 들어감).</summary>
        public const string TextMark = "(text)";

        void PollHold(DateTime utcNow)
        {
            Hold h;
            lock (gate) h = hold;
            if (h == null) return;
            if ((utcNow - h.At).TotalMinutes > SendRules.ClipHoldMinutes) { lock (gate) if (hold == h) hold = null; return; }
            string app = SendRules.BareName(ForegroundApp());
            if (app.Length == 0 || app == h.Source || app == SelfName || h.Reported.Contains(app)) return;
            if (SendRules.Classify(app) == AppKind.Other && !AllApps)
            {
                if (app != lastFront) { lastFront = app; Say("hold: front=" + app + ", not a browser/messenger/mail/transfer program"); }
                return;
            }
            Say("hold: recorded for " + app);
            h.Reported.Add(app);
            string label = SendRules.Label(app);
            string title = SendRules.ShortTitle(ForegroundTitle());
            PiiMove m = Tracker == null ? null : Tracker.Log("clipuse", h.Path, label + (title.Length > 0 ? " · " + title : ""), h.Summary, h.Sensitive);
            if (Alert != null) Alert(m, I18n.T("개인정보를 복사한 채로 ") + label + I18n.T(" 창을 썼습니다 — 붙여 넣었는지는 알 수 없습니다 / ") + h.Summary);
        }
    }
}
