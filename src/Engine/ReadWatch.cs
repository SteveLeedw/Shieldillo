// 파일 읽기 감사 기록을 읽어, 브라우저·메신저·메일·전송 프로그램이 개인정보 파일을 읽은 것을 이동 기록에 남깁니다.
// 끌어다 놓아 올린 파일, 메일에 첨부한 파일, 메신저로 보낸 파일도 그 프로그램이 파일을 "읽는" 단계에서 잡힙니다.
// 읽었다는 것까지 알 수 있습니다. 읽은 뒤 실제로 내보냈는지는 이 기록에 없습니다.
using System;
using System.Collections.Generic;
using System.IO;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.Engine
{
    public class ReadWatch
    {
        public PiiTracker Tracker;
        public bool AllApps;
        public Action<PiiMove, string> Alert;
        public Action<string> Trace;
        public string SelfName = "shieldillo";
        /// <summary>(그 시각 뒤의 읽기 기록, 권한이 없어 못 읽었는지)</summary>
        public Func<DateTime, KeyValuePair<List<ReadEvent>, bool>> Events = DefaultEvents;
        public Func<string> FrontApp = Foreground.ProcessName;
        public Func<string> FrontTitle = Foreground.Title;
        public int Reads;
        public bool Denied;

        readonly string stampPath;
        DateTime last;
        readonly Dictionary<string, DateTime> recent = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        static KeyValuePair<List<ReadEvent>, bool> DefaultEvents(DateTime since)
        {
            bool denied;
            List<ReadEvent> list = ReadAudit.EventsSince(since, out denied);
            return new KeyValuePair<List<ReadEvent>, bool>(list, denied);
        }

        /// <summary>dataDir에 마지막으로 읽은 시각을 적어 둡니다. 감시가 꺼져 있던 동안의 읽기도 다음에 켤 때 이어서 읽습니다(최대 lookbackDays일).</summary>
        public ReadWatch(string dataDir, DateTime now, int lookbackDays)
        {
            stampPath = dataDir == null ? null : Path.Combine(dataDir, "read-audit-last.txt");
            last = now.AddDays(-lookbackDays);
            try
            {
                DateTime t;
                if (stampPath != null && File.Exists(stampPath) && DateTime.TryParse(File.ReadAllText(stampPath).Trim(), null, System.Globalization.DateTimeStyles.RoundtripKind, out t) && t > last && t <= now) last = t;
            }
            catch (Exception) { }
        }

        void Say(string line)
        {
            Action<string> t = Trace;
            if (t != null) try { t(DateTime.Now.ToString("HH:mm:ss") + " " + line); } catch { }
        }

        public void Poll(DateTime now)
        {
            if (Tracker == null) return;
            KeyValuePair<List<ReadEvent>, bool> got = Events(last);
            Denied = got.Value;
            if (Denied) return;
            DateTime newest = last;
            foreach (ReadEvent e in got.Key)
            {
                if (e.When > newest) newest = e.When;
                PiiKnown known = Tracker.Find(e.Path);
                if (known == null) continue;                               // 우리가 아는 개인정보 파일이 아님(다른 용도의 감사 기록)
                string app = SendRules.BareName(e.Process);
                if (!ReadRules.Worth(e.Process, AllApps, SelfName)) { Say("read: skipped, " + app + (ReadRules.IsQuiet(e.Process, SelfName) ? " (scanner/indexer/shell/self)" : " (not a browser/messenger/mail/transfer program)")); continue; }
                string key = app + "|" + e.Path;
                DateTime before;
                if (recent.TryGetValue(key, out before) && Math.Abs((e.When - before).TotalSeconds) < ReadRules.SameReadSeconds) { recent[key] = e.When; continue; }
                recent[key] = e.When;
                string label = SendRules.Label(e.Process);
                // 방금 일어난 읽기이고 그 프로그램이 지금 앞에 있으면, 창 제목을 함께 적습니다(어느 사이트·대화방이었는지 짐작할 단서).
                string title = "";
                if ((now - e.When).TotalSeconds < 20 && SendRules.BareName(FrontApp()) == app) title = SendRules.ShortTitle(FrontTitle());
                PiiMove m = Tracker.Log("read", e.Path, label + (title.Length > 0 ? " · " + title : ""), known.Summary, known.Sensitive, e.When);
                Reads++;
                Say("read: recorded for " + app);
                if (Alert != null) Alert(m, label + I18n.T("이(가) 개인정보가 든 파일을 읽었습니다 — 올리거나 첨부하거나 보냈을 수 있습니다 / ") + known.Summary + (title.Length > 0 ? I18n.T(" / 그때 앞에 있던 창: ") + title : ""));
            }
            if (newest > last)
            {
                last = newest;
                try { if (stampPath != null) File.WriteAllText(stampPath, last.ToString("o")); } catch (Exception) { }
            }
            if (recent.Count > 2000) recent.Clear();
        }
    }
}
