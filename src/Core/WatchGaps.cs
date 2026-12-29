// 실시간 감시가 변경 알림을 놓쳤을 수 있는 구간(공백)을 적어 두고, 잠잠해지면 그 폴더를 다시 훑어 메웁니다.
// 공백이 생기는 때: 변경이 한꺼번에 너무 많아 Windows가 알림을 버렸을 때(FileSystemWatcher 오류), 확인 대기 목록이 가득 찼을 때.
// 메우는 방법: 공백이 시작된 때(여유 1분)부터 만들어졌거나 고쳐진 파일을 그 폴더에서 다시 찾아 확인 대기 목록에 조금씩 넣습니다.
// 못 메우는 것: 같은 드라이브 안에서 옮겨 온 파일(만든 시각·고친 시각이 그대로임), 살필 파일 수 한도를 넘은 뒤쪽. 이것은 숨기지 않고 알림에 적습니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public class GapFile
    {
        public string Path;
        public DateTime WrittenUtc, CreatedUtc;
        public GapFile(string path, DateTime writtenUtc, DateTime createdUtc) { Path = path; WrittenUtc = writtenUtc; CreatedUtc = createdUtc; }
    }

    public class WatchGap
    {
        public string Root = "";
        /// <summary>개인정보 길목(보내기 폴더·USB) 쪽 공백인지, 새 파일 감시 쪽인지.</summary>
        public bool Pii;
        public DateTime StartUtc, LastHitUtc, SweptUtc;
        /// <summary>다시 훑은 뒤에 또 놓친 일이 생긴 때(있으면 한 번 더 훑음).</summary>
        public DateTime ReopenUtc = DateTime.MinValue;
        public bool Swept, Capped;
        /// <summary>훑는 중(여러 번에 나눠 훑으므로 그사이에도 다른 감시는 계속 돕니다).</summary>
        public bool Sweeping;
        public IEnumerator<GapFile> Walk;
        public int Examined, Found;
        /// <summary>훑는 동안 열지 못한 폴더 수(권한 없음 등). 그 안은 확인하지 못한 것입니다.</summary>
        public int Unopened;
        public readonly Queue<string> Todo = new Queue<string>();
        public string Key { get { return (Pii ? "p|" : "f|") + Root; } }
    }

    public class WatchGaps
    {
        public int MaxExamined = 200000;
        public int MarginSeconds = 60;
        readonly Dictionary<string, WatchGap> open = new Dictionary<string, WatchGap>(StringComparer.OrdinalIgnoreCase);
        readonly object gate = new object();

        public int Count { get { lock (gate) return open.Count; } }

        /// <summary>공백을 적습니다. 그 폴더에 새로 열린 공백이면 true(알림은 이때 한 번만).</summary>
        public bool Note(string root, bool pii, DateTime utcNow)
        {
            if (string.IsNullOrEmpty(root)) return false;
            lock (gate)
            {
                WatchGap g;
                string key = (pii ? "p|" : "f|") + root;
                if (open.TryGetValue(key, out g))
                {
                    g.LastHitUtc = utcNow;
                    if ((g.Swept || g.Sweeping) && g.ReopenUtc == DateTime.MinValue) g.ReopenUtc = utcNow;
                    return false;
                }
                g = new WatchGap();
                g.Root = root; g.Pii = pii; g.StartUtc = utcNow; g.LastHitUtc = utcNow;
                open[key] = g;
                return true;
            }
        }

        /// <summary>열려 있는 공백(사본).</summary>
        public List<WatchGap> Open() { lock (gate) return new List<WatchGap>(open.Values); }

        /// <summary>마지막으로 놓친 뒤 settleSeconds가 지나 다시 훑을 때가 됐는지.</summary>
        public bool Ready(WatchGap g, DateTime utcNow, int settleSeconds) { return !g.Swept && (g.Sweeping || (utcNow - g.LastHitUtc).TotalSeconds >= settleSeconds); }

        /// <summary>폴더의 파일 목록을 받아, 공백 구간에 만들어졌거나 고쳐진 것을 할 일에 담습니다. 한도를 넘으면 거기서 멈추고 Capped로 표시합니다.</summary>
        public void Sweep(WatchGap g, IEnumerable<GapFile> files, DateTime utcNow)
        {
            while (!SweepStep(g, delegate { return files; }, utcNow, 0)) { }
        }

        /// <summary>
        /// 조금씩 나눠 훑습니다: budgetMs 동안만 살피고 돌아옵니다(0이면 끝까지). 다 훑었으면 true.
        /// 큰 폴더를 훑는 동안에도 프로세스 감시 같은 다른 일이 멈추지 않게 하려는 것입니다.
        /// </summary>
        public bool SweepStep(WatchGap g, Func<IEnumerable<GapFile>> start, DateTime utcNow, int budgetMs)
        {
            if (g.Swept) return true;
            if (!g.Sweeping)
            {
                g.Examined = 0; g.Found = 0; g.Capped = false; g.Unopened = 0;
                g.Todo.Clear();
                IEnumerable<GapFile> files = start != null ? start() : null;
                g.Walk = files != null ? files.GetEnumerator() : null;
                g.Sweeping = true;
            }
            DateTime from = g.StartUtc.AddSeconds(-MarginSeconds);
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            bool more = g.Walk != null;
            while (more)
            {
                if (g.Examined >= MaxExamined) { g.Capped = true; break; }
                if (!g.Walk.MoveNext()) break;
                GapFile f = g.Walk.Current;
                g.Examined++;
                if (f.WrittenUtc >= from || f.CreatedUtc >= from) { g.Todo.Enqueue(f.Path); g.Found++; }
                if (budgetMs > 0 && sw.ElapsedMilliseconds >= budgetMs) return false;
            }
            if (g.Walk != null) { g.Walk.Dispose(); g.Walk = null; }
            g.Sweeping = false;
            g.Swept = true;
            g.SweptUtc = utcNow;
            return true;
        }

        /// <summary>할 일에서 room개까지 꺼냅니다(대기 목록에 자리가 난 만큼만 넣기 위해).</summary>
        public List<string> Feed(WatchGap g, int room)
        {
            List<string> list = new List<string>();
            while (room-- > 0 && g.Todo.Count > 0) list.Add(g.Todo.Dequeue());
            return list;
        }

        /// <summary>
        /// 다 메웠으면 공백을 닫고 true. 훑은 뒤에 또 놓친 일이 있었으면 그때부터 다시 여는 공백으로 바꾸고 false(again = true).
        /// </summary>
        public bool Close(WatchGap g, out bool again)
        {
            again = false;
            if (!g.Swept || g.Todo.Count > 0) return false;
            lock (gate)
            {
                if (g.ReopenUtc != DateTime.MinValue)
                {
                    g.StartUtc = g.ReopenUtc; g.LastHitUtc = g.ReopenUtc; g.ReopenUtc = DateTime.MinValue;
                    g.Swept = false;
                    again = true;
                    return false;
                }
                open.Remove(g.Key);
                return true;
            }
        }

        public void Clear()
        {
            lock (gate)
            {
                foreach (WatchGap g in open.Values) if (g.Walk != null) { try { g.Walk.Dispose(); } catch (Exception) { } g.Walk = null; }
                open.Clear();
            }
        }

        /// <summary>다 메운 뒤의 알림 글.</summary>
        public static string DoneText(WatchGap g)
        {
            string text = string.Format(I18n.T("변경 알림을 놓쳤을 수 있는 구간({0}~{1})에 생기거나 바뀐 파일 {2}개를 이 폴더에서 다시 찾아 점검합니다."),
                g.StartUtc.ToLocalTime().ToString("HH:mm:ss"), g.SweptUtc.ToLocalTime().ToString("HH:mm:ss"), g.Found);
            if (g.Capped) text += " " + string.Format(I18n.T("파일이 너무 많아 {0}개까지만 살폈습니다. 그 뒤쪽은 확인하지 못했습니다."), g.Examined);
            if (g.Unopened > 0) text += " " + string.Format(I18n.T("열지 못한 폴더 {0}개의 안은 확인하지 못했습니다."), g.Unopened);
            return text + " " + I18n.T("같은 드라이브 안에서 옮겨 온 파일은 시각이 그대로라 이 방법으로는 찾지 못합니다.");
        }
    }
}
