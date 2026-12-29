// 개인정보 이동 추적: 개인정보가 든 파일이 어디에 있고, 어디서 어디로 복사·이동됐는지 기록합니다.
// 파일 내용의 지문(SHA-256)으로 같은 파일인지 알아보므로, 이름을 바꿔 옮겨도 따라갑니다.
// 기록에는 경로·지문·가린 요약만 남기고 번호 자체는 남기지 않습니다. 기록 파일은 이 PC에만 있습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class PiiKnown
    {
        public string Path, Sha, Summary;
        public long Size;
        public int Sensitive, Total;
        public DateTime Seen;
        /// <summary>이 파일을 개인정보 파일로 본 검사 규칙의 판. 규칙이 바뀌면 예전 결과를 그대로 쓰지 않고 다시 읽습니다.</summary>
        public string Rules = "";
    }

    public class PiiMove
    {
        public DateTime When = DateTime.Now;
        /// <summary>pick 선택 창에서 고름 · clip 클립보드에 복사 · clipuse 복사한 채로 창 사용 · read 프로그램이 읽음 · copy 복사됨 · move 옮겨짐 · rename 이름 바뀜 · new 새로 생김 · change 내용 바뀜 · delete 지워짐 · drive+ 연결 · drive- 분리</summary>
        public string Kind;
        public string Path = "", From = "", Place = "", Summary = "";
        public int Sensitive;

        /// <summary>PC 밖으로 나가는 길목(USB·클라우드·지정 폴더)에서 일어난 일인가.</summary>
        public bool Outbound { get { return Place.Length > 0; } }
    }

    public class PiiTracker
    {
        public const int KeepMoves = 5000;
        public const int DeleteGraceSeconds = 8;
        readonly string indexPath, movesPath;
        readonly Dictionary<string, PiiKnown> known = new Dictionary<string, PiiKnown>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, KeyValuePair<PiiKnown, DateTime>> gone = new Dictionary<string, KeyValuePair<PiiKnown, DateTime>>(StringComparer.OrdinalIgnoreCase);
        readonly List<PiiMove> moves = new List<PiiMove>();
        readonly object gate = new object();
        bool dirty;

        public PiiTracker(string dataDir)
        {
            indexPath = dataDir == null ? null : System.IO.Path.Combine(dataDir, "pii-index.tsv");
            movesPath = dataDir == null ? null : System.IO.Path.Combine(dataDir, "pii-moves.tsv");
            Load();
        }

        public int KnownCount { get { lock (gate) return known.Count; } }

        public static string KindLabel(string kind)
        {
            switch (kind)
            {
                case "copy": return I18n.T("복사됨");
                case "move": return I18n.T("옮겨짐");
                case "rename": return I18n.T("이름 바뀜");
                case "new": return I18n.T("새로 생김");
                case "change": return I18n.T("내용 바뀜");
                case "delete": return I18n.T("지워짐");
                case "read": return I18n.T("프로그램이 읽음");
                case "pick": return I18n.T("선택 창에서 고름");
                case "clip": return I18n.T("클립보드에 복사");
                case "clipuse": return I18n.T("복사한 채로 창 사용");
                case "drive+": return I18n.T("드라이브 연결");
                case "drive-": return I18n.T("드라이브 분리");
                default: return kind ?? "";
            }
        }

        /// <summary>
        /// 개인정보가 든 파일을 본 순간을 알립니다. 무슨 일이 일어난 것인지 가려 기록하고 돌려줍니다(달라진 것이 없으면 null).
        /// exists: 그 경로에 파일이 아직 있는지 묻는 함수(원본이 남아 있으면 복사, 없으면 이동).
        /// </summary>
        public PiiMove Observe(string path, string sha, long size, PiiSummary found, string place, Func<string, bool> exists)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(sha) || found == null) return null;
            lock (gate)
            {
                PiiKnown have;
                PiiMove m = new PiiMove();
                m.Path = path; m.Place = place ?? ""; m.Summary = found.Describe(); m.Sensitive = found.Sensitive;
                // 방금 사라졌다가 같은 자리에 다시 생긴 파일(Office가 저장할 때 이렇게 합니다)은 지워진 것이 아닙니다.
                KeyValuePair<PiiKnown, DateTime> back;
                if (!known.ContainsKey(path) && gone.TryGetValue(path, out back)) { known[path] = back.Key; gone.Remove(path); }
                if (known.TryGetValue(path, out have))
                {
                    if (have.Sha == sha) { have.Seen = DateTime.Now; return null; }
                    have.Sha = sha; have.Size = size; have.Summary = m.Summary; have.Sensitive = found.Sensitive; have.Total = found.Total; have.Seen = DateTime.Now;
                    have.Rules = PiiRules.RulesVersion;
                    dirty = true;
                    // PC 안에서 고쳐 저장한 것은 이동이 아니므로 기록하지 않습니다. 나가는 길목에 있는 파일이 바뀐 것만 남깁니다.
                    if (m.Place.Length == 0) return null;
                    m.Kind = "change";
                    Add(m);
                    return m;
                }
                else
                {
                    // 같은 내용의 파일을 이미 알고 있으면 거기서 온 것: 원본이 없어졌으면 이동, 남아 있으면 복사
                    string from = null;
                    bool moved = false;
                    foreach (KeyValuePair<string, KeyValuePair<PiiKnown, DateTime>> g in gone)
                        if (g.Value.Key.Sha == sha) { from = g.Key; moved = true; break; }
                    if (from == null)
                        foreach (PiiKnown k in known.Values)
                        {
                            if (k.Sha != sha) continue;
                            bool still = exists == null || exists(k.Path);
                            if (!still) { from = k.Path; moved = true; break; }
                            if (from == null) from = k.Path;
                        }
                    if (from != null)
                    {
                        m.Kind = !moved ? "copy" : SameFolder(from, path) ? "rename" : "move";
                        m.From = from;
                        if (moved) { known.Remove(from); gone.Remove(from); }
                    }
                    else m.Kind = "new";
                }
                PiiKnown k2 = new PiiKnown();
                k2.Path = path; k2.Sha = sha; k2.Size = size; k2.Summary = m.Summary; k2.Sensitive = found.Sensitive; k2.Total = found.Total; k2.Seen = DateTime.Now; k2.Rules = PiiRules.RulesVersion;
                known[path] = k2;
                Add(m);
                return m;
            }
        }

        static bool SameFolder(string a, string b)
        {
            int i = a.LastIndexOfAny(new char[] { '\\', '/' }), j = b.LastIndexOfAny(new char[] { '\\', '/' });
            return i >= 0 && i == j && string.Compare(a, 0, b, 0, i, StringComparison.OrdinalIgnoreCase) == 0;
        }

        /// <summary>알던 파일이 사라졌습니다. 곧바로 다른 곳에 같은 내용이 나타나면 '옮겨짐'이므로 잠깐 기다렸다가 기록합니다.</summary>
        public void Deleted(string path)
        {
            lock (gate)
            {
                PiiKnown have;
                if (!known.TryGetValue(path, out have)) return;
                known.Remove(path);
                gone[path] = new KeyValuePair<PiiKnown, DateTime>(have, DateTime.UtcNow);
                dirty = true;
            }
        }

        /// <summary>기다리던 '지워짐'을 확정해 기록합니다. 감시 중에 몇 초마다 부릅니다.</summary>
        public List<PiiMove> Flush(DateTime utcNow)
        {
            List<PiiMove> done = new List<PiiMove>();
            lock (gate)
            {
                List<string> due = new List<string>();
                foreach (KeyValuePair<string, KeyValuePair<PiiKnown, DateTime>> g in gone)
                    if ((utcNow - g.Value.Value).TotalSeconds >= DeleteGraceSeconds) due.Add(g.Key);
                foreach (string path in due)
                {
                    PiiKnown k = gone[path].Key;
                    gone.Remove(path);
                    PiiMove m = new PiiMove();
                    m.Kind = "delete"; m.Path = path; m.Summary = k.Summary; m.Sensitive = k.Sensitive;
                    Add(m);
                    done.Add(m);
                }
                if (dirty) Save();
            }
            return done;
        }

        /// <summary>파일 이동이 아닌 흔적(선택 창에서 고름, 클립보드에 복사 …)을 기록에 남깁니다. place가 있으면 '나가는 곳'으로 봅니다.</summary>
        public PiiMove Log(string kind, string path, string place, string summary, int sensitive) { return Log(kind, path, place, summary, sensitive, DateTime.Now); }

        /// <summary>알아 둔 개인정보 파일인지(경로로 찾음). 아니면 null.</summary>
        public PiiKnown Find(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            lock (gate) { PiiKnown k; return known.TryGetValue(path, out k) ? k : null; }
        }

        public List<string> KnownPaths()
        {
            lock (gate) return new List<string>(known.Keys);
        }

        public PiiMove Log(string kind, string path, string place, string summary, int sensitive, DateTime when)
        {
            lock (gate)
            {
                PiiMove m = new PiiMove();
                m.When = when;
                m.Kind = kind; m.Path = path ?? ""; m.Place = place ?? ""; m.Summary = summary ?? ""; m.Sensitive = sensitive;
                Add(m);
                return m;
            }
        }

        /// <summary>문서 폴더를 훑어 '알아 둔 목록'을 만든 마지막 시각(없으면 MinValue). 감시를 켤 때마다 다시 훑지 않으려고 적어 둡니다.</summary>
        public DateTime LastInventory()
        {
            try
            {
                string p = indexPath == null ? null : System.IO.Path.Combine(System.IO.Path.GetDirectoryName(indexPath), "pii-inventory.txt");
                DateTime t;
                if (p != null && File.Exists(p) && DateTime.TryParse(File.ReadAllText(p).Trim(), null, System.Globalization.DateTimeStyles.RoundtripKind, out t)) return t;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return inventoryAt;
        }

        public void MarkInventory(DateTime when)
        {
            inventoryAt = when;
            try
            {
                if (indexPath != null) File.WriteAllText(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(indexPath), "pii-inventory.txt"), when.ToString("o"));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        DateTime inventoryAt = DateTime.MinValue;

        public void Drive(bool connected, string label)
        {
            lock (gate)
            {
                PiiMove m = new PiiMove();
                m.Kind = connected ? "drive+" : "drive-"; m.Path = label ?? ""; m.Place = label ?? "";
                Add(m);
                Save();
            }
        }

        /// <summary>검사 결과로 '어디에 무엇이 있는지'를 갱신합니다(이동 기록은 남기지 않음). roots 아래에서 더는 없는 파일은 뺍니다.</summary>
        public void Inventory(IList<string> roots, IList<PiiKnown> found, Func<string, bool> exists)
        {
            lock (gate)
            {
                List<string> drop = new List<string>();
                foreach (PiiKnown k in known.Values)
                    foreach (string root in roots)
                        if (PathRules.IsUnder(k.Path, root) && exists != null && !exists(k.Path)) { drop.Add(k.Path); break; }
                foreach (string p in drop) known.Remove(p);
                foreach (PiiKnown k in found) known[k.Path] = k;
                Save();
            }
        }

        /// <summary>이 지문의 파일을 알아 둔 목록에서 뺍니다('개인정보 아님'으로 확인했을 때). 뺀 수를 돌려줍니다.</summary>
        public int Forget(string sha)
        {
            if (string.IsNullOrEmpty(sha)) return 0;
            lock (gate)
            {
                List<string> drop = new List<string>();
                foreach (PiiKnown k in known.Values) if (string.Equals(k.Sha, sha, StringComparison.OrdinalIgnoreCase)) drop.Add(k.Path);
                foreach (string p in drop) known.Remove(p);
                if (drop.Count > 0) Save();
                return drop.Count;
            }
        }

        /// <summary>최근 기록부터.</summary>
        public List<PiiMove> Recent(int max)
        {
            lock (gate)
            {
                List<PiiMove> list = new List<PiiMove>();
                for (int i = moves.Count - 1; i >= 0 && list.Count < max; i--) list.Add(moves[i]);
                return list;
            }
        }

        public void Clear()
        {
            lock (gate) { moves.Clear(); Save(); }
        }

        void Add(PiiMove m)
        {
            moves.Add(m);
            if (moves.Count > KeepMoves) moves.RemoveRange(0, moves.Count - KeepMoves);
            dirty = true;
        }

        static string Esc(string s) { return (s ?? "").Replace("\t", " ").Replace("\r", " ").Replace("\n", " "); }

        public void Save()
        {
            lock (gate)
            {
                dirty = false;
                if (indexPath == null) return;
                try
                {
                    StringBuilder sb = new StringBuilder();
                    foreach (PiiKnown k in known.Values)
                        sb.Append(Esc(k.Path)).Append('\t').Append(k.Sha).Append('\t').Append(k.Size).Append('\t').Append(k.Sensitive).Append('\t').Append(k.Total).Append('\t')
                          .Append(k.Seen.ToString("yyyy-MM-dd HH:mm:ss")).Append('\t').Append(Esc(k.Summary)).Append('\t').Append(k.Rules ?? "").Append("\r\n");
                    File.WriteAllText(indexPath, sb.ToString(), new UTF8Encoding(false));
                    sb.Length = 0;
                    foreach (PiiMove m in moves)
                        sb.Append(m.When.ToString("yyyy-MM-dd HH:mm:ss")).Append('\t').Append(m.Kind).Append('\t').Append(Esc(m.Path)).Append('\t').Append(Esc(m.From)).Append('\t')
                          .Append(Esc(m.Place)).Append('\t').Append(m.Sensitive).Append('\t').Append(Esc(m.Summary)).Append("\r\n");
                    File.WriteAllText(movesPath, sb.ToString(), new UTF8Encoding(false));
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        void Load()
        {
            if (indexPath == null) return;
            try
            {
                if (File.Exists(indexPath))
                    foreach (string line in File.ReadAllLines(indexPath, Encoding.UTF8))
                    {
                        string[] f = line.Split('\t');
                        if (f.Length < 7) continue;
                        PiiKnown k = new PiiKnown();
                        k.Path = f[0]; k.Sha = f[1]; long.TryParse(f[2], out k.Size); int.TryParse(f[3], out k.Sensitive); int.TryParse(f[4], out k.Total);
                        DateTime.TryParse(f[5], out k.Seen); k.Summary = f[6];
                        k.Rules = f.Length > 7 ? f[7] : "";     // 예전 판이 남긴 줄에는 없음: 다음 알아 두기 때 다시 읽습니다
                        known[k.Path] = k;
                    }
                if (File.Exists(movesPath))
                    foreach (string line in File.ReadAllLines(movesPath, Encoding.UTF8))
                    {
                        string[] f = line.Split('\t');
                        if (f.Length < 7) continue;
                        PiiMove m = new PiiMove();
                        DateTime.TryParse(f[0], out m.When); m.Kind = f[1]; m.Path = f[2]; m.From = f[3]; m.Place = f[4]; int.TryParse(f[5], out m.Sensitive); m.Summary = f[6];
                        moves.Add(m);
                    }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
