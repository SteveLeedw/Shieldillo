// 개인정보 파일 '알아 두기'가 지난번에 확인해서 개인정보가 없던 파일을 기억해 둡니다(경로·크기·고친 시각만, 내용은 담지 않음).
// 크기와 고친 시각이 그대로면 다시 읽지 않아서, 두 번째부터는 바뀐 파일만 확인합니다.
// 끝까지 읽은 파일만 '없음'으로 기억합니다. 일부만 읽은 파일(암호 걸림, 글자 없는 PDF, 너무 긴 글 …)은 '일부만 읽음'으로 따로 기억해서,
// 다시 읽지는 않되 매번 "확인을 다 하지 못한 문서"로 세고 까닭을 보여 줍니다(전에는 '없음'으로 기억해 다음부터 정상처럼 건너뛰었음).
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class ScanCache
    {
        public const int MaxEntries = 300000;
        readonly string file, stamp;
        readonly Dictionary<string, long[]> clean = new Dictionary<string, long[]>(StringComparer.OrdinalIgnoreCase);
        /// <summary>일부만 읽은 파일: 경로 → 까닭(한글 원문). 크기·고친 시각은 clean과 같은 모양으로 partialStamp에.</summary>
        readonly Dictionary<string, string> partialNote = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> unread = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, long[]> partialStamp = new Dictionary<string, long[]>(StringComparer.OrdinalIgnoreCase);
        readonly object gate = new object();
        bool dirty;
        DateTime lastSave = DateTime.UtcNow;

        /// <summary>stamp: 검사 규칙의 판. 규칙이 바뀌면 예전에 '없음'이던 파일도 다시 봐야 하므로, 판이 다르면 빈 채로 시작합니다.</summary>
        public ScanCache(string file, string stamp)
        {
            this.file = file; this.stamp = stamp ?? "";
            try
            {
                if (file == null || !File.Exists(file)) return;
                using (StreamReader r = new StreamReader(file, Encoding.UTF8))
                {
                    string head = r.ReadLine();
                    // v1(일부만 읽은 것도 '없음'으로 적던 예전 모양)은 읽지 않고 처음부터 다시 봅니다.
                    if (head != "v2\t" + this.stamp) return;
                    string line;
                    while ((line = r.ReadLine()) != null)
                    {
                        string[] p = line.Split('\t');
                        long size, ticks;
                        if (p.Length != 5 || !long.TryParse(p[0], out size) || !long.TryParse(p[1], out ticks) || p[4].Length == 0) continue;
                        if (p[2] == "p" || p[2] == "u") { partialStamp[p[4]] = new long[] { size, ticks }; partialNote[p[4]] = p[3]; if (p[2] == "u") unread.Add(p[4]); }
                        else clean[p[4]] = new long[] { size, ticks };
                    }
                }
            }
            catch (IOException) { clean.Clear(); partialStamp.Clear(); partialNote.Clear(); unread.Clear(); }
            catch (UnauthorizedAccessException) { clean.Clear(); partialStamp.Clear(); partialNote.Clear(); unread.Clear(); }
        }

        public int Count { get { lock (gate) return clean.Count + partialStamp.Count; } }
        public int PartialCount { get { lock (gate) return partialStamp.Count; } }

        /// <summary>지난번에 일부만 읽었고 그 뒤로 그대로인 파일이면 true와 그때의 까닭.</summary>
        public bool IsPartial(string path, long size, DateTime modifiedUtc, out string note)
        {
            bool none;
            return IsPartial(path, size, modifiedUtc, out note, out none);
        }

        /// <summary>nothingRead: 그때 한 글자도 읽지 못했던 문서(암호·손상 등)면 true.</summary>
        public bool IsPartial(string path, long size, DateTime modifiedUtc, out string note, out bool nothingRead)
        {
            lock (gate)
            {
                long[] v;
                note = null; nothingRead = false;
                if (!partialStamp.TryGetValue(path, out v) || v[0] != size || v[1] != modifiedUtc.Ticks) return false;
                partialNote.TryGetValue(path, out note);
                nothingRead = unread.Contains(path);
                return true;
            }
        }

        /// <summary>일부만 읽었고 그 범위에서는 개인정보가 없던 파일. note: 다 읽지 못한 까닭(한글 원문).</summary>
        public void MarkPartial(string path, long size, DateTime modifiedUtc, string note) { MarkPartial(path, size, modifiedUtc, note, false); }

        public void MarkPartial(string path, long size, DateTime modifiedUtc, string note, bool nothingRead)
        {
            lock (gate)
            {
                if (nothingRead) unread.Add(path); else unread.Remove(path);
                if (clean.Count + partialStamp.Count >= MaxEntries && !partialStamp.ContainsKey(path)) return;
                clean.Remove(path);
                partialStamp[path] = new long[] { size, modifiedUtc.Ticks };
                partialNote[path] = (note ?? "").Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' ');
                dirty = true;
            }
        }

        public bool IsClean(string path, long size, DateTime modifiedUtc)
        {
            lock (gate)
            {
                long[] v;
                return clean.TryGetValue(path, out v) && v[0] == size && v[1] == modifiedUtc.Ticks;
            }
        }

        public void MarkClean(string path, long size, DateTime modifiedUtc)
        {
            lock (gate)
            {
                if (clean.Count + partialStamp.Count >= MaxEntries && !clean.ContainsKey(path)) return;
                partialStamp.Remove(path); partialNote.Remove(path); unread.Remove(path);
                clean[path] = new long[] { size, modifiedUtc.Ticks };
                dirty = true;
            }
        }

        public void Forget(string path) { lock (gate) { bool a = clean.Remove(path), b = partialStamp.Remove(path); partialNote.Remove(path); unread.Remove(path); if (a || b) dirty = true; } }

        /// <summary>오래 걸리는 훑기 도중에도 가끔 저장해 둡니다(중간에 꺼져도 다음에 이어서 하도록).</summary>
        public void SaveIfDue(DateTime utcNow, int everySeconds)
        {
            if (dirty && (utcNow - lastSave).TotalSeconds >= everySeconds) Save();
        }

        public void Save()
        {
            if (file == null) return;
            lock (gate)
            {
                try
                {
                    string tmp = file + ".tmp";
                    using (StreamWriter w = new StreamWriter(tmp, false, new UTF8Encoding(false)))
                    {
                        // 한 줄: 크기, 고친 시각, 상태(c 끝까지 읽고 없음 / p 일부만 읽음 / u 읽지 못함), 까닭, 경로
                        w.Write("v2\t" + stamp + "\n");
                        foreach (KeyValuePair<string, long[]> e in clean)
                        {
                            if (e.Key.IndexOf('\t') >= 0 || e.Key.IndexOf('\n') >= 0) continue;
                            w.Write(e.Value[0]); w.Write('\t'); w.Write(e.Value[1]); w.Write("\tc\t\t"); w.Write(e.Key); w.Write('\n');
                        }
                        foreach (KeyValuePair<string, long[]> e in partialStamp)
                        {
                            if (e.Key.IndexOf('\t') >= 0 || e.Key.IndexOf('\n') >= 0) continue;
                            string note; partialNote.TryGetValue(e.Key, out note);
                            w.Write(e.Value[0]); w.Write('\t'); w.Write(e.Value[1]); w.Write(unread.Contains(e.Key) ? "\tu\t" : "\tp\t"); w.Write(note ?? ""); w.Write('\t'); w.Write(e.Key); w.Write('\n');
                        }
                    }
                    if (File.Exists(file)) File.Delete(file);
                    File.Move(tmp, file);
                    dirty = false; lastSave = DateTime.UtcNow;
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }
}
