// 개인정보 파일 점검: 고른 폴더의 문서를 읽어 개인정보가 든 파일을 찾습니다. 읽기만 하고 아무것도 바꾸지 않습니다.
// 클라우드에만 있는 파일(아직 내려받지 않은 OneDrive 파일 등)은 읽으면 내려받게 되므로 건너뜁니다.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.Engine
{
    public class PiiFile
    {
        public string Path;
        public long Size;
        public DateTime Modified;
        public PiiSummary Found;
        public string Note;
        public Place Place;          // 클라우드 동기화 폴더·이동식 드라이브 안에 있으면 그 장소
        public string Sha;           // 내용의 지문(검사가 끝난 뒤 채움). 못 읽었으면 null
    }

    /// <summary>끝까지 확인하지 못한 문서 하나(경로와 까닭). 화면에서 "어떤 문서를 왜 못 읽었는지" 보여 주는 데 씁니다. 저장하지 않습니다.</summary>
    public class PiiIncomplete
    {
        public const string Partial = "partial", Unreadable = "unreadable", TooBig = "toobig", Cloud = "cloud";
        public string Path, Kind, Note;
        public PiiIncomplete(string path, string kind, string note) { Path = path; Kind = kind; Note = note ?? ""; }
    }

    public class PiiScanResult
    {
        /// <summary>끝까지 확인하지 못한 문서(일부만 읽음·읽지 못함·너무 큼·클라우드에만 있음). 많으면 앞의 MaxIncomplete개만 담고 개수는 위 숫자들이 정확합니다.</summary>
        public readonly List<PiiIncomplete> Incomplete = new List<PiiIncomplete>();
        public const int MaxIncomplete = 3000;
        public void AddIncomplete(string path, string kind, string note) { if (Incomplete.Count < MaxIncomplete) Incomplete.Add(new PiiIncomplete(path, kind, note)); }
        /// <summary>끝까지 확인하지 못한 문서 수.</summary>
        public int IncompleteCount { get { return Partial + Unreadable + TooBig + CloudOnly; } }
        /// <summary>방금 확인한 파일이 일부만 읽혔으면 그 까닭(한글 원문), 아니면 null. 알아 두기의 기억에 적는 데 씁니다.</summary>
        public string LastPartialNote;
        public bool LastUnread;
        public readonly List<PiiFile> Files = new List<PiiFile>();
        public readonly List<string> Roots = new List<string>();
        public int Folders, Scanned, CloudOnly, TooBig, Unreadable, Partial;
        /// <summary>글자가 아니라 깨진 값이어서 검사하지 않은 파일 수.</summary>
        public int NotText;
        /// <summary>쓰는 사람이 '개인정보 아님'으로 확인해 둔 파일이어서 결과에서 뺀 수.</summary>
        public int Confirmed;
        /// <summary>지난번과 같아서 다시 읽지 않은 파일 수(알아 두기에서만).</summary>
        public int Skipped;
        /// <summary>지난번에 알아 둔 그대로여서 다시 읽지 않은 개인정보 파일.</summary>
        public readonly List<PiiKnown> Reused = new List<PiiKnown>();
        /// <summary>확장자별 [파일 수, 걸린 초, 바이트, 개인정보 파일 수]. 어디에서 시간이 들고 어디에서 많이 나오는지 보려고 셉니다.</summary>
        public readonly Dictionary<string, double[]> ByExt = new Dictionary<string, double[]>(StringComparer.OrdinalIgnoreCase);
        public string SlowExt = "";
        public long SlowBytes;
        public double SlowSeconds;
        public bool Cancelled;
        public double Seconds;
        public DateTime When = DateTime.Now;
    }

    public class PiiScanner
    {
        // 개발 도구가 만드는 폴더는 문서가 아니라 부품 파일이 수만 개씩 들어 있어 건너뜁니다.
        static readonly string[] SkipDirs = { "node_modules", ".git", ".svn", "__pycache__", ".venv", "venv", ".gradle", ".nuget", ".cargo", ".rustup" };
        const FileAttributes CloudOnlyMask = FileAttributes.Offline | (FileAttributes)0x00040000 | (FileAttributes)0x00400000;

        /// <summary>기본 검사 폴더: 문서, 바탕 화면, 다운로드.</summary>
        public static List<string> DefaultRoots()
        {
            List<string> list = new List<string>();
            string[] dirs = {
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Native.DownloadsFolder()
            };
            foreach (string d in dirs)
            {
                if (string.IsNullOrEmpty(d) || !Directory.Exists(d)) continue;
                bool dup = false;
                foreach (string have in list) if (PathRules.IsUnder(d, have)) dup = true;
                if (!dup) list.Add(d);
            }
            return list;
        }

        public static bool IsCloudOnly(FileAttributes a) { return (a & CloudOnlyMask) != 0; }

        /// <summary>있으면: 지난번에 개인정보가 없던 파일(크기·고친 시각이 그대로)은 다시 읽지 않습니다.</summary>
        public ScanCache Cache;
        /// <summary>있으면: 이미 알아 둔 개인정보 파일(크기가 같고 그 뒤로 고치지 않음)은 다시 읽지 않고 그대로 씁니다.</summary>
        public Func<string, PiiKnown> KnownLookup;

        public PiiScanResult Run(IList<string> roots, string skipUnder, Func<bool> cancelled, Action<string, int, int> progress)
        {
            PiiScanResult r = new PiiScanResult();
            Stopwatch sw = Stopwatch.StartNew();
            List<Place> places = Places.Cloud();
            places.AddRange(Places.Removable());
            foreach (string root in roots)
            {
                r.Roots.Add(root);
                Stack<string> stack = new Stack<string>();
                stack.Push(root);
                while (stack.Count > 0)
                {
                    if (cancelled != null && cancelled()) { r.Cancelled = true; break; }
                    string dir = stack.Pop();
                    r.Folders++;
                    try
                    {
                        foreach (string sub in Directory.EnumerateDirectories(dir))
                        {
                            string name = System.IO.Path.GetFileName(sub);
                            if (Array.IndexOf(SkipDirs, name.ToLowerInvariant()) >= 0) continue;
                            if (!string.IsNullOrEmpty(skipUnder) && PathRules.IsUnder(sub, skipUnder)) continue;
                            FileAttributes a = File.GetAttributes(sub);
                            if ((a & FileAttributes.ReparsePoint) != 0 && (a & CloudOnlyMask) == 0 && (a & FileAttributes.Directory) != 0 && IsLink(sub)) continue;
                            stack.Push(sub);
                        }
                        foreach (string file in Directory.EnumerateFiles(dir))
                        {
                            if (cancelled != null && cancelled()) { r.Cancelled = true; break; }
                            if (!DocText.Supported(System.IO.Path.GetExtension(file))) continue;
                            if (progress != null) progress(file, r.Scanned, r.Files.Count);
                            FileInfo fi = null;
                            if (Cache != null || KnownLookup != null)
                            {
                                try { fi = new FileInfo(file); if (!fi.Exists) continue; }
                                catch (IOException) { fi = null; }
                                catch (UnauthorizedAccessException) { fi = null; }
                                catch (NotSupportedException) { fi = null; }
                            }
                            if (fi != null && Cache != null && Cache.IsClean(file, fi.Length, fi.LastWriteTimeUtc)) { r.Skipped++; continue; }
                            // 지난번에 일부만 읽었고 그대로인 파일: 다시 읽지는 않지만 "다 확인하지 못한 문서"로 이번에도 셉니다.
                            string oldNote;
                            bool oldUnread;
                            if (fi != null && Cache != null && Cache.IsPartial(file, fi.Length, fi.LastWriteTimeUtc, out oldNote, out oldUnread))
                            {
                                r.Skipped++;
                                if (oldUnread) r.Unreadable++; else r.Partial++;
                                r.AddIncomplete(file, oldUnread ? PiiIncomplete.Unreadable : PiiIncomplete.Partial, oldNote);
                                continue;
                            }
                            if (fi != null && KnownLookup != null)
                            {
                                PiiKnown k = KnownLookup(file);
                                // 같은 규칙으로 본 결과일 때만 다시 씁니다(규칙이 바뀐 뒤에는 예전에 개인정보로 본 파일도 다시 읽음).
                                if (k != null && k.Rules == PiiRules.RulesVersion && k.Size == fi.Length && fi.LastWriteTime <= k.Seen) { r.Reused.Add(k); r.Skipped++; continue; }
                            }
                            long t0 = sw.ElapsedTicks;
                            int scannedBefore = r.Scanned;
                            r.LastPartialNote = null; r.LastUnread = false;
                            PiiFile f = CheckFile(file, r, places);
                            if (r.Scanned > scannedBefore)
                            {
                                double took = (sw.ElapsedTicks - t0) / (double)Stopwatch.Frequency;
                                string ext = System.IO.Path.GetExtension(file).ToLowerInvariant();
                                long bytes = 0;
                                try { bytes = fi != null ? fi.Length : new FileInfo(file).Length; } catch (IOException) { } catch (UnauthorizedAccessException) { }
                                double[] e;
                                if (!r.ByExt.TryGetValue(ext, out e)) r.ByExt[ext] = e = new double[4];
                                e[0]++; e[1] += took; e[2] += bytes; if (f != null) e[3]++;
                                if (took > r.SlowSeconds) { r.SlowSeconds = took; r.SlowExt = ext; r.SlowBytes = bytes; }
                            }
                            if (f != null) r.Files.Add(f);
                            else if (Cache != null && fi != null && (r.Scanned > scannedBefore || r.LastUnread))
                            {
                                // 끝까지 읽고 없었을 때만 '없음'으로 기억합니다. 일부만 읽었으면 그 사실과 까닭을 기억합니다.
                                if (r.LastPartialNote == null) Cache.MarkClean(file, fi.Length, fi.LastWriteTimeUtc);
                                else Cache.MarkPartial(file, fi.Length, fi.LastWriteTimeUtc, r.LastPartialNote, r.LastUnread);
                                Cache.SaveIfDue(DateTime.UtcNow, 60);
                            }
                        }
                    }
                    catch (UnauthorizedAccessException) { r.Unreadable++; }
                    catch (IOException) { r.Unreadable++; }
                }
                if (r.Cancelled) break;
            }
            r.Files.Sort(delegate(PiiFile x, PiiFile y)
            {
                int c = y.Found.Sensitive.CompareTo(x.Found.Sensitive);
                return c != 0 ? c : y.Found.Total.CompareTo(x.Found.Total);
            });
            r.Seconds = sw.Elapsed.TotalSeconds;
            return r;
        }

        /// <summary>연결 지점(다른 폴더를 가리키는 폴더)인가. 같은 곳을 두 번 돌지 않으려고 건너뜁니다.</summary>
        static bool IsLink(string dir)
        {
            try { return (new DirectoryInfo(dir).Attributes & FileAttributes.ReparsePoint) != 0 && !Directory.Exists(System.IO.Path.Combine(dir, "desktop.ini")); }
            catch (Exception) { return true; }
        }

        /// <summary>파일 하나를 검사합니다. 알릴 만한 개인정보가 없으면 null. counters가 있으면 건너뛴 까닭을 셉니다.</summary>
        /// <summary>검사에서 찾은 파일의 지문을 계산해 '알아 둔 목록'에 넣을 모양으로 돌려줍니다(번호는 담지 않음).</summary>
        /// <summary>문서 몇 개만 다시 읽습니다(다 확인하지 못한 문서를, 열어 둔 프로그램을 닫은 뒤 다시 볼 때).</summary>
        public static PiiScanResult Recheck(IList<string> files, Func<bool> cancelled, Action<string, int, int> progress)
        {
            PiiScanResult r = new PiiScanResult();
            Stopwatch sw = Stopwatch.StartNew();
            List<Place> places = Places.Cloud();
            places.AddRange(Places.Removable());
            foreach (string file in files)
            {
                if (cancelled != null && cancelled()) { r.Cancelled = true; break; }
                if (progress != null) progress(file, r.Scanned, r.Files.Count);
                try
                {
                    if (!File.Exists(file)) continue;       // 그사이 지워진 문서는 목록에서 빠집니다
                    PiiFile f = CheckFile(file, r, places);
                    if (f != null) r.Files.Add(f);
                }
                catch (IOException) { r.Unreadable++; r.AddIncomplete(file, PiiIncomplete.Unreadable, ""); }
                catch (UnauthorizedAccessException) { r.Unreadable++; r.AddIncomplete(file, PiiIncomplete.Unreadable, I18n.T("권한 없음")); }
            }
            r.Seconds = sw.Elapsed.TotalSeconds;
            return r;
        }

        /// <summary>다시 읽을 만한 문서: 읽지 못했거나 일부만 읽은 것(너무 큰 문서와 클라우드에만 있는 문서는 다시 읽어도 같음).</summary>
        public static List<string> RetryList(PiiScanResult r)
        {
            List<string> list = new List<string>();
            if (r != null) foreach (PiiIncomplete i in r.Incomplete) if (i.Kind == PiiIncomplete.Unreadable || i.Kind == PiiIncomplete.Partial) list.Add(i.Path);
            return list;
        }

        /// <summary>다시 읽은 결과를 지난 검사 결과에 합칩니다: 다시 읽은 문서의 예전 줄(미완료·발견)을 빼고 새 결과를 넣습니다. 개수도 그만큼 고칩니다.</summary>
        public static void MergeRetry(PiiScanResult old, PiiScanResult again, IList<string> retried)
        {
            HashSet<string> set = new HashSet<string>(retried, StringComparer.OrdinalIgnoreCase);
            for (int i = old.Incomplete.Count - 1; i >= 0; i--)
            {
                PiiIncomplete inc = old.Incomplete[i];
                if (!set.Contains(inc.Path)) continue;
                if (inc.Kind == PiiIncomplete.Unreadable) old.Unreadable = Math.Max(0, old.Unreadable - 1);
                else if (inc.Kind == PiiIncomplete.Partial) { old.Partial = Math.Max(0, old.Partial - 1); old.Scanned = Math.Max(0, old.Scanned - 1); }
                old.Incomplete.RemoveAt(i);
            }
            for (int i = old.Files.Count - 1; i >= 0; i--) if (set.Contains(old.Files[i].Path)) old.Files.RemoveAt(i);
            old.Scanned += again.Scanned; old.Unreadable += again.Unreadable; old.Partial += again.Partial; old.TooBig += again.TooBig; old.CloudOnly += again.CloudOnly;
            old.NotText += again.NotText;
            foreach (PiiIncomplete inc in again.Incomplete) old.AddIncomplete(inc.Path, inc.Kind, inc.Note);
            old.Files.AddRange(again.Files);
        }

        public static List<PiiKnown> Known(PiiScanResult r)
        {
            DropConfirmed(r);
            List<PiiKnown> list = new List<PiiKnown>();
            foreach (PiiFile f in r.Files)
            {
                if (f.Sha == null) continue;
                PiiKnown k = new PiiKnown();
                k.Sha = f.Sha;
                k.Path = f.Path; k.Size = f.Size; k.Summary = f.Found.Describe(); k.Sensitive = f.Found.Sensitive; k.Total = f.Found.Total; k.Seen = DateTime.Now;
                k.Rules = PiiRules.RulesVersion;
                list.Add(k);
            }
            foreach (PiiKnown k in r.Reused) if (!PiiOk.Confirmed(k.Sha)) list.Add(k);
            return list;
        }

        /// <summary>찾은 파일의 지문을 계산하고, '개인정보 아님'으로 확인해 둔 파일을 결과에서 뺍니다. 여러 번 불러도 됩니다.</summary>
        public static void DropConfirmed(PiiScanResult r)
        {
            for (int i = r.Files.Count - 1; i >= 0; i--)
            {
                PiiFile f = r.Files[i];
                if (f.Sha == null)
                {
                    try { f.Sha = QuarantineStore.Sha256Of(f.Path); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
                if (f.Sha != null && PiiOk.Confirmed(f.Sha)) { r.Files.RemoveAt(i); r.Confirmed++; }
            }
        }

        public static PiiFile CheckFile(string path, PiiScanResult counters, IList<Place> places)
        {
            bool unreadable;
            return CheckFile(path, counters, places, out unreadable);
        }

        /// <summary>unreadable: 다른 프로그램이 쓰는 중이라 지금은 못 읽었음(조금 뒤 다시 해 볼 만함).</summary>
        public static PiiFile CheckFile(string path, PiiScanResult counters, IList<Place> places, out bool unreadable)
        {
            unreadable = false;
            FileInfo info;
            try
            {
                info = new FileInfo(path);
                if (!info.Exists) return null;
                if (IsCloudOnly(info.Attributes)) { if (counters != null) { counters.CloudOnly++; counters.AddIncomplete(path, PiiIncomplete.Cloud, ""); } return null; }
                if (info.Length > DocText.MaxFileBytes) { if (counters != null) { counters.TooBig++; counters.AddIncomplete(path, PiiIncomplete.TooBig, ""); } return null; }
                if (info.Length == 0) return null;
            }
            catch (IOException e) { if (counters != null) { counters.Unreadable++; counters.AddIncomplete(path, PiiIncomplete.Unreadable, e.Message); } return null; }
            catch (UnauthorizedAccessException) { if (counters != null) { counters.Unreadable++; counters.AddIncomplete(path, PiiIncomplete.Unreadable, I18n.T("권한 없음")); } return null; }

            DocTextResult text;
            try { text = DocText.FromFile(path); }
            catch (IOException e) { unreadable = true; if (counters != null) { counters.Unreadable++; counters.AddIncomplete(path, PiiIncomplete.Unreadable, e.Message); } return null; }
            catch (UnauthorizedAccessException) { if (counters != null) { counters.Unreadable++; counters.AddIncomplete(path, PiiIncomplete.Unreadable, I18n.T("권한 없음")); } return null; }
            // 깨진 문서 하나 때문에 검사 전체가 멈추지 않게 합니다(손상된 압축·문서 형식 등).
            catch (InvalidDataException) { if (counters != null) { counters.Unreadable++; counters.AddIncomplete(path, PiiIncomplete.Unreadable, I18n.T("손상됐거나 형식이 맞지 않는 문서")); } return null; }
            catch (NotSupportedException) { if (counters != null) { counters.Unreadable++; counters.AddIncomplete(path, PiiIncomplete.Unreadable, I18n.T("지원하지 않는 형식")); } return null; }
            catch (ArgumentException) { if (counters != null) { counters.Unreadable++; counters.AddIncomplete(path, PiiIncomplete.Unreadable, I18n.T("손상됐거나 형식이 맞지 않는 문서")); } return null; }
            if (counters != null)
            {
                if (text.Partial)
                {
                    string note = I18n.Canon(text.Note ?? "");
                    counters.LastPartialNote = note;
                    counters.LastUnread = text.Unread;
                    // 한 글자도 읽지 못한 문서(암호·손상·글자 없음)는 '확인한 문서'로 세지 않고 '읽지 못함'으로 셉니다.
                    if (text.Unread) counters.Unreadable++; else { counters.Scanned++; counters.Partial++; }
                    counters.AddIncomplete(path, text.Unread ? PiiIncomplete.Unreadable : PiiIncomplete.Partial, note);
                }
                else counters.Scanned++;
            }
            PiiSummary found = PiiRules.Scan(text.Text, text.Distinct);
            if (found.NotText && counters != null) counters.NotText++;
            if (!found.Notable) return null;
            PiiFile f = new PiiFile();
            f.Path = path; f.Size = info.Length; f.Modified = info.LastWriteTime; f.Found = found; f.Note = text.Note;
            if (places != null) f.Place = Places.Find(path, places);
            return f;
        }
    }
}
