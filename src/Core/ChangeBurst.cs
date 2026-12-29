// 문서가 한꺼번에 많이 바뀌는 것을 알아챕니다(랜섬웨어가 파일을 암호화할 때의 모습).
// 파일 내용은 읽지 않습니다. 폴더 변경 알림의 '이름'과 '시각'만 셉니다. 막지 않고 알리기만 합니다.
//   1) 문서 여러 개가 짧은 사이에 같은 낯선 확장자로 이름이 바뀜      → 위험
//   2) 여러 폴더에 같은 이름의 '복구 안내' 파일이 생김                 → 위험
//   3) 원래 있던 문서가 짧은 사이에 아주 많이 고쳐짐                   → 주의(일괄 변환·동기화일 수도 있음)
// 한번 알린 종류는 한동안(기본 10분) 다시 알리지 않습니다.
using System;
using System.Collections.Generic;
using System.IO;

namespace SecurityCheck.Core
{
    public class BurstAlert
    {
        public const string Rename = "rename", Note = "note", Modify = "modify";
        public string Kind = "";
        public int Count;
        /// <summary>이름 바뀜: 새 확장자. 안내 파일: 파일 이름.</summary>
        public string What = "";
        /// <summary>가장 많이 바뀐 폴더.</summary>
        public string Folder = "";
        public bool Danger;

        public string Message()
        {
            string todo = I18n.T(" 직접 하신 일이 아니라면: ① 인터넷(와이파이·랜선)을 끊고 ② 백업용 외장 드라이브·USB를 뽑고 ③ 백신으로 전체 검사를 하세요. 돈을 요구하는 안내가 보여도 보내지 마세요.");
            if (Kind == Rename)
                return string.Format(I18n.T("문서 {0}개가 방금 같은 낯선 확장자({1})로 이름이 바뀌었습니다. 랜섬웨어가 파일을 암호화할 때 나타나는 모습입니다."), Count, What) + todo;
            if (Kind == Note)
                return string.Format(I18n.T("폴더 {0}곳에 같은 이름의 안내 파일({1})이 방금 생겼습니다. 랜섬웨어가 돈을 요구하는 글을 폴더마다 남길 때의 모습입니다."), Count, What) + todo;
            return string.Format(I18n.T("원래 있던 문서 {0}개가 방금 한꺼번에 고쳐졌습니다. 일괄 변환·동기화·백업 복원처럼 직접 하신 일이면 괜찮습니다."), Count)
                + I18n.T(" 그런 일을 하지 않았다면 문서 몇 개를 열어 내용이 멀쩡한지 확인하고, 이상하면 인터넷을 끊고 백신으로 전체 검사를 하세요.");
        }
    }

    public class ChangeBurst
    {
        public int WindowSeconds = 60;
        public int RenameAt = 12;
        public int NoteFoldersAt = 3;
        public int ModifyAt = 120;
        public int QuietMinutes = 10;
        const int Cap = 4000;

        // 지킬 문서로 보는 확장자(이것이 다른 확장자로 바뀌는 것을 셉니다)
        static readonly string[] Docs = { ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".hwp", ".hwpx", ".txt", ".rtf", ".csv", ".odt", ".ods", ".odp",
            ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".psd", ".ai", ".mp3", ".mp4", ".mov", ".zip", ".7z", ".one", ".md", ".json", ".xml", ".sql", ".key", ".pages", ".numbers" };
        // 흔히 보는 확장자: 이쪽으로 바뀌는 것은 정상 작업(저장할 때의 임시 파일, 백업, 변환)으로 봅니다
        static readonly string[] Usual = { ".tmp", ".temp", ".bak", ".old", ".orig", ".part", ".partial", ".crdownload", ".download", ".swp", ".lnk", ".url", ".log", ".ini", ".dat",
            ".html", ".htm", ".webp", ".svg", ".wav", ".avi", ".mkv", ".rar", ".gz", ".tar", ".exe", ".msi", ".dll", ".py", ".cs", ".js", ".ts", ".css", ".c", ".cpp", ".h", ".java", ".yml", ".yaml", ".toml", ".cfg", ".conf", ".bat", ".cmd", ".ps1", ".sh", ".epub", ".eml", ".msg", ".ics", ".vcf", ".docm", ".xlsm", ".pptm", ".xlsb", ".dotx", ".xltx", ".potx", ".ppsx", ".wbk", ".asd", ".xlk", ".gdoc", ".gsheet", ".gslides" };
        static readonly string[] NoteWords = { "decrypt", "ransom", "recover", "restore_files", "restore-files", "restore files", "how_to", "how-to", "how to", "unlock", "encrypted", "readme_for", "read_me", "help_your_files", "your_files", "복구", "암호화" };

        class Hit { public DateTime When; public string Path; public string Key; }
        readonly List<Hit> renames = new List<Hit>(), notes = new List<Hit>();
        readonly Dictionary<string, DateTime> created = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, DateTime> lastAlert = new Dictionary<string, DateTime>();
        readonly object gate = new object();

        public static bool IsDoc(string ext) { return Array.IndexOf(Docs, (ext ?? "").ToLowerInvariant()) >= 0; }
        static bool IsUsual(string ext) { string e = (ext ?? "").ToLowerInvariant(); return e.Length == 0 || Array.IndexOf(Usual, e) >= 0 || Array.IndexOf(Docs, e) >= 0; }

        // 경로는 글로만 다룹니다(\ 와 / 둘 다 구분자로 봄).
        static int Cut(string path) { return (path ?? "").LastIndexOfAny(new char[] { '\\', '/' }); }
        static string Name(string path) { string p = path ?? ""; return p.Substring(Cut(p) + 1); }
        static string Dir(string path) { string p = path ?? ""; int i = Cut(p); return i <= 0 ? "" : p.Substring(0, i); }
        static string Ext(string path) { string n = Name(path); int dot = n.LastIndexOf('.'); return dot <= 0 ? "" : n.Substring(dot).ToLowerInvariant(); }

        /// <summary>복구 안내 파일처럼 보이는 이름인지(글 파일만).</summary>
        public static bool LooksLikeNote(string path)
        {
            string ext = Ext(path);
            if (ext != ".txt" && ext != ".html" && ext != ".htm" && ext != ".hta" && ext != ".rtf" && ext.Length != 0) return false;
            string n = Name(path).ToLowerInvariant();
            foreach (string w in NoteWords) if (n.IndexOf(w, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        /// <summary>파일 이름이 바뀜. 알릴 일이 생기면 그 내용, 아니면 null.</summary>
        public BurstAlert Renamed(string oldPath, string newPath, DateTime now)
        {
            string oldExt = Ext(oldPath), newExt = Ext(newPath);
            if (!IsDoc(oldExt) || newExt == oldExt || IsUsual(newExt)) return null;
            // 숫자만으로 된 끝자리(예: 보고서.2024)는 확장자가 아니라 이름의 일부로 봅니다
            long num; if (long.TryParse(newExt.TrimStart('.'), out num)) return null;
            lock (gate)
            {
                foreach (Hit h in renames) if (string.Equals(h.Path, newPath, StringComparison.OrdinalIgnoreCase)) return null;     // 같은 파일은 한 번만
                Add(renames, now, newPath, newExt);
                int n = CountKey(renames, now, newExt);
                if (n < RenameAt || Quiet(BurstAlert.Rename, now)) return null;
                return Make(BurstAlert.Rename, n, newExt, TopFolder(renames, newExt), true, now);
            }
        }

        /// <summary>파일이 새로 생김.</summary>
        public BurstAlert Created(string path, DateTime now)
        {
            // "보고서.docx.locked"처럼 문서 이름 뒤에 낯선 확장자가 붙은 새 파일: 원본을 지우고 암호화한 사본을 새로 쓰는 방식도 이름 바꾸기와 같이 셉니다.
            string name = Name(path);
            int dot = name.LastIndexOf('.');
            if (dot > 0 && IsDoc(Ext(name.Substring(0, dot))))
            {
                BurstAlert renamed = Renamed(path.Substring(0, path.Length - (name.Length - dot)), path, now);
                if (renamed != null) return renamed;
            }
            lock (gate)
            {
                if (created.Count >= Cap) Trim(now);
                if (created.Count < Cap) created[path] = now;
                if (!LooksLikeNote(path)) return null;
                string key = name.ToLowerInvariant();
                Add(notes, now, path, key);
                // 같은 이름이 서로 다른 폴더 몇 곳에 생겼는지
                Dictionary<string, bool> dirs = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                foreach (Hit h in notes) if (h.Key == key && (now - h.When).TotalSeconds <= WindowSeconds) dirs[Dir(h.Path)] = true;
                if (dirs.Count < NoteFoldersAt || Quiet(BurstAlert.Note, now)) return null;
                return Make(BurstAlert.Note, dirs.Count, Name(path), Dir(path), true, now);
            }
        }

        // 고쳐진 것으로 셀 문서(사무 문서·사진). 소스 저장소가 통째로 바뀌는 일(.json, .md …)은 세지 않습니다.
        static readonly string[] Office = { ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".hwp", ".hwpx", ".rtf", ".csv", ".odt", ".ods", ".odp",
            ".jpg", ".jpeg", ".png", ".heic", ".psd", ".ai", ".one" };
        static readonly string[] SkipParts = { "\\.git\\", "\\node_modules\\", "\\appdata\\", "\\.vs\\", "\\obj\\", "\\bin\\", "\\__pycache__\\", "\\.cache\\" };
        readonly Dictionary<string, DateTime> modified = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        /// <summary>파일 내용이 바뀜. 방금 새로 생긴 파일(복사·압축 풀기·내려받기)과 개발 폴더 안의 파일은 세지 않습니다.</summary>
        public BurstAlert Changed(string path, DateTime now)
        {
            if (Array.IndexOf(Office, Ext(path)) < 0) return null;
            string low = (path ?? "").ToLowerInvariant();
            foreach (string part in SkipParts) if (low.IndexOf(part, StringComparison.Ordinal) >= 0) return null;
            lock (gate)
            {
                DateTime made;
                if (created.TryGetValue(path, out made) && (now - made).TotalSeconds <= WindowSeconds * 2) return null;
                if (modified.Count >= Cap) TrimModified(now);
                if (modified.Count >= Cap) return null;
                modified[path] = now;
                if (modified.Count < ModifyAt) return null;
                int n = 0;
                Dictionary<string, int> by = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                string best = ""; int max = 0;
                foreach (KeyValuePair<string, DateTime> kv in modified)
                {
                    if ((now - kv.Value).TotalSeconds > WindowSeconds) continue;
                    n++;
                    string d = Dir(kv.Key); int c;
                    by.TryGetValue(d, out c); by[d] = ++c;
                    if (c > max) { max = c; best = d; }
                }
                if (n < ModifyAt) { TrimModified(now); return null; }
                if (Quiet(BurstAlert.Modify, now)) return null;
                return Make(BurstAlert.Modify, n, "", best, false, now);
            }
        }

        void TrimModified(DateTime now)
        {
            List<string> old = new List<string>();
            foreach (KeyValuePair<string, DateTime> kv in modified) if ((now - kv.Value).TotalSeconds > WindowSeconds) old.Add(kv.Key);
            foreach (string k in old) modified.Remove(k);
        }

        void Add(List<Hit> list, DateTime now, string path, string key)
        {
            // 창 밖의 것은 버립니다
            int drop = 0;
            while (drop < list.Count && (now - list[drop].When).TotalSeconds > WindowSeconds) drop++;
            if (drop > 0) list.RemoveRange(0, drop);
            if (list.Count >= Cap) list.RemoveAt(0);
            Hit h = new Hit(); h.When = now; h.Path = path; h.Key = key;
            list.Add(h);
        }

        int CountKey(List<Hit> list, DateTime now, string key)
        {
            int n = 0;
            foreach (Hit h in list) if (h.Key == key && (now - h.When).TotalSeconds <= WindowSeconds) n++;
            return n;
        }

        string TopFolder(List<Hit> list, string key)
        {
            Dictionary<string, int> by = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            string best = ""; int max = 0;
            foreach (Hit h in list)
            {
                if (h.Key != key) continue;
                string d = Dir(h.Path); int c;
                by.TryGetValue(d, out c); by[d] = ++c;
                if (c > max) { max = c; best = d; }
            }
            return best;
        }

        bool Quiet(string kind, DateTime now)
        {
            DateTime last;
            return lastAlert.TryGetValue(kind, out last) && (now - last).TotalMinutes < QuietMinutes;
        }

        BurstAlert Make(string kind, int count, string what, string folder, bool danger, DateTime now)
        {
            lastAlert[kind] = now;
            BurstAlert a = new BurstAlert();
            a.Kind = kind; a.Count = count; a.What = what; a.Folder = folder; a.Danger = danger;
            return a;
        }

        void Trim(DateTime now)
        {
            List<string> old = new List<string>();
            foreach (KeyValuePair<string, DateTime> kv in created) if ((now - kv.Value).TotalSeconds > WindowSeconds * 2) old.Add(kv.Key);
            foreach (string k in old) created.Remove(k);
        }
    }
}
