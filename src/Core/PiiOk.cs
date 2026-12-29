// '개인정보 아님'으로 확인해 둔 파일 목록. 번호 규칙에는 맞지만 실제 개인정보가 아닌 파일(예시 번호, 프로그램 자료)을
// 쓰는 사람이 직접 확인하고 빼 두는 곳입니다. 파일 내용의 지문(SHA-256)으로 기억하므로 내용이 바뀌면 다시 검사합니다.
// 여기 든 파일은 개인정보 검사 결과, 알아 두기, 이동 알림에서 빠집니다. 번호와 경로는 담지 않고 파일 이름만 적어 둡니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class PiiOkEntry
    {
        public string Sha = "", Name = "";
        public DateTime When = DateTime.Now;
    }

    public class PiiOk
    {
        /// <summary>프로그램이 쓰는 목록 하나(시작할 때 데이터 폴더에서 읽음). 없으면 아무것도 빼지 않습니다.</summary>
        public static PiiOk Shared;

        public const int Keep = 5000;
        readonly string path;
        readonly Dictionary<string, PiiOkEntry> items = new Dictionary<string, PiiOkEntry>(StringComparer.OrdinalIgnoreCase);
        readonly object gate = new object();

        public PiiOk(string dataDir)
        {
            path = dataDir == null ? null : Path.Combine(dataDir, "pii-ok.tsv");
            Load();
        }

        public int Count { get { lock (gate) return items.Count; } }

        public bool Has(string sha)
        {
            if (string.IsNullOrEmpty(sha)) return false;
            lock (gate) return items.ContainsKey(sha);
        }

        /// <summary>Shared가 있고 그 안에 든 지문인가.</summary>
        public static bool Confirmed(string sha)
        {
            PiiOk s = Shared;
            return s != null && s.Has(sha);
        }

        public List<PiiOkEntry> All()
        {
            lock (gate)
            {
                List<PiiOkEntry> list = new List<PiiOkEntry>(items.Values);
                list.Sort(delegate(PiiOkEntry a, PiiOkEntry b) { return b.When.CompareTo(a.When); });
                return list;
            }
        }

        /// <summary>이미 있으면 false.</summary>
        public bool Add(string sha, string name)
        {
            if (!LooksLikeSha(sha)) return false;
            lock (gate)
            {
                if (items.ContainsKey(sha)) return false;
                PiiOkEntry e = new PiiOkEntry();
                e.Sha = sha.ToLowerInvariant(); e.Name = Clean(name);
                items[e.Sha] = e;
                Trim();
                Save();
                return true;
            }
        }

        public bool Remove(string sha)
        {
            if (string.IsNullOrEmpty(sha)) return false;
            lock (gate)
            {
                if (!items.Remove(sha)) return false;
                Save();
                return true;
            }
        }

        static bool LooksLikeSha(string s)
        {
            if (s == null || s.Length != 64) return false;
            foreach (char c in s) if (!Uri.IsHexDigit(c)) return false;
            return true;
        }

        static string Clean(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            // 경로가 들어와도 파일 이름만 남깁니다.
            int cut = s.LastIndexOfAny(new char[] { '\\', '/' });
            if (cut >= 0 && cut < s.Length - 1) s = s.Substring(cut + 1);
            return s.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
        }

        void Trim()
        {
            if (items.Count <= Keep) return;
            List<PiiOkEntry> list = new List<PiiOkEntry>(items.Values);
            list.Sort(delegate(PiiOkEntry a, PiiOkEntry b) { return a.When.CompareTo(b.When); });
            for (int i = 0; i < list.Count - Keep; i++) items.Remove(list[i].Sha);
        }

        void Load()
        {
            if (path == null) return;
            try
            {
                if (!File.Exists(path)) return;
                foreach (string line in File.ReadAllLines(path, Encoding.UTF8))
                {
                    if (line.Length == 0 || line[0] == '#') continue;
                    string[] p = line.Split('\t');
                    if (p.Length < 2 || !LooksLikeSha(p[0])) continue;
                    PiiOkEntry e = new PiiOkEntry();
                    e.Sha = p[0].ToLowerInvariant();
                    DateTime when;
                    if (DateTime.TryParseExact(p[1], "yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out when)) e.When = when;
                    e.Name = p.Length > 2 ? p[2] : "";
                    items[e.Sha] = e;
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        void Save()
        {
            if (path == null) return;
            StringBuilder sb = new StringBuilder();
            sb.Append("# Shieldillo: files the user confirmed as not personal data. One line: sha256<TAB>when<TAB>file name. Numbers and folders are not stored.\r\n");
            foreach (PiiOkEntry e in items.Values)
                sb.Append(e.Sha).Append('\t').Append(e.When.ToString("yyyy-MM-dd HH:mm:ss")).Append('\t').Append(e.Name).Append("\r\n");
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
