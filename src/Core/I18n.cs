// 화면 언어. 코드에는 한글 문구를 그대로 쓰고 I18n.T("…")로 감쌉니다. 영어를 고르면 표(I18n.Strings.cs)의 영어가 나옵니다.
// 표에 없는 문구는 한글 그대로 나오므로, i18n 도구가 "모든 한글 문구에 영어가 있는지"를 빌드 전에 검사합니다.
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public static partial class I18n
    {
        /// <summary>영어 화면이면 true. 프로그램을 시작할 때 한 번 정합니다.</summary>
        public static bool English;

        static Dictionary<string, string> map;

        static Dictionary<string, string> Map
        {
            get
            {
                if (map == null)
                {
                    Dictionary<string, string> m = new Dictionary<string, string>(1600);
                    Fill(m);
                    map = m;
                }
                return map;
            }
        }

        /// <summary>영어 화면이면 표의 영어를, 아니면 받은 글을 그대로 돌려줍니다.</summary>
        public static string T(string text)
        {
            if (!English || korean > 0 || string.IsNullOrEmpty(text)) return text;
            string v;
            return Map.TryGetValue(text, out v) ? v : text;
        }

        /// <summary>화면 언어와 관계없이 그 문구의 영어를 돌려줍니다(없으면 받은 글 그대로).</summary>
        public static string En(string text)
        {
            if (string.IsNullOrEmpty(text)) return text;
            string v;
            return Map.TryGetValue(text, out v) ? v : text;
        }

        static Dictionary<string, string> byEnglish;
        static readonly object lookupGate = new object();

        /// <summary>
        /// 화면에 보이는 글이 이 표의 문구면 그 한글 문구(표의 키)를 돌려줍니다. 한글 문구든 그 영어든 같은 키가 나옵니다. 표에 없으면 null.
        /// 사용 기록에 "프로그램에 들어 있는 글만" 적으려고 씁니다(표에 없는 글 = 파일 이름 같은 것이 섞였을 수 있는 글).
        /// </summary>
        public static string KeyOf(string shown)
        {
            if (string.IsNullOrEmpty(shown)) return null;
            if (Map.ContainsKey(shown)) return shown;
            lock (lookupGate)
            {
                if (byEnglish == null)
                {
                    Dictionary<string, string> d = new Dictionary<string, string>(System.StringComparer.Ordinal);
                    foreach (KeyValuePair<string, string> kv in Map) if (kv.Value.Length > 0 && !d.ContainsKey(kv.Value)) d[kv.Value] = kv.Key;
                    byEnglish = d;
                }
                string k;
                return byEnglish.TryGetValue(shown, out k) ? k : null;
            }
        }

        /// <summary>글이 표의 문구(한글이든 영어든)로 시작하면 그 가운데 가장 긴 문구의 키를 돌려줍니다. least보다 짧은 문구는 보지 않습니다. 없으면 null.</summary>
        public static string KeyStarting(string text, int least)
        {
            if (string.IsNullOrEmpty(text)) return null;
            string best = null;
            int bestLength = 0;
            foreach (KeyValuePair<string, string> kv in Map)
            {
                if (kv.Key.Length >= least && kv.Key.Length > bestLength && text.StartsWith(kv.Key, System.StringComparison.Ordinal)) { best = kv.Key; bestLength = kv.Key.Length; }
                if (kv.Value.Length >= least && kv.Value.Length > bestLength && text.StartsWith(kv.Value, System.StringComparison.Ordinal)) { best = kv.Key; bestLength = kv.Value.Length; }
            }
            return best;
        }

        /// <summary>표의 한글 문구 전부(사용 기록의 이름을 화면 언어로 되돌릴 때 씀).</summary>
        public static IEnumerable<string> Keys { get { return Map.Keys; } }

        /// <summary>같은 한글 조각이 자리에 따라 다른 영어가 되어야 할 때: 그 자리의 영어를 직접 줍니다.</summary>
        public static string Pick(string koreanText, string english) { return English && korean == 0 ? english : koreanText; }

        [System.ThreadStatic] static int korean;

        sealed class KoreanScope : System.IDisposable { public void Dispose() { if (korean > 0) korean--; } }

        /// <summary>
        /// 파일에 남기는 기록(격리 사유, 조치 내역)을 만드는 동안만 이 스레드의 문구를 한글로 고정합니다: using (I18n.Korean()) { … }
        /// 기록은 늘 한글로 저장하고 보여 줄 때 Show로 바꾸므로, 언어를 바꿔도 예전 기록이 지금 언어로 보입니다.
        /// </summary>
        public static System.IDisposable Korean() { korean++; return new KoreanScope(); }

        static Dictionary<char, List<string>> byFirst;

        static bool WordChar(char c) { return char.IsLetter(c); }

        /// <summary>
        /// 한글로 저장해 둔 기록을 지금 화면 언어로 보여 줍니다. 한국어 화면에서는 그대로 돌려줍니다.
        /// 영어 화면에서는 표에 있는 문구를 낱말 경계에 맞춰 바꾸고, 파일 이름·숫자 같은 나머지는 그대로 둡니다.
        /// </summary>
        public static string Show(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return stored ?? "";
            if (!English || korean > 0) return stored;
            string whole;
            if (Map.TryGetValue(stored, out whole)) return whole;
            // "종류 | 이름"처럼 칸을 나눈 기록은 칸마다 따로 바꿉니다(칸 전체가 표에 있으면 그 문구가 우선).
            int bar = stored.IndexOf(" | ", System.StringComparison.Ordinal);
            if (bar >= 0) return Show(stored.Substring(0, bar)) + " | " + Show(stored.Substring(bar + 3));
            if (byFirst == null)
            {
                Dictionary<char, List<string>> d = new Dictionary<char, List<string>>();
                foreach (string k in Map.Keys)
                {
                    if (k.Length == 0) continue;
                    List<string> l;
                    if (!d.TryGetValue(k[0], out l)) { l = new List<string>(); d[k[0]] = l; }
                    l.Add(k);
                }
                foreach (List<string> l in d.Values) l.Sort(delegate(string a, string b) { return b.Length.CompareTo(a.Length); });
                byFirst = d;
            }
            System.Text.StringBuilder sb = new System.Text.StringBuilder(stored.Length + 16);
            int i = 0;
            while (i < stored.Length)
            {
                char c = stored[i];
                string hit = null;
                List<string> cand;
                // 낱말 한가운데에서는 바꾸지 않습니다("주의사항"의 "주의"를 건드리지 않게). 숫자 바로 뒤는 "9개"처럼 단위가 오므로 허용합니다.
                bool startOk = i == 0 || !WordChar(c) || !WordChar(stored[i - 1]);
                if (startOk && byFirst.TryGetValue(c, out cand))
                {
                    foreach (string k in cand)
                    {
                        if (k.Length > stored.Length - i) continue;
                        if (k.Length == 1 && !(i > 0 && char.IsDigit(stored[i - 1]))) continue;
                        if (string.CompareOrdinal(stored, i, k, 0, k.Length) != 0) continue;
                        int end = i + k.Length;
                        if (end < stored.Length && WordChar(k[k.Length - 1]) && WordChar(stored[end])) continue;
                        hit = k; break;
                    }
                }
                if (hit != null) { sb.Append(Map[hit]); i += hit.Length; }
                else { sb.Append(c); i++; }
            }
            return sb.ToString();
        }

        static Dictionary<string, string> reverse;
        static readonly Dictionary<string, string> canonCache = new Dictionary<string, string>();

        /// <summary>
        /// 저장해 두고 나중에 견주는 값(자동 실행 기준 목록, 허용 목록의 키)에 쓰는 글을 언어와 무관한 모양(한글)으로 돌려놓습니다.
        /// 영어 화면에서 만들어진 "Task Scheduler \\폴더" 같은 글의 앞·뒤 영어 조각을 한글로 되돌립니다.
        /// 한국어 화면에서 만들어진 글은 그대로 나오므로, 언어를 바꿔도 같은 항목은 같은 키를 갖습니다.
        /// </summary>
        public static string Canon(string text)
        {
            if (string.IsNullOrEmpty(text)) return text ?? "";
            lock (canonCache)
            {
                string cached;
                if (canonCache.TryGetValue(text, out cached)) return cached;
                if (reverse == null)
                {
                    Dictionary<string, string> r = new Dictionary<string, string>(System.StringComparer.Ordinal);
                    foreach (KeyValuePair<string, string> kv in Map)
                        if (kv.Value.Length >= 4 && !r.ContainsKey(kv.Value)) r[kv.Value] = kv.Key;
                    reverse = r;
                }
                string result = text, whole;
                if (reverse.TryGetValue(text, out whole)) result = whole;
                else
                {
                    string bestHead = null, bestTail = null;
                    foreach (string en in reverse.Keys)
                    {
                        if (en.Length >= text.Length) continue;
                        // 앞쪽: 이름표로 쓰는 긴 조각만(짧은 낱말은 우연히 겹칠 수 있음). 뒤쪽: "(32-bit)"처럼 괄호로 된 꼬리표만.
                        if (en.Length >= 8 && (bestHead == null || en.Length > bestHead.Length) && text.StartsWith(en, System.StringComparison.Ordinal)) bestHead = en;
                        if (en.Length >= 6 && en[0] == '(' && (bestTail == null || en.Length > bestTail.Length) && text.EndsWith(en, System.StringComparison.Ordinal)) bestTail = en;
                    }
                    if (bestHead != null) result = reverse[bestHead] + result.Substring(bestHead.Length);
                    if (bestTail != null && result.EndsWith(bestTail, System.StringComparison.Ordinal)) result = result.Substring(0, result.Length - bestTail.Length) + reverse[bestTail];
                }
                if (canonCache.Count < 5000) canonCache[text] = result;
                return result;
            }
        }

        /// <summary>표에 있는 문구 수(자가 진단용).</summary>
        public static int Count { get { return Map.Count; } }
    }
}
