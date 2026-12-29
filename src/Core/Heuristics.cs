// 자체 분석: 파일 내용·이름과 명령줄에서 악성코드가 흔히 쓰는 수법의 흔적을 찾습니다.
// 백신의 진단 데이터베이스를 대신하지는 못합니다. 알려진 수법(패킹, 내려받아 실행, 백신 끄기, 복구 지점 삭제 등)을
// 규칙으로 찾아 점수를 더하는 방식이고, 규칙은 config\detect-rules.txt 에서 고칠 수 있습니다.
// Windows API를 쓰지 않는 순수 로직입니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace SecurityCheck.Core
{
    /// <summary>탐지 규칙 하나. 형식: 이름 | 점수 | 대상 | 조건 | 패턴 ;; 패턴 …</summary>
    public class DetectRule
    {
        public string Name;
        public int Points;
        public bool ForScript, ForPe, ForPeUnsigned, ForLnk, ForCmd, ForAny;
        /// <summary>일치해야 하는 묶음 수. 0이면 전부.</summary>
        public int Need;
        /// <summary>패턴 묶음. 한 묶음 안의 대안(||로 구분) 중 하나라도 있으면 그 묶음은 일치입니다. 모두 소문자.</summary>
        public List<string[]> Groups = new List<string[]>();

        /// <summary>한 줄을 규칙으로 해석합니다. 형식이 맞지 않으면 null.</summary>
        public static DetectRule Parse(string line)
        {
            if (line == null) return null;
            string[] f = new string[5];
            string rest = line;
            for (int i = 0; i < 4; i++)
            {
                int at = rest.IndexOf(" | ", StringComparison.Ordinal);
                if (at < 0) return null;
                f[i] = rest.Substring(0, at).Trim();
                rest = rest.Substring(at + 3);
            }
            f[4] = rest;
            DetectRule r = new DetectRule();
            r.Name = f[0];
            if (r.Name.Length == 0) return null;
            if (!int.TryParse(f[1], out r.Points) || r.Points < 1 || r.Points > 100) return null;
            foreach (string t0 in f[2].Split(','))
            {
                string t = t0.Trim().ToLowerInvariant();
                if (t == "script") r.ForScript = true;
                else if (t == "pe") r.ForPe = true;
                else if (t == "pe-unsigned") r.ForPeUnsigned = true;
                else if (t == "lnk") r.ForLnk = true;
                else if (t == "cmd") r.ForCmd = true;
                else if (t == "any") r.ForAny = true;
                else return null;
            }
            string cond = f[3].ToLowerInvariant();
            if (cond == "all") r.Need = 0;
            else if (cond == "any") r.Need = 1;
            else if (!int.TryParse(cond, out r.Need) || r.Need < 1) return null;
            foreach (string g0 in f[4].Split(new string[] { ";;" }, StringSplitOptions.None))
            {
                List<string> alts = new List<string>();
                foreach (string a0 in g0.Split(new string[] { "||" }, StringSplitOptions.None))
                {
                    string a = a0.Trim().Replace("<sp>", " ").ToLowerInvariant();
                    if (a.Length >= 2) alts.Add(a);
                }
                if (alts.Count > 0) r.Groups.Add(alts.ToArray());
            }
            if (r.Groups.Count == 0) return null;
            if (r.Need > r.Groups.Count) return null;
            return r;
        }

        /// <summary>소문자로 바꾼 본문에 이 규칙이 일치하는지.</summary>
        public bool Matches(string lowerText)
        {
            int need = Need == 0 ? Groups.Count : Need;
            int hit = 0;
            for (int g = 0; g < Groups.Count; g++)
            {
                bool any = false;
                foreach (string a in Groups[g])
                    if (lowerText.IndexOf(a, StringComparison.Ordinal) >= 0) { any = true; break; }
                if (any) { if (++hit >= need) return true; }
                else if (Groups.Count - (g + 1) + hit < need) return false;   // 남은 묶음으로는 채울 수 없음
            }
            return hit >= need;
        }
    }

    /// <summary>
    /// 여러 규칙의 패턴을 본문 한 번 훑기로 모두 찾습니다(Aho–Corasick 방식).
    /// 패턴마다 본문을 처음부터 다시 찾으면 파일이 수만 개일 때 검사가 몇십 분씩 걸리기 때문입니다.
    /// 본문의 0x00 바이트는 건너뛰어 UTF-16 글자도 이어서 보고, 영문 대문자는 소문자로 봅니다.
    /// </summary>
    public class RuleMatcher
    {
        readonly IList<DetectRule> rules;
        readonly int[][][] groupIds;      // [규칙][묶음] = 패턴 번호들
        readonly int[] next;              // 상태 × 256 전이표
        readonly int[][] output;          // 상태에서 끝나는 패턴 번호들
        readonly int patternCount;
        /// <summary>"powershell"·"pwsh"가 본문에 있는지 알려 주는 내부 패턴 번호.</summary>
        readonly int psA, psB;

        public int PatternCount { get { return patternCount; } }

        public RuleMatcher(IList<DetectRule> ruleList)
        {
            rules = ruleList ?? new List<DetectRule>();
            List<string> patterns = new List<string>();
            Dictionary<string, int> ids = new Dictionary<string, int>(StringComparer.Ordinal);
            groupIds = new int[rules.Count][][];
            for (int r = 0; r < rules.Count; r++)
            {
                groupIds[r] = new int[rules[r].Groups.Count][];
                for (int g = 0; g < rules[r].Groups.Count; g++)
                {
                    string[] alts = rules[r].Groups[g];
                    groupIds[r][g] = new int[alts.Length];
                    for (int a = 0; a < alts.Length; a++) groupIds[r][g][a] = Id(alts[a], patterns, ids);
                }
            }
            psA = Id("powershell", patterns, ids);
            psB = Id("pwsh", patterns, ids);
            patternCount = patterns.Count;

            // 1단계: 패턴들을 글자 단위 나무로 만듭니다.
            List<int[]> trie = new List<int[]>();
            List<List<int>> outs = new List<List<int>>();
            trie.Add(NewNode());
            outs.Add(null);
            for (int p = 0; p < patterns.Count; p++)
            {
                string pat = patterns[p];
                bool usable = pat.Length > 0;
                foreach (char ch in pat) if (ch == 0 || ch > 255) usable = false;   // 한글 등은 이 방식으로 찾을 수 없어 일치하지 않는 패턴으로 둡니다
                if (!usable) continue;
                int state = 0;
                foreach (char ch in pat)
                {
                    int b = ch;
                    if (trie[state][b] < 0)
                    {
                        trie[state][b] = trie.Count;
                        trie.Add(NewNode());
                        outs.Add(null);
                    }
                    state = trie[state][b];
                }
                if (outs[state] == null) outs[state] = new List<int>();
                outs[state].Add(p);
            }

            // 2단계: 실패했을 때 돌아갈 자리를 미리 계산해 "상태 × 글자 → 다음 상태" 표를 완성합니다.
            int n = trie.Count;
            next = new int[n * 256];
            int[] fail = new int[n];
            Queue<int> queue = new Queue<int>();
            for (int b = 0; b < 256; b++)
            {
                int t = trie[0][b];
                if (t < 0) next[b] = 0;
                else { next[b] = t; fail[t] = 0; queue.Enqueue(t); }
            }
            while (queue.Count > 0)
            {
                int s = queue.Dequeue();
                List<int> inherited = outs[fail[s]];
                if (inherited != null)
                {
                    if (outs[s] == null) outs[s] = new List<int>();
                    outs[s].AddRange(inherited);
                }
                for (int b = 0; b < 256; b++)
                {
                    int t = trie[s][b];
                    if (t < 0) next[s * 256 + b] = next[fail[s] * 256 + b];
                    else
                    {
                        next[s * 256 + b] = t;
                        fail[t] = next[fail[s] * 256 + b];
                        queue.Enqueue(t);
                    }
                }
            }
            output = new int[n][];
            for (int i = 0; i < n; i++) if (outs[i] != null) output[i] = outs[i].ToArray();
        }

        static int[] NewNode()
        {
            int[] node = new int[256];
            for (int i = 0; i < 256; i++) node[i] = -1;
            return node;
        }

        static int Id(string pattern, List<string> patterns, Dictionary<string, int> ids)
        {
            int id;
            if (ids.TryGetValue(pattern, out id)) return id;
            id = patterns.Count;
            patterns.Add(pattern);
            ids[pattern] = id;
            return id;
        }

        public bool[] NewHits() { return new bool[patternCount]; }

        /// <summary>바이트 본문을 한 번 훑어 찾은 패턴을 hits에 표시합니다. skipMarks면 ^ 와 ` 도 건너뜁니다(끊어 쓰기 난독화).</summary>
        public void Scan(byte[] d, int len, bool skipMarks, bool[] hits)
        {
            int state = 0;
            int[] nx = next;
            int[][] outp = output;
            for (int i = 0; i < len; i++)
            {
                int b = d[i];
                if (b == 0) continue;
                if (skipMarks && (b == '^' || b == '`')) continue;
                if (b >= 'A' && b <= 'Z') b += 32;
                state = nx[state * 256 + b];
                int[] o = outp[state];
                if (o != null) for (int k = 0; k < o.Length; k++) hits[o[k]] = true;
            }
        }

        public void Scan(string text, bool skipMarks, bool[] hits)
        {
            int state = 0;
            for (int i = 0; i < text.Length; i++)
            {
                int b = text[i];
                if (b == 0) continue;
                if (b > 255) { state = 0; continue; }
                if (skipMarks && (b == '^' || b == '`')) continue;
                if (b >= 'A' && b <= 'Z') b += 32;
                state = next[state * 256 + b];
                int[] o = output[state];
                if (o != null) for (int k = 0; k < o.Length; k++) hits[o[k]] = true;
            }
        }

        public bool MentionsPowerShell(bool[] hits) { return hits[psA] || hits[psB]; }

        /// <summary>표시된 패턴으로 규칙 r이 일치하는지.</summary>
        public bool Matches(int r, bool[] hits)
        {
            int[][] groups = groupIds[r];
            int need = rules[r].Need == 0 ? groups.Length : rules[r].Need;
            int hit = 0;
            for (int g = 0; g < groups.Length; g++)
            {
                bool any = false;
                foreach (int id in groups[g]) if (hits[id]) { any = true; break; }
                if (any && ++hit >= need) return true;
            }
            return hit >= need;
        }

        static IList<DetectRule> cachedRules;
        static RuleMatcher cached;
        static readonly object cacheLock = new object();

        /// <summary>같은 규칙 목록에는 한 번 만든 것을 다시 씁니다.</summary>
        public static RuleMatcher For(IList<DetectRule> ruleList)
        {
            lock (cacheLock)
            {
                if (cached == null || !object.ReferenceEquals(cachedRules, ruleList) || cached.rules.Count != (ruleList == null ? 0 : ruleList.Count))
                {
                    cached = new RuleMatcher(ruleList);
                    cachedRules = ruleList;
                }
                return cached;
            }
        }
    }

    public class PeSection
    {
        public string Name;
        public long RawOffset;
        public long RawSize;
        public uint Characteristics;
        public double Entropy = -1;     // 계산하지 못하면 -1
        public bool Executable { get { return (Characteristics & 0x20000000) != 0; } }
    }

    /// <summary>Windows 실행 파일(PE) 머리 부분에서 읽은 정보.</summary>
    public class PeInfo
    {
        public bool IsPe;
        public bool Is64;
        public bool IsDll;
        public bool IsDotNet;
        public List<PeSection> Sections = new List<PeSection>();

        static int U16(byte[] d, long o) { return d[o] | (d[o + 1] << 8); }
        static uint U32(byte[] d, long o) { return (uint)(d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24)); }

        /// <summary>data의 앞 len바이트를 해석합니다. PE가 아니면 IsPe가 false입니다. 잘린 파일이어도 예외를 던지지 않습니다.</summary>
        public static PeInfo Parse(byte[] d, int len)
        {
            return Parse(d, len, true);
        }

        /// <summary>withEntropy가 false면 구역 엔트로피 계산을 생략합니다(서명된 파일처럼 쓰지 않을 때).</summary>
        public static PeInfo Parse(byte[] d, int len, bool withEntropy)
        {
            PeInfo p = new PeInfo();
            if (d == null || len < 0x40 || d[0] != 'M' || d[1] != 'Z') return p;
            long pe = U32(d, 0x3C);
            if (pe < 0x40 || pe + 24 > len) return p;
            if (d[pe] != 'P' || d[pe + 1] != 'E' || d[pe + 2] != 0 || d[pe + 3] != 0) return p;
            p.IsPe = true;
            int sections = U16(d, pe + 6);
            int optSize = U16(d, pe + 20);
            int chars = U16(d, pe + 22);
            p.IsDll = (chars & 0x2000) != 0;
            long opt = pe + 24;
            if (opt + 2 <= len)
            {
                int magic = U16(d, opt);
                p.Is64 = magic == 0x20b;
                long countAt = opt + (p.Is64 ? 108 : 92);
                long dirs = opt + (p.Is64 ? 112 : 96);
                if (countAt + 4 <= len)
                {
                    uint count = U32(d, countAt);
                    long clr = dirs + 14 * 8;
                    if (count > 14 && clr + 8 <= len && clr + 8 <= opt + optSize) p.IsDotNet = U32(d, clr) != 0;
                }
            }
            long table = opt + optSize;
            for (int i = 0; i < sections && i < 96; i++)
            {
                long s = table + i * 40L;
                if (s + 40 > len) break;
                PeSection sec = new PeSection();
                StringBuilder name = new StringBuilder();
                for (int k = 0; k < 8 && d[s + k] != 0; k++) name.Append((char)d[s + k]);
                sec.Name = name.ToString();
                sec.RawSize = U32(d, s + 16);
                sec.RawOffset = U32(d, s + 20);
                sec.Characteristics = U32(d, s + 36);
                if (withEntropy && sec.Executable && sec.RawSize > 0 && sec.RawOffset > 0 && sec.RawOffset < len)
                {
                    long n = Math.Min(sec.RawSize, len - sec.RawOffset);
                    if (n >= 256) sec.Entropy = Heuristics.Entropy(d, (int)sec.RawOffset, (int)n);
                }
                p.Sections.Add(sec);
            }
            return p;
        }
    }

    public static class Heuristics
    {
        /// <summary>바이트 분포의 엔트로피(0~8). 압축·암호화된 데이터는 8에 가깝습니다.</summary>
        public static double Entropy(byte[] d, int offset, int count)
        {
            if (d == null || count <= 0) return 0;
            int[] freq = new int[256];
            int end = offset + count;
            for (int i = offset; i < end; i++) freq[d[i]]++;
            double e = 0, n = count;
            for (int i = 0; i < 256; i++)
            {
                if (freq[i] == 0) continue;
                double p = freq[i] / n;
                e -= p * Math.Log(p, 2);
            }
            return e;
        }

        public static bool LooksLikePe(byte[] d, int len)
        {
            return PeInfo.Parse(d, len).IsPe;
        }

        static readonly string[] PackerSections = {
            "upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2",
            ".petite", ".mpress1", ".mpress2", ".nsp0", ".nsp1", "pec1", "pec2", ".packed", ".rlpack"
        };

        const int TextLimitScript = 4 * 1024 * 1024;
        const int TextLimitBinary = 8 * 1024 * 1024;

        /// <summary>
        /// 바이트를 검색용 글로 바꿉니다: 0x00 바이트를 빼서 UTF-16 문자열도 이어 붙이고, 한 바이트를 한 글자로 봅니다.
        /// lower가 true면 영문 대문자를 소문자로 바꿉니다.
        /// </summary>
        public static string SearchText(byte[] d, int len, bool lower)
        {
            char[] c = new char[len];
            int n = 0;
            for (int i = 0; i < len; i++)
            {
                byte b = d[i];
                if (b == 0) continue;
                if (lower && b >= (byte)'A' && b <= (byte)'Z') b = (byte)(b + 32);
                c[n++] = (char)b;
            }
            return new string(c, 0, n);
        }

        static readonly Regex EncodedArg = new Regex(@"[-/]e([a-z]{0,13})\s+['""]?([A-Za-z0-9+/=]{24,})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>
        /// PowerShell의 -EncodedCommand(줄임꼴 -enc, -e, -ec 포함)로 넘긴 Base64를 풀어서 돌려줍니다. 없으면 "".
        /// 원래 대소문자를 유지한 글을 넣어야 합니다.
        /// </summary>
        public static string DecodeEncodedCommands(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            if (text.IndexOf("powershell", StringComparison.OrdinalIgnoreCase) < 0 && text.IndexOf("pwsh", StringComparison.OrdinalIgnoreCase) < 0) return "";
            StringBuilder sb = null;
            foreach (Match m in EncodedArg.Matches(text))
            {
                string name = "e" + m.Groups[1].Value.ToLowerInvariant();
                if (name != "ec" && !"encodedcommand".StartsWith(name, StringComparison.Ordinal)) continue;
                string b64 = m.Groups[2].Value;
                b64 = b64.Substring(0, b64.Length - b64.Length % 4);
                try
                {
                    byte[] raw = Convert.FromBase64String(b64);
                    string decoded = Encoding.Unicode.GetString(raw);
                    int printable = 0;
                    foreach (char ch in decoded) if (ch >= ' ' && ch < 127 || ch == '\n' || ch == '\r' || ch == '\t') printable++;
                    if (decoded.Length < 4 || printable * 10 < decoded.Length * 8) continue;   // 글로 풀리지 않으면 무시
                    if (sb == null) sb = new StringBuilder();
                    sb.Append(decoded).Append('\n');
                }
                catch (FormatException) { }
            }
            return sb == null ? "" : sb.ToString();
        }

        /// <summary>파일 이름으로 속이는 수법.</summary>
        public static List<HeuristicHit> AnalyzeName(string path)
        {
            List<HeuristicHit> hits = new List<HeuristicHit>();
            string name = PathRules.FileName(path);
            foreach (char ch in name)
            {
                if (ch == '‮' || ch == '‭' || ch == '⁦' || ch == '⁧' || ch == '⁨')
                {
                    hits.Add(new HeuristicHit(I18n.T("파일 이름에 글자 순서를 뒤집는 제어 문자(확장자 위장)"), 40, null));
                    break;
                }
            }
            if (PathRules.IsExecutableType(path))
            {
                int dot = name.LastIndexOf('.');
                string before = dot > 0 ? name.Substring(0, dot) : name;
                if (before.EndsWith("     ", StringComparison.Ordinal) || before.IndexOf("          ", StringComparison.Ordinal) >= 0)
                    hits.Add(new HeuristicHit(I18n.T("확장자 앞에 긴 공백을 넣어 실행 파일임을 가린 이름"), 25, null));
            }
            return hits;
        }

        /// <summary>
        /// 파일 내용 분석. data의 앞 len바이트가 파일의 앞부분입니다(큰 파일은 앞부분만 넘어올 수 있습니다).
        /// signatureValid: 유효한 디지털 서명이 있으면 true(서명 없는 실행 파일용 규칙을 건너뜁니다).
        /// </summary>
        public static List<HeuristicHit> AnalyzeContent(string path, byte[] data, int len, bool signatureValid, IList<DetectRule> rules)
        {
            List<HeuristicHit> hits = AnalyzeName(path);
            if (data == null || len <= 0) return hits;

            PeInfo pe = PeInfo.Parse(data, len, !signatureValid);
            string ext = PathRules.Extension(path);
            bool isScript = PathRules.IsScriptType(path);
            bool isLnk = ext == ".lnk";

            if (pe.IsPe && PathRules.IsDocumentLike(path))
                hits.Add(new HeuristicHit(I18n.T("확장자는 문서·그림·압축 파일인데 내용은 실행 파일"), 40, ext));

            if (pe.IsPe && !signatureValid)
            {
                string packed = null;
                foreach (PeSection s in pe.Sections)
                {
                    string n = (s.Name ?? "").ToLowerInvariant();
                    if (Array.IndexOf(PackerSections, n) >= 0) { packed = I18n.T("패커 구역 ") + s.Name; break; }
                }
                if (packed == null)
                {
                    foreach (PeSection s in pe.Sections)
                        if (s.Executable && s.RawSize >= 16 * 1024 && s.Entropy >= 7.4) { packed = I18n.T("실행 구역 ") + s.Name + I18n.T(" 엔트로피 ") + s.Entropy.ToString("0.00"); break; }
                }
                if (packed != null) hits.Add(new HeuristicHit(I18n.T("내용을 압축·암호화해 숨긴 실행 파일(패킹)"), 15, packed));
            }

            if (rules == null || rules.Count == 0) return hits;
            bool textKind = isScript || isLnk;
            if (!textKind && !pe.IsPe && len > TextLimitScript) return hits;   // 큰 일반 파일은 규칙 검사를 하지 않습니다
            int limit = Math.Min(len, textKind ? TextLimitScript : TextLimitBinary);

            // 모든 규칙의 패턴을 본문 한 번 훑기로 찾습니다.
            RuleMatcher m = RuleMatcher.For(rules);
            bool[] found = m.NewHits();
            m.Scan(data, limit, false, found);
            if (textKind)
            {
                if (m.MentionsPowerShell(found))
                {
                    string decoded = DecodeEncodedCommands(SearchText(data, limit, false));
                    if (decoded.Length > 0)
                    {
                        hits.Add(new HeuristicHit(I18n.T("내용을 인코딩해 숨긴 PowerShell 명령"), 25, null));
                        m.Scan(decoded, true, found);
                    }
                }
                // ^ 나 ` 로 낱말을 끊어 쓴 난독화: 그 글자를 빼고 한 번 더 봅니다.
                if (Array.IndexOf(data, (byte)'^', 0, limit) >= 0 || Array.IndexOf(data, (byte)'`', 0, limit) >= 0) m.Scan(data, limit, true, found);
            }
            for (int i = 0; i < rules.Count; i++)
            {
                DetectRule r = rules[i];
                bool applies = r.ForAny
                    || (isScript && r.ForScript)
                    || (isLnk && r.ForLnk)
                    || (pe.IsPe && r.ForPe)
                    || (pe.IsPe && !signatureValid && r.ForPeUnsigned);
                if (!applies) continue;
                if (m.Matches(i, found)) hits.Add(new HeuristicHit(I18n.T(r.Name), r.Points, null));
            }
            return hits;
        }

        /// <summary>명령줄 분석(자동 실행 항목, 새로 시작된 프로세스).</summary>
        public static List<HeuristicHit> AnalyzeCommandLine(string command, IList<DetectRule> rules)
        {
            List<HeuristicHit> hits = new List<HeuristicHit>();
            if (string.IsNullOrEmpty(command)) return hits;
            string lower = command.ToLowerInvariant();
            string decoded = DecodeEncodedCommands(command);
            if (decoded.Length > 0)
            {
                hits.Add(new HeuristicHit(I18n.T("내용을 인코딩해 숨긴 PowerShell 명령"), 25, null));
                lower = lower + "\n" + decoded.ToLowerInvariant();
            }
            if (lower.IndexOf('^') >= 0 || lower.IndexOf('`') >= 0)
                lower = lower + "\n" + lower.Replace("^", "").Replace("`", "");
            if (rules != null)
                foreach (DetectRule r in rules)
                    if ((r.ForCmd || r.ForAny) && r.Matches(lower)) hits.Add(new HeuristicHit(I18n.T(r.Name), r.Points, null));
            return hits;
        }

        /// <summary>
        /// ZIP 안의 파일 이름을 살펴봅니다(압축을 풀지 않고 목록만 읽습니다).
        /// 메일·메신저로 퍼지는 악성코드는 ZIP 안에 스크립트나 바로 가기, 이중 확장자 파일을 넣는 경우가 많습니다.
        /// </summary>
        public static List<HeuristicHit> InspectZip(Stream zip)
        {
            List<HeuristicHit> hits = new List<HeuristicHit>();
            try
            {
                using (ZipArchive a = new ZipArchive(zip, ZipArchiveMode.Read, true))
                {
                    int scripts = 0, doubles = 0, exes = 0, seen = 0;
                    string firstScript = null, firstDouble = null;
                    foreach (ZipArchiveEntry e in a.Entries)
                    {
                        if (++seen > 20000) break;
                        string n = e.FullName;
                        if (n.EndsWith("/", StringComparison.Ordinal)) continue;
                        if (PathRules.HasDoubleExtension(n)) { doubles++; if (firstDouble == null) firstDouble = PathRules.FileName(n); }
                        string ext = PathRules.Extension(n);
                        if (PathRules.IsScriptType(n) || ext == ".lnk" || ext == ".scr" || ext == ".pif" || ext == ".hta")
                        {
                            scripts++;
                            if (firstScript == null) firstScript = PathRules.FileName(n);
                        }
                        else if (ext == ".exe" || ext == ".msi" || ext == ".com") exes++;
                    }
                    if (doubles > 0) hits.Add(new HeuristicHit(I18n.T("압축 파일 안에 이중 확장자 파일"), 30, firstDouble + (doubles > 1 ? I18n.T(" 외 ") + (doubles - 1) + I18n.Pick("개", " more") : "")));
                    // 스크립트가 아주 많으면 개발 자료(소스 묶음)일 가능성이 높아 점수를 주지 않습니다.
                    if (scripts > 0 && scripts <= 5 && seen <= 50)
                        hits.Add(new HeuristicHit(I18n.T("압축 파일 안에 스크립트·바로 가기 파일"), 20, firstScript + (scripts > 1 ? I18n.T(" 외 ") + (scripts - 1) + I18n.Pick("개", " more") : "")));
                }
            }
            catch (InvalidDataException) { }
            catch (IOException) { }
            catch (NotSupportedException) { }
            return hits;
        }
    }

    /// <summary>인터넷에서 받은 파일에 Windows가 붙이는 표시(Zone.Identifier)의 내용.</summary>
    public static class ZoneInfo
    {
        /// <summary>표시 내용을 해석합니다. zone 3(인터넷)·4(제한된 사이트)이면 인터넷에서 받은 파일입니다.</summary>
        public static bool Parse(string text, out int zone, out string source)
        {
            zone = -1;
            source = null;
            if (string.IsNullOrEmpty(text)) return false;
            string referrer = null;
            foreach (string raw in text.Replace("\r", "").Split('\n'))
            {
                string line = raw.Trim().TrimStart('﻿');
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                string val = line.Substring(eq + 1).Trim();
                if (key == "zoneid") { int z; if (int.TryParse(val, out z)) zone = z; }
                else if (key == "hosturl" && val.Length > 0) source = val;
                else if (key == "referrerurl" && val.Length > 0) referrer = val;
            }
            if (source == null) source = referrer;
            if (source != null) source = source.Trim();
            if (source != null && source.Length > 200) source = source.Substring(0, 200) + "…";
            return zone >= 0;
        }
    }
}
