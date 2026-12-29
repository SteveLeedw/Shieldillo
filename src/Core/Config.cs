// 사용자가 메모장으로 고칠 수 있는 설정 파일(한 줄에 하나, #은 주석).
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class AppConfig
    {
        public List<string> TrustedSigners = new List<string>();
        public List<string> SecurityKeywords = new List<string>();
        /// <summary>자체 탐지 규칙(detect-rules.txt).</summary>
        public List<DetectRule> DetectRules = new List<DetectRule>();
        /// <summary>형식이 맞지 않아 읽지 못한 규칙 줄 수.</summary>
        public int BadRuleLines;
        /// <summary>차단할 파일의 SHA-256 목록(blocked-hashes.txt). 소문자.</summary>
        public Dictionary<string, bool> BlockedHashes = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        /// <summary>검사에서 뺄 폴더(exclude-paths.txt).</summary>
        public List<string> ExcludePaths = new List<string>();
        public string ConfigDir;

        public const string TrustedFile = "trusted-signers.txt";
        public const string KeywordFile = "security-programs.txt";
        public const string RuleFile = "detect-rules.txt";
        public const string HashFile = "blocked-hashes.txt";
        public const string ExcludeFile = "exclude-paths.txt";

        static readonly string[] DefaultHashes = {
            I18n.T("# 차단할 파일의 SHA-256 해시 목록입니다. 한 줄에 하나(64자리 16진수). 해시 뒤에 공백을 두고 메모를 적을 수 있습니다."),
            I18n.T("# 여기 있는 해시와 같은 파일은 다른 신호와 관계없이 위험으로 판정합니다."),
            I18n.T("# 점검 결과에서 고른 파일을 '차단 목록에 추가'하면 이 파일에 한 줄이 추가됩니다.")
        };

        static readonly string[] DefaultExcludes = {
            I18n.T("# 검사에서 뺄 폴더입니다. 한 줄에 하나, 전체 경로로 적습니다(하위 폴더 포함)."),
            I18n.T("# 예: D:\\개발\\node_modules")
        };

        static readonly string[] DefaultTrusted = {
            I18n.T("# 신뢰하는 서명자 목록입니다. 한 줄에 하나씩, 인증서의 서명자 이름과 정확히 같아야 합니다(대소문자 무시)."),
            I18n.T("# 여기 있는 서명자의 유효한 서명이 있으면 점수를 30점 낮춥니다. 백신 탐지는 이 목록과 관계없이 위험으로 판정합니다."),
            "Microsoft Corporation",
            "Microsoft Windows",
            "Microsoft Windows Publisher",
            "Microsoft Windows Hardware Compatibility Publisher",
            "Microsoft 3rd Party Application Component"
        };

        static readonly string[] DefaultKeywords = {
            I18n.T("# 보안 프로그램으로 분류할 이름·게시자 키워드입니다. 한 줄에 하나씩, 포함되면 일치로 봅니다(대소문자 무시)."),
            I18n.T("# 은행·공공기관 사이트가 설치시키는 프로그램 위주의 기본 목록이며, 직접 추가·삭제할 수 있습니다."),
            "nProtect", "INCA Internet", "TouchEn", "RaonSecure", "라온시큐어", "AhnLab Safe Transaction", "ASTx",
            "Veraport", "Wizvera", "위즈베라", "Delfino", "MagicLine", "Dreamsecurity", "드림시큐리티", "INISAFE",
            "CrossWeb", "Initech", "이니텍", "IPinside", "Interezen", "인터리젠", "AnySign", "XecureWeb", "SoftForum",
            "소프트포럼", "KeySharp", "UniSign", "CrossCert", "한국전자인증", "SoftCamp", "소프트캠프", "Secure KeyStroke",
            "Markany", "마크애니", "ePageSafer", "Fasoo", "파수", "KSCertRelay", "SignKorea", "VestCert", "Yessign",
            "TrustNet", "nxKey", "IPLogic", "키보드보안", "공인인증", "공동인증"
        };

        public static AppConfig Load(string configDir)
        {
            AppConfig c = new AppConfig();
            c.ConfigDir = configDir;
            c.TrustedSigners = ReadList(Path.Combine(configDir, TrustedFile), DefaultTrusted);
            c.SecurityKeywords = ReadList(Path.Combine(configDir, KeywordFile), DefaultKeywords);
            c.DetectRules = ParseRules(ReadList(Path.Combine(configDir, RuleFile), DefaultRules.Lines()), out c.BadRuleLines);
            foreach (string line in ReadList(Path.Combine(configDir, HashFile), DefaultHashes))
            {
                string h = HashOf(line);
                if (h != null) c.BlockedHashes[h] = true;
            }
            foreach (string line in ReadList(Path.Combine(configDir, ExcludeFile), DefaultExcludes))
                if (line.Length > 3) c.ExcludePaths.Add(Environment.ExpandEnvironmentVariables(line));
            return c;
        }

        /// <summary>파일이 없으면 기본 내용으로 만들고(만들 수 없으면 기본값만 사용), 주석과 빈 줄을 뺀 목록을 돌려줍니다.</summary>
        static List<string> ReadList(string path, string[] defaults)
        {
            string[] lines = defaults;
            try
            {
                if (File.Exists(path)) lines = File.ReadAllLines(path, Encoding.UTF8);
                else
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(path));
                    File.WriteAllLines(path, defaults, new UTF8Encoding(true));
                }
            }
            catch { lines = defaults; }
            return ParseList(lines);
        }

        public static List<string> ParseList(IEnumerable<string> lines)
        {
            List<string> list = new List<string>();
            foreach (string raw in lines)
            {
                string s = (raw ?? "").Trim();
                if (s.Length == 0 || s[0] == '#') continue;
                list.Add(s);
            }
            return list;
        }

        public static List<DetectRule> ParseRules(IEnumerable<string> lines, out int bad)
        {
            List<DetectRule> rules = new List<DetectRule>();
            bad = 0;
            foreach (string line in lines)
            {
                DetectRule r = DetectRule.Parse(line);
                if (r == null) bad++; else rules.Add(r);
            }
            return rules;
        }

        /// <summary>내장된 기본 규칙(파일을 읽지 않음). 자가 진단과 설정 파일을 쓸 수 없는 환경에서 씁니다.</summary>
        public static List<DetectRule> BuiltInRules()
        {
            int bad;
            return ParseRules(ParseList(DefaultRules.Lines()), out bad);
        }

        /// <summary>줄 맨 앞의 64자리 16진수를 소문자로 돌려줍니다. 해시가 아니면 null.</summary>
        public static string HashOf(string line)
        {
            string s = (line ?? "").Trim();
            if (s.Length < 64) return null;
            for (int i = 0; i < 64; i++)
            {
                char ch = s[i];
                bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
                if (!hex) return null;
            }
            if (s.Length > 64 && !char.IsWhiteSpace(s[64])) return null;
            return s.Substring(0, 64).ToLowerInvariant();
        }

        public bool IsBlockedHash(string sha256)
        {
            return !string.IsNullOrEmpty(sha256) && BlockedHashes.ContainsKey(sha256);
        }

        /// <summary>차단 목록 파일에 해시 한 줄을 추가합니다. 이미 있으면 false.</summary>
        public bool AddBlockedHash(string sha256, string note)
        {
            string h = HashOf(sha256);
            if (h == null) throw new ArgumentException(I18n.T("SHA-256 해시가 아닙니다."));
            if (BlockedHashes.ContainsKey(h)) return false;
            string path = Path.Combine(ConfigDir, HashFile);
            string clean = (note ?? "").Replace("\r", " ").Replace("\n", " ").Trim();
            File.AppendAllText(path, h + (clean.Length > 0 ? "  " + clean : "") + "\r\n", new UTF8Encoding(false));
            BlockedHashes[h] = true;
            return true;
        }

        public bool IsTrustedSigner(string signer)
        {
            if (string.IsNullOrEmpty(signer)) return false;
            foreach (string t in TrustedSigners)
                if (string.Equals(t, signer.Trim(), StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public bool IsSecurityProgram(string name, string publisher)
        {
            string hay = (name ?? "") + "\n" + (publisher ?? "");
            foreach (string k in SecurityKeywords)
                if (hay.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }
    }

    /// <summary>프로그램 설정(실시간 감시 옵션 등). 이름=값 한 줄씩 저장합니다.</summary>
    public class Settings
    {
        readonly string path;
        readonly Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public Settings(string filePath)
        {
            path = filePath;
            try
            {
                if (File.Exists(path))
                    foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
                    {
                        int eq = raw.IndexOf('=');
                        if (eq > 0 && raw[0] != '#') values[raw.Substring(0, eq).Trim()] = raw.Substring(eq + 1).Trim();
                    }
            }
            catch { }
        }

        public string Get(string name, string fallback)
        {
            string v;
            return values.TryGetValue(name, out v) ? v : fallback;
        }

        public bool GetBool(string name, bool fallback)
        {
            string v = Get(name, null);
            if (v == null) return fallback;
            return v == "1" || string.Equals(v, "true", StringComparison.OrdinalIgnoreCase);
        }

        public void Set(string name, string value) { values[name] = value ?? ""; }
        public void SetBool(string name, bool value) { values[name] = value ? "1" : "0"; }

        /// <summary>저장에 실패하면 false(설정은 메모리에만 남습니다).</summary>
        public bool Save()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                List<string> lines = new List<string>();
                foreach (KeyValuePair<string, string> kv in values) lines.Add(kv.Key + "=" + kv.Value);
                lines.Sort(StringComparer.OrdinalIgnoreCase);
                File.WriteAllLines(path, lines.ToArray(), new UTF8Encoding(true));
                return true;
            }
            catch { return false; }
        }
    }
}
