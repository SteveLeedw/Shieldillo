// 개인정보(NPI) 검출 규칙. 글자에서 번호 모양을 찾고, 공개된 검증식(체크 숫자, 날짜, 발급 규칙)으로 걸러 냅니다.
// 검증식이 없는 번호(계좌·여권·라우팅 번호, 붙여 쓴 SSN)는 바로 앞뒤에 그 번호를 뜻하는 낱말이 있을 때만 셉니다.
// 찾은 값은 어디에도 그대로 남기지 않습니다. 화면·기록·보고서에는 가린 값(Mask)만 나갑니다.
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

namespace SecurityCheck.Core
{
    public enum PiiKind { Rrn, Foreigner, Ssn, Driver, Passport, Card, Account, Routing, Business, Corporate, Mobile, Email }

    /// <summary>번호의 무게. Identity·Financial이 하나라도 있으면 '개인정보 파일'로 봅니다.</summary>
    public enum PiiGroup { Identity, Financial, Business, Contact }

    /// <summary>왜 그 번호로 봤는가. 쓰는 사람이 오탐인지 가릴 때 봅니다.</summary>
    public enum PiiWhy { Format, Word, List }

    public class PiiHit
    {
        public PiiKind Kind;
        public string Masked;
        public int Index;
        public PiiWhy Why;
    }

    public class PiiSummary
    {
        public readonly int[] Counts = new int[PiiRules.KindCount];
        public readonly List<PiiHit> Samples = new List<PiiHit>();
        public int Total;
        internal HashSet<string> Seen;
        /// <summary>읽어 낸 것이 글자가 아니라 깨진 값(이진 데이터)이어서 검사하지 않았는가.</summary>
        public bool NotText;

        public int Count(PiiKind k) { return Counts[(int)k]; }

        public int CountOf(PiiGroup g)
        {
            int n = 0;
            for (int i = 0; i < Counts.Length; i++) if (PiiRules.GroupOf((PiiKind)i) == g) n += Counts[i];
            return n;
        }

        /// <summary>신분·금융 번호의 개수.</summary>
        public int Sensitive { get { return CountOf(PiiGroup.Identity) + CountOf(PiiGroup.Financial); } }

        /// <summary>알릴 만한 파일인가: 신분·금융 번호가 하나라도 있거나, 연락처·사업자 번호가 목록 수준으로 많을 때.</summary>
        public bool Notable { get { return Sensitive > 0 || Total - Sensitive >= PiiRules.ListThreshold; } }

        public void Add(PiiSummary other)
        {
            if (other == null) return;
            for (int i = 0; i < Counts.Length; i++) Counts[i] += other.Counts[i];
            Total += other.Total;
            foreach (PiiHit h in other.Samples) if (Samples.Count < PiiRules.MaxSamples) Samples.Add(h);
        }

        /// <summary>"주민등록번호 3 · 카드 번호 1" 꼴의 한 줄.</summary>
        public string Describe()
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < Counts.Length; i++)
            {
                if (Counts[i] == 0) continue;
                if (sb.Length > 0) sb.Append(" · ");
                sb.Append(PiiRules.Name((PiiKind)i)).Append(' ').Append(Counts[i]);
            }
            return sb.ToString();
        }

        /// <summary>가린 값 몇 개. 같은 값은 한 번만.</summary>
        public string SampleText(int max)
        {
            List<string> seen = new List<string>();
            foreach (PiiHit h in Samples)
            {
                string s = PiiRules.Name(h.Kind) + " " + h.Masked;
                if (!seen.Contains(s)) seen.Add(s);
                if (seen.Count >= max) break;
            }
            return string.Join(", ", seen.ToArray());
        }
    }

    public static class PiiRules
    {
        public const int KindCount = 12;
        public const int ListThreshold = 20;     // 연락처·사업자 번호만 있는 파일은 이만큼 있어야 '목록'으로 봄
        public const int MaxSamples = 12;
        public const int MaxTextChars = 8 * 1024 * 1024;
        /// <summary>검사 규칙의 판. 규칙(찾는 번호의 종류·판정 기준)을 바꾸면 올립니다 — '지난번에 없던 파일' 기억을 버리고 다시 보게 됩니다.</summary>
        public const string RulesVersion = "16";

        public static PiiGroup GroupOf(PiiKind k)
        {
            switch (k)
            {
                case PiiKind.Rrn: case PiiKind.Foreigner: case PiiKind.Ssn: case PiiKind.Driver: case PiiKind.Passport: return PiiGroup.Identity;
                case PiiKind.Card: case PiiKind.Account: case PiiKind.Routing: return PiiGroup.Financial;
                case PiiKind.Business: case PiiKind.Corporate: return PiiGroup.Business;
                default: return PiiGroup.Contact;
            }
        }

        public static string Name(PiiKind k)
        {
            switch (k)
            {
                case PiiKind.Rrn: return I18n.T("주민등록번호");
                case PiiKind.Foreigner: return I18n.T("외국인등록번호");
                case PiiKind.Ssn: return I18n.T("미국 사회보장번호(SSN)");
                case PiiKind.Driver: return I18n.T("운전면허번호");
                case PiiKind.Passport: return I18n.T("여권번호");
                case PiiKind.Card: return I18n.T("카드 번호");
                case PiiKind.Account: return I18n.T("계좌번호");
                case PiiKind.Routing: return I18n.T("은행 라우팅 번호");
                case PiiKind.Business: return I18n.T("사업자등록번호");
                case PiiKind.Corporate: return I18n.T("법인등록번호");
                case PiiKind.Mobile: return I18n.T("휴대폰 번호");
                default: return I18n.T("이메일 주소");
            }
        }

        /// <summary>이 번호를 어떻게 확인하는지(검사 패턴 설명용).</summary>
        public static string Rule(PiiKind k)
        {
            switch (k)
            {
                case PiiKind.Rrn: return I18n.T("생년월일과 검증 숫자 확인");
                case PiiKind.Foreigner: return I18n.T("생년월일과 검증 숫자 확인");
                case PiiKind.Ssn: return I18n.T("발급되지 않는 번호대 제외. 붙여 쓴 9자리는 'SSN' 같은 낱말이 곁에 있을 때만");
                case PiiKind.Driver: return I18n.T("지역 번호와 자릿수 확인");
                case PiiKind.Passport: return I18n.T("'여권' 같은 낱말이 곁에 있을 때만");
                case PiiKind.Card: return I18n.T("검증 숫자(룬 방식)와 카드사 번호대 확인");
                case PiiKind.Account: return I18n.T("'계좌' 같은 낱말이 곁에 있을 때만");
                case PiiKind.Routing: return I18n.T("검증 숫자 확인. 'routing' 같은 낱말이 곁에 있을 때만");
                case PiiKind.Business: return I18n.T("검증 숫자 확인");
                case PiiKind.Corporate: return I18n.T("검증 숫자 확인");
                case PiiKind.Mobile: return I18n.T("통신사 번호대와 자릿수 확인");
                default: return I18n.T("모양만 확인");
            }
        }

        const RegexOptions Opt = RegexOptions.CultureInvariant;
        const string B0 = @"(?<![0-9A-Za-z])", B1 = @"(?![0-9A-Za-z])";
        static readonly Regex ReId13 = new Regex(B0 + @"[0-9]{6}[ \t]?[-\u2013][ \t]?[0-9]{7}" + B1, Opt);
        static readonly Regex ReId13Plain = new Regex(@"(?<![0-9A-Za-z.\-])[0-9]{13}(?![0-9A-Za-z.\-])", Opt);
        static readonly Regex ReSsn = new Regex(B0 + @"[0-9]{3}([- ])[0-9]{2}\1[0-9]{4}" + B1, Opt);
        static readonly Regex ReNine = new Regex(@"(?<![0-9A-Za-z.\-])[0-9]{9}(?![0-9A-Za-z.\-])", Opt);
        static readonly Regex ReDriver = new Regex(B0 + @"[0-9]{2}-[0-9]{2}-[0-9]{6}-[0-9]{2}" + B1, Opt);
        static readonly Regex RePassport = new Regex(B0 + @"(?:[MSRODG][0-9]{8}|[MSRODG][0-9]{3}[A-Z][0-9]{4})" + B1, Opt);
        static readonly Regex ReCard = new Regex(B0 + @"(?:[0-9]{4}([- ]?)[0-9]{4}\1[0-9]{4}\1[0-9]{4}|[0-9]{4}([- ]?)[0-9]{6}\2[0-9]{5})" + B1, Opt);
        static readonly Regex ReBareLong = new Regex(@"(?<![0-9A-Za-z.\-])[0-9]{17,19}(?![0-9A-Za-z.\-])", Opt);
        static readonly Regex ReAccount = new Regex(B0 + @"[0-9]{2,6}-[0-9]{2,6}-[0-9]{2,8}(?:-[0-9]{1,3})?" + B1, Opt);
        static readonly Regex ReAccountPlain = new Regex(@"(?<![0-9A-Za-z.\-])[0-9]{10,14}(?![0-9A-Za-z.\-])", Opt);
        static readonly Regex ReBusiness = new Regex(B0 + @"[0-9]{3}-[0-9]{2}-[0-9]{5}" + B1, Opt);
        static readonly Regex ReMobile = new Regex(@"(?<![0-9A-Za-z+])(?:\+82[- ]?1[016789]|01[016789])[- .]?[0-9]{3,4}[- .]?[0-9]{4}" + B1, Opt);
        static readonly Regex ReEmail = new Regex(@"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,4}\.[A-Za-z]{2,24}(?![A-Za-z0-9\-])", Opt);

        static readonly string[] WordsSsn = { "ssn", "social security", "soc sec", "soc. sec", "사회보장" };
        static readonly string[] WordsPassport = { "여권", "passport" };
        static readonly string[] WordsAccount = { "계좌", "account", "acct", "a/c", "은행", "bank", "예금", "입금", "송금", "iban" };
        static readonly string[] WordsRouting = { "routing", "aba", "rtn", "라우팅" };
        static readonly string[] WordsCardPhrase = { "카드", "유효기간", "card number", "card no", "card num", "card_number", "cardnumber", "card_no", "cardno", "card-number", "credit card", "creditcard", "credit_card", "debit", "mastercard", "master card", "cvv", "cvc" };
        static readonly string[] WordsCardWord = { "card", "visa", "amex", "pan" };
        static readonly string[] WordsId13 = { "주민", "등록번호", "외국인", "신분", "생년", "resident", "rrn", "id no", "id number" };

        public static PiiSummary Scan(string text) { return Scan(text, false); }

        /// <summary>distinct: 같은 번호가 여러 번 나와도 한 번만 셉니다(글자를 여러 방법으로 풀어 본 PDF에서 겹쳐 세지 않으려고).</summary>
        public static PiiSummary Scan(string text, bool distinct)
        {
            PiiSummary sum = new PiiSummary();
            sum.Seen = distinct ? new HashSet<string>() : null;
            if (string.IsNullOrEmpty(text)) return sum;
            if (text.Length > MaxTextChars) text = text.Substring(0, MaxTextChars);
            // 이진 데이터를 글자로 잘못 읽은 것(메모장으로 열면 깨진 글자·한자로 보이는 파일)은 검사하지 않습니다.
            // 그런 값 속의 숫자는 우연히 번호 규칙에 맞을 뿐입니다.
            if (!LooksLikeText(text)) { sum.NotText = true; return sum; }
            List<int[]> taken = new List<int[]>();

            foreach (Match m in ReDriver.Matches(text))
                if (ValidDriver(m.Value)) Take(sum, taken, PiiKind.Driver, m);

            foreach (Match m in ReId13.Matches(text)) ClaimId13(sum, taken, m, true, PiiWhy.Format);
            // 이음표 없는 13자리 숫자는 데이터 파일(게임·프로그램 자료, 기록 파일)에 흔합니다. 아무 13자리 숫자나 넣어 보면
            // 700개에 하나쯤은 우연히 주민등록번호 규칙에 맞습니다. 그래서 이음표가 없으면 다음 둘 중 하나일 때만 셉니다.
            //   · 바로 앞뒤에 그 번호를 뜻하는 낱말이 있다(주민, 등록번호, 외국인, resident …)
            //   · 그 파일에 있는 13자리 숫자의 절반 이상이 번호 규칙에 맞는다(번호를 모아 둔 목록 — 우연이면 1%도 안 됨)
            List<Match> plain = new List<Match>();
            int plainValid = 0;
            foreach (Match m in ReId13Plain.Matches(text))
            {
                plain.Add(m);
                if (ValidRrn(m.Value, false) || ValidForeigner(m.Value)) plainValid++;
            }
            bool plainList = plainValid > 0 && plainValid * 2 >= plain.Count;
            foreach (Match m in plain)
            {
                bool word = Near(text, m, WordsId13);
                if (word || plainList) ClaimId13(sum, taken, m, false, word ? PiiWhy.Word : PiiWhy.List);
            }

            // 카드 번호: 4자리씩 띄우거나 이음표로 나눠 적은 것은 전처럼 셉니다. 붙여 적은 15·16자리 숫자는 프로그램 자료(JSON·기록 파일)의
            // 일련번호와 모양이 같고, 아무 숫자나 넣어도 스무 개에 하나쯤은 검증 숫자와 카드사 번호대가 우연히 맞습니다.
            // 그래서 붙여 적은 숫자는 다음 둘 중 하나일 때만 셉니다.
            //   · 바로 앞뒤에 카드를 뜻하는 낱말이 있다(카드, card number, visa, cvv …)
            //   · 그 파일에 붙여 적은 긴 숫자(15~19자리)의 절반 이상이 규칙에 맞는다(카드 번호만 적어 둔 메모·목록 — 일련번호가 가득한 자료 파일은 5~10%뿐)
            List<Match> cards = new List<Match>();
            int bare = 0, bareValid = 0;
            foreach (Match m in ReCard.Matches(text))
            {
                bool separated = m.Value.IndexOf('-') >= 0 || m.Value.IndexOf(' ') >= 0;
                bool valid = ValidCard(m.Value);
                if (!separated) { bare++; if (valid) bareValid++; }
                if (valid) cards.Add(m);
            }
            foreach (Match m in ReBareLong.Matches(text)) bare++;   // 카드 길이는 아니지만 같은 종류의 긴 일련번호(17~19자리)
            bool cardList = bareValid > 0 && bareValid * 2 >= bare;
            foreach (Match m in cards)
            {
                bool separated = m.Value.IndexOf('-') >= 0 || m.Value.IndexOf(' ') >= 0;
                bool word = !separated && (Near(text, m, WordsCardPhrase) || NearWord(text, m, WordsCardWord));
                if (separated || word || cardList) Take(sum, taken, PiiKind.Card, m, separated ? PiiWhy.Format : word ? PiiWhy.Word : PiiWhy.List);
            }

            foreach (Match m in ReBusiness.Matches(text))
                if (ValidBusiness(m.Value)) Take(sum, taken, PiiKind.Business, m);

            foreach (Match m in ReSsn.Matches(text))
                if (ValidSsn(m.Value)) Take(sum, taken, PiiKind.Ssn, m);

            foreach (Match m in ReNine.Matches(text))
            {
                if (Near(text, m, WordsSsn) && ValidSsn(m.Value)) Take(sum, taken, PiiKind.Ssn, m, PiiWhy.Word);
                else if (Near(text, m, WordsRouting) && ValidRouting(m.Value)) Take(sum, taken, PiiKind.Routing, m, PiiWhy.Word);
            }

            foreach (Match m in ReMobile.Matches(text))
                if (ValidMobile(m.Value)) Take(sum, taken, PiiKind.Mobile, m);

            foreach (Match m in RePassport.Matches(text))
                if (Near(text, m, WordsPassport)) Take(sum, taken, PiiKind.Passport, m, PiiWhy.Word);

            foreach (Match m in ReAccount.Matches(text))
            {
                int digits = Digits(m.Value).Length;
                if (digits >= 10 && digits <= 16 && NearWord(text, m, WordsAccount)) Take(sum, taken, PiiKind.Account, m, PiiWhy.Word);
            }
            foreach (Match m in ReAccountPlain.Matches(text))
                if (!LooksLikeUnixTime(m.Value) && NearWord(text, m, WordsAccount)) Take(sum, taken, PiiKind.Account, m, PiiWhy.Word);

            foreach (Match m in ReEmail.Matches(text)) Take(sum, taken, PiiKind.Email, m);
            return sum;
        }

        static void ClaimId13(PiiSummary sum, List<int[]> taken, Match m, bool hyphen, PiiWhy why)
        {
            string d = Digits(m.Value);
            if (ValidRrn(d, hyphen)) Take(sum, taken, PiiKind.Rrn, m, why);
            else if (ValidForeigner(d)) Take(sum, taken, PiiKind.Foreigner, m, why);
            else if (hyphen && ValidCorporate(d)) Take(sum, taken, PiiKind.Corporate, m, why);
        }

        /// <summary>왜 그 번호로 봤는지 한마디.</summary>
        public static string WhyText(PiiWhy why)
        {
            switch (why)
            {
                case PiiWhy.Word: return I18n.T("옆에 그 번호를 뜻하는 낱말이 있음");
                case PiiWhy.List: return I18n.T("이 파일의 같은 길이 숫자 절반 이상이 번호 규칙에 맞음");
                default: return I18n.T("번호 모양과 검증 규칙에 맞음");
            }
        }

        static void Take(PiiSummary sum, List<int[]> taken, PiiKind kind, Match m, PiiWhy why = PiiWhy.Format)
        {
            int s = m.Index, e = m.Index + m.Length;
            foreach (int[] t in taken) if (s < t[1] && e > t[0]) return;
            taken.Add(new int[] { s, e });
            if (sum.Seen != null)
            {
                string key = kind == PiiKind.Email ? m.Value.ToLowerInvariant() : Digits(m.Value);
                // 주민·외국인·법인 번호는 모양이 같아 종류를 가리지 않고 값으로만 견줍니다.
                if (!sum.Seen.Add((kind == PiiKind.Email || kind == PiiKind.Passport ? kind.ToString() : "n") + ":" + (kind == PiiKind.Passport ? m.Value : key))) return;
            }
            sum.Counts[(int)kind]++;
            sum.Total++;
            int same = 0;
            foreach (PiiHit h in sum.Samples) if (h.Kind == kind) same++;
            if (same < 3 && sum.Samples.Count < MaxSamples)
            {
                PiiHit hit = new PiiHit();
                hit.Kind = kind; hit.Index = s; hit.Masked = Mask(kind, m.Value); hit.Why = why;
                sum.Samples.Add(hit);
            }
        }

        /// <summary>번호 바로 앞 48자, 뒤 16자 안에 낱말이 있는가.</summary>
        static bool Near(string text, Match m, string[] words)
        {
            int s = Math.Max(0, m.Index - 48), e = Math.Min(text.Length, m.Index + m.Length + 16);
            string around = text.Substring(s, e - s).ToLowerInvariant();
            foreach (string w in words) if (around.IndexOf(w, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        /// <summary>
        /// Near와 같지만, 영어 낱말이 프로그램의 이름표 일부일 때는 치지 않습니다(account_id, accountId, bankCode, "accounts").
        /// 프로그램 자료·기록 파일에서 'account' 옆의 숫자는 대개 은행 계좌가 아니라 사용자 계정 번호입니다.
        /// 한글 낱말(계좌, 은행, 입금 …)은 뒤에 조사가 붙으므로 그대로 칩니다.
        /// </summary>
        static bool NearWord(string text, Match m, string[] words)
        {
            int s = Math.Max(0, m.Index - 48), e = Math.Min(text.Length, m.Index + m.Length + 16);
            string around = text.Substring(s, e - s).ToLowerInvariant();
            foreach (string w in words)
            {
                int from = 0;
                while (true)
                {
                    int at = around.IndexOf(w, from, StringComparison.Ordinal);
                    if (at < 0) break;
                    from = at + 1;
                    if (w[0] > 0x7F) return true;                                   // 한글 낱말
                    char before = at > 0 ? around[at - 1] : ' ', after = at + w.Length < around.Length ? around[at + w.Length] : ' ';
                    bool glued = before == '_' || after == '_' || (before >= 'a' && before <= 'z') || (after >= 'a' && after <= 'z') || (before >= '0' && before <= '9');
                    if (!glued) return true;
                }
            }
            return false;
        }

        /// <summary>프로그램이 적는 시각 값(1970년부터 센 초 10자리·밀리초 13자리, 2017~2033년)처럼 보이는가.</summary>
        static bool LooksLikeUnixTime(string digits)
        {
            if (digits.Length != 10 && digits.Length != 13) return false;
            return digits[0] == '1' && digits[1] >= '5' && digits[1] <= '9';
        }

        /// <summary>
        /// 사람이 읽는 글인가. 이진 데이터를 글자로 잘못 읽으면 제어 문자, 깨진 글자 표시(U+FFFD), 짝이 맞지 않는 대용 문자가 많이 섞입니다.
        /// 앞 20만 자에서 그런 글자가 1%를 넘으면 글이 아닌 것으로 봅니다.
        /// </summary>
        public static bool LooksLikeText(string text)
        {
            if (string.IsNullOrEmpty(text)) return true;
            int n = Math.Min(text.Length, 200000), bad = 0;
            for (int i = 0; i < n; i++)
            {
                char c = text[i];
                if (c < 0x20) { if (c != '\t' && c != '\r' && c != '\n' && c != '\f') bad++; }
                else if (c == '\uFFFD' || c == '\u007F') bad++;
                else if (char.IsHighSurrogate(c)) { if (i + 1 < n && char.IsLowSurrogate(text[i + 1])) i++; else bad++; }
                else if (char.IsLowSurrogate(c)) bad++;
            }
            return bad < 8 || bad * 100 <= n;
        }

        public static string Digits(string s)
        {
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s) if (c >= '0' && c <= '9') sb.Append(c);
            return sb.ToString();
        }

        static int D(string s, int i) { return s[i] - '0'; }

        static bool ValidDate(int year, int month, int day)
        {
            if (month < 1 || month > 12 || day < 1) return false;
            return day <= DateTime.DaysInMonth(year, month);
        }

        /// <summary>주민등록번호 13자리. 2020년 10월 이후 출생자는 뒷자리가 임의 번호라 검증 숫자를 보지 않습니다(이음표가 있을 때만 인정).</summary>
        public static bool ValidRrn(string d, bool hyphen)
        {
            if (d == null || d.Length != 13) return false;
            int g = D(d, 6);
            if (g < 1 || g > 4) return false;
            int year = (g <= 2 ? 1900 : 2000) + D(d, 0) * 10 + D(d, 1), month = D(d, 2) * 10 + D(d, 3), day = D(d, 4) * 10 + D(d, 5);
            if (!ValidDate(year, month, day)) return false;
            if (new DateTime(year, month, day) > DateTime.Today) return false;
            if (year > 2020 || (year == 2020 && month >= 10)) return hyphen;
            return IdCheck(d) == D(d, 12);
        }

        static int IdCheck(string d)
        {
            int[] w = { 2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5 };
            int sum = 0;
            for (int i = 0; i < 12; i++) sum += D(d, i) * w[i];
            return (11 - sum % 11) % 10;
        }

        public static bool ValidForeigner(string d)
        {
            if (d == null || d.Length != 13) return false;
            int g = D(d, 6);
            if (g < 5 || g > 8) return false;
            int year = (g <= 6 ? 1900 : 2000) + D(d, 0) * 10 + D(d, 1), month = D(d, 2) * 10 + D(d, 3), day = D(d, 4) * 10 + D(d, 5);
            if (!ValidDate(year, month, day) || new DateTime(year, month, day) > DateTime.Today) return false;
            return (IdCheck(d) + 2) % 10 == D(d, 12);
        }

        public static bool ValidCorporate(string d)
        {
            if (d == null || d.Length != 13) return false;
            int sum = 0;
            for (int i = 0; i < 12; i++) sum += D(d, i) * (i % 2 == 0 ? 1 : 2);
            return (10 - sum % 10) % 10 == D(d, 12);
        }

        public static bool ValidBusiness(string s)
        {
            string d = Digits(s);
            if (d.Length != 10 || d == "0000000000") return false;
            int[] w = { 1, 3, 7, 1, 3, 7, 1, 3, 5 };
            int sum = 0;
            for (int i = 0; i < 9; i++) sum += D(d, i) * w[i];
            sum += D(d, 8) * 5 / 10;
            return (10 - sum % 10) % 10 == D(d, 9);
        }

        /// <summary>미국 SSN: 앞 세 자리 000·666·900번대, 가운데 00, 끝 0000은 발급되지 않습니다. 널리 알려진 예시 번호도 뺍니다.</summary>
        public static bool ValidSsn(string s)
        {
            string d = Digits(s);
            if (d.Length != 9) return false;
            int area = int.Parse(d.Substring(0, 3)), group = int.Parse(d.Substring(3, 2)), serial = int.Parse(d.Substring(5, 4));
            if (area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0) return false;
            if (d == "123456789" || d == "078051120" || d == "219099999") return false;
            bool same = true;
            for (int i = 1; i < 9; i++) if (d[i] != d[0]) same = false;
            return !same;
        }

        /// <summary>미국 은행 라우팅 번호(ABA) 9자리: 3·7·1 가중치 합이 10의 배수, 앞 두 자리는 정해진 번호대.</summary>
        public static bool ValidRouting(string s)
        {
            string d = Digits(s);
            if (d.Length != 9) return false;
            int head = D(d, 0) * 10 + D(d, 1);
            if (!((head >= 1 && head <= 12) || (head >= 21 && head <= 32) || (head >= 61 && head <= 72) || head == 80)) return false;
            int sum = 3 * (D(d, 0) + D(d, 3) + D(d, 6)) + 7 * (D(d, 1) + D(d, 4) + D(d, 7)) + (D(d, 2) + D(d, 5) + D(d, 8));
            return sum % 10 == 0;
        }

        /// <summary>운전면허번호 12자리(지역 2 · 연도 2 · 일련 6 · 검증 2). 지역 번호 11~28만 인정합니다.</summary>
        public static bool ValidDriver(string s)
        {
            string d = Digits(s);
            if (d.Length != 12) return false;
            int region = D(d, 0) * 10 + D(d, 1);
            return region >= 11 && region <= 28 && d.Substring(4, 6) != "000000";
        }

        public static bool ValidCard(string s)
        {
            string d = Digits(s);
            if (d.Length != 15 && d.Length != 16) return false;
            char first = d[0];
            if (d.Length == 15 && !(d.StartsWith("34") || d.StartsWith("37"))) return false;
            if (d.Length == 16 && !(first == '4' || first == '5' || first == '2' || first == '6' || first == '9' || d.StartsWith("35") || d.StartsWith("36"))) return false;
            bool same = true;
            for (int i = 1; i < d.Length; i++) if (d[i] != d[0]) same = false;
            if (same) return false;
            int sum = 0;
            bool dbl = false;
            for (int i = d.Length - 1; i >= 0; i--)
            {
                int v = D(d, i);
                if (dbl) { v *= 2; if (v > 9) v -= 9; }
                sum += v;
                dbl = !dbl;
            }
            return sum % 10 == 0;
        }

        public static bool ValidMobile(string s)
        {
            string d = Digits(s);
            if (s.TrimStart().StartsWith("+82")) d = "0" + d.Substring(2);
            if (d.Length != 10 && d.Length != 11) return false;
            if (d.StartsWith("010") && d.Length != 11) return false;
            return !d.EndsWith("0000");
        }

        /// <summary>화면에 내보낼 가린 값. 원래 값을 되살릴 수 없을 만큼만 남깁니다.</summary>
        public static string Mask(PiiKind kind, string value)
        {
            string v = value.Trim();
            string d = Digits(v);
            switch (kind)
            {
                case PiiKind.Rrn:
                case PiiKind.Foreigner:
                case PiiKind.Corporate:
                    return d.Length == 13 ? d.Substring(0, 6) + "-" + d.Substring(6, 1) + "******" : Stars(v, 0, 0);
                case PiiKind.Ssn:
                    return d.Length == 9 ? "***-**-" + d.Substring(5) : Stars(v, 0, 0);
                case PiiKind.Card:
                    return d.Length >= 15 ? d.Substring(0, 4) + "-****-****-" + d.Substring(d.Length - 4) : Stars(v, 0, 0);
                case PiiKind.Mobile:
                    return d.Length >= 10 ? d.Substring(0, 3) + "-****-" + d.Substring(d.Length - 4) : Stars(v, 0, 0);
                case PiiKind.Email:
                    int at = v.IndexOf('@');
                    return at > 0 ? v.Substring(0, 1) + "***" + v.Substring(at) : "***";
                case PiiKind.Business:
                    return d.Length == 10 ? d.Substring(0, 3) + "-**-*****" : Stars(v, 0, 0);
                case PiiKind.Routing:
                    return d.Length == 9 ? d.Substring(0, 4) + "*****" : Stars(v, 0, 0);
                case PiiKind.Passport:
                    return Stars(v, 1, 2);
                case PiiKind.Driver:
                    return d.Length == 12 ? d.Substring(0, 2) + "-" + d.Substring(2, 2) + "-******-**" : Stars(v, 0, 0);
                default:
                    return Stars(v, 3, 2);
            }
        }

        /// <summary>앞 head자, 뒤 tail자만 남기고 숫자·글자를 *로 바꿉니다(이음표는 둠).</summary>
        static string Stars(string v, int head, int tail)
        {
            StringBuilder sb = new StringBuilder(v.Length);
            int n = 0, total = 0;
            foreach (char c in v) if (char.IsLetterOrDigit(c)) total++;
            foreach (char c in v)
            {
                if (!char.IsLetterOrDigit(c)) { sb.Append(c); continue; }
                sb.Append(n < head || n >= total - tail ? c : '*');
                n++;
            }
            return sb.ToString();
        }
    }
}
