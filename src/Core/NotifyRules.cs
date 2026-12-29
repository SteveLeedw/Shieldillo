// 브라우저에서 '알림 허용'을 받은 사이트 가운데 가짜 경고·광고를 보내는 곳처럼 보이는 것을 가립니다.
// 화면 구석에 뜨는 "바이러스에 감염됐습니다" 같은 가짜 경고는 대부분 이 허용에서 옵니다(백신은 이것을 막지 않습니다).
// 규칙은 주소 모양만 봅니다: 주소가 숫자(IP)인지, 암호화되지 않은 http인지, 이런 용도로 자주 쓰이는 끝자리(.xyz 등)인지,
// 이름에 push·notif·captcha 같은 낱말이 들었는지. 사이트에 접속하거나 평판을 조회하지는 않습니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public static class NotifyRules
    {
        static readonly string[] Tlds = { "xyz", "top", "click", "icu", "cfd", "sbs", "buzz", "monster", "rest", "quest", "cam", "bid", "loan", "work", "gdn", "cyou", "pw", "tk", "ml", "ga", "cf", "gq" };
        static readonly string[] Words = { "push", "notif", "captcha", "robot", "verify", "alert", "prize", "winner", "reward", "lucky", "antivirus", "virus", "cleaner", "adblock", "subscribe", "allow" };

        /// <summary>알림 허용 목록의 한 줄(예: https://example.com:443,*)에서 사이트 이름만. http면 앞에 "http://"를 남깁니다.</summary>
        public static string Site(string key)
        {
            string s = key ?? "";
            int comma = s.IndexOf(',');
            if (comma > 0) s = s.Substring(0, comma);
            s = s.Trim();
            if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) s = s.Substring(8);
            if (s.EndsWith(":443", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 4);
            if (s.EndsWith(":80", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 3);
            return s.TrimEnd('/');
        }

        /// <summary>가짜 경고·광고 알림을 보내는 곳처럼 보이면 그 까닭, 아니면 null.</summary>
        public static string Why(string site)
        {
            string s = (site ?? "").Trim().ToLowerInvariant();
            if (s.Length == 0) return null;
            if (s.StartsWith("http://", StringComparison.Ordinal)) return I18n.T("암호화되지 않은 주소(http)");
            string host = s;
            int slash = host.IndexOf('/'); if (slash >= 0) host = host.Substring(0, slash);
            int colon = host.LastIndexOf(':'); if (colon > 0) host = host.Substring(0, colon);
            if (host.StartsWith("[*.]", StringComparison.Ordinal)) host = host.Substring(4);
            string[] labels = host.Split('.');
            bool ip = labels.Length == 4;
            foreach (string l in labels) { int n; if (!int.TryParse(l, out n)) { ip = false; break; } }
            if (ip) return I18n.T("이름 없이 숫자로 된 주소");
            if (labels.Length < 2) return null;
            string tld = labels[labels.Length - 1];
            if (Array.IndexOf(Tlds, tld) >= 0) return I18n.T("가짜 알림에 자주 쓰이는 주소 끝자리(.") + tld + ")";
            // 이름 쪽(맨 끝 두 마디를 뺀 앞부분과 둘째 마디)에 그런 낱말이 있는지. 잘 알려진 서비스의 주소는 건드리지 않습니다.
            if (WellKnown(host)) return null;
            for (int i = 0; i < labels.Length - 1; i++)
                foreach (string w in Words)
                    if (labels[i].IndexOf(w, StringComparison.Ordinal) >= 0) return I18n.T("이름에 알림·경품·검사를 뜻하는 낱말(") + w + ")";
            return null;
        }

        static readonly string[] Known = { "google.com", "youtube.com", "microsoft.com", "office.com", "live.com", "outlook.com", "slack.com", "naver.com", "daum.net", "kakao.com", "github.com", "facebook.com", "instagram.com", "x.com", "twitter.com", "linkedin.com", "discord.com", "whatsapp.com", "telegram.org", "notion.so", "zoom.us", "amazon.com", "apple.com", "anthropic.com", "claude.ai", "openai.com", "chatgpt.com", "reddit.com", "twitch.tv" };

        static bool WellKnown(string host)
        {
            foreach (string k in Known)
                if (host == k || host.EndsWith("." + k, StringComparison.Ordinal)) return true;
            return false;
        }

        /// <summary>의심스러운 것을 앞에 모읍니다. suspicious에는 "사이트 — 까닭"을 넣습니다.</summary>
        public static void Sort(IList<string> sites, List<string> suspicious, List<string> others)
        {
            foreach (string s in sites)
            {
                string why = Why(s);
                if (why != null) suspicious.Add(s + " — " + why); else others.Add(s);
            }
            suspicious.Sort(StringComparer.OrdinalIgnoreCase);
            others.Sort(StringComparer.OrdinalIgnoreCase);
        }
    }
}
