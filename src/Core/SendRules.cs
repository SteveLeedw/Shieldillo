// 보내기 흔적: 파일로 놓이지 않고 나가는 길(브라우저 업로드, 메신저 전송, 메일 첨부)을 직접 볼 수는 없으므로,
// 그 직전에 PC에 남는 흔적 두 가지를 봅니다.
//   1) 파일 선택 창: 어느 프로그램이 어느 파일을 골랐는지 Windows가 적어 두는 최근 목록
//   2) 클립보드: 개인정보가 든 파일이나 글자가 복사됐는지, 그 상태로 어느 창을 썼는지
// 다른 프로그램에 끼어들지 않고(후킹·드라이버 없음) Windows가 공개한 기능만 읽습니다. 그래서 "보냈다"가 아니라 "보낼 수 있었다"까지만 말합니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public enum AppKind { Other, Browser, Messenger, Mail, Transfer }

    public static class SendRules
    {
        static readonly string[] Browsers = { "chrome", "msedge", "firefox", "whale", "brave", "opera", "vivaldi", "iexplore", "arc", "chromium", "waterfox", "librewolf" };
        static readonly string[] Messengers = { "kakaotalk", "telegram", "slack", "teams", "ms-teams", "discord", "line", "whatsapp", "wechat", "signal", "skype", "zoom", "nateonmain", "band", "webexmta", "ciscocollabhost" };
        static readonly string[] Mails = { "outlook", "olk", "thunderbird", "hxoutlook", "hxtsr", "mailbird", "emclient", "mailclient" };
        static readonly string[] Transfers = { "filezilla", "winscp", "mstsc", "anydesk", "teamviewer", "putty", "pscp", "onedrive", "dropbox", "googledrivefs", "megasync", "rclone", "curl", "ftp", "bandizip", "7zfm", "alzip", "winrar" };

        /// <summary>"C:\...\Chrome.EXE" → "chrome"</summary>
        public static string BareName(string exe)
        {
            string s = (exe ?? "").Trim().Trim('"');
            int cut = s.LastIndexOfAny(new char[] { '\\', '/' });
            if (cut >= 0) s = s.Substring(cut + 1);
            if (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) s = s.Substring(0, s.Length - 4);
            return s.ToLowerInvariant();
        }

        public static AppKind Classify(string exe)
        {
            string n = BareName(exe);
            if (n.Length == 0) return AppKind.Other;
            if (Array.IndexOf(Browsers, n) >= 0) return AppKind.Browser;
            if (Array.IndexOf(Messengers, n) >= 0) return AppKind.Messenger;
            if (Array.IndexOf(Mails, n) >= 0) return AppKind.Mail;
            if (Array.IndexOf(Transfers, n) >= 0) return AppKind.Transfer;
            return AppKind.Other;
        }

        public static string KindName(AppKind k)
        {
            switch (k)
            {
                case AppKind.Browser: return I18n.T("브라우저");
                case AppKind.Messenger: return I18n.T("메신저");
                case AppKind.Mail: return I18n.T("메일");
                case AppKind.Transfer: return I18n.T("전송·원격·압축");
                default: return I18n.T("그 밖의 프로그램");
            }
        }

        /// <summary>"chrome (브라우저)"</summary>
        public static string Label(string exe)
        {
            string n = BareName(exe);
            return (n.Length == 0 ? "?" : n) + " (" + KindName(Classify(exe)) + ")";
        }

        /// <summary>선택 창에서 고른 파일이 방금 만들어졌거나 바뀌었으면 '열기'가 아니라 '저장'입니다(나가는 것이 아니므로 기록하지 않음).</summary>
        public static bool LooksSaved(DateTime utcNow, DateTime createdUtc, DateTime writtenUtc)
        {
            return Math.Abs((utcNow - createdUtc).TotalSeconds) < SaveWindowSeconds || Math.Abs((utcNow - writtenUtc).TotalSeconds) < SaveWindowSeconds;
        }

        /// <summary>창 제목을 기록에 넣기 좋게 줄입니다(탭·줄바꿈 제거, 60자까지).</summary>
        public static string ShortTitle(string title)
        {
            string s = (title ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim();
            return s.Length > 60 ? s.Substring(0, 60) + "…" : s;
        }

        public const int SaveWindowSeconds = 20;
        public const int ClipHoldMinutes = 10;

        /// <summary>
        /// 최근 목록이 바뀌었을 때 새로 고른 파일을 가려냅니다. before·now는 최근 것부터.
        /// 맨 앞이 그대로인데 목록이 다시 쓰였으면(stampChanged) 같은 파일을 또 고른 것입니다.
        /// </summary>
        public static List<string> NewPicks(IList<string> before, IList<string> now, bool stampChanged, int max)
        {
            List<string> picks = new List<string>();
            if (now == null || now.Count == 0) return picks;
            int at = -1;
            if (before != null && before.Count > 0)
                for (int i = 0; i < now.Count; i++)
                    if (string.Equals(now[i], before[0], StringComparison.OrdinalIgnoreCase)) { at = i; break; }
            if (at == 0) { if (stampChanged) picks.Add(now[0]); return picks; }
            int take = at < 0 ? Math.Min(now.Count, Math.Min(max, 3)) : Math.Min(at, max);
            for (int i = 0; i < take; i++) picks.Add(now[i]);
            return picks;
        }
    }
}
