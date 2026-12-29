// 파일 읽기 감사 기록에서 "기록할 만한 읽기"를 가립니다.
// 개인정보 파일은 백신, 검색 색인, 탐색기 미리 보기, 이 프로그램 자신도 읽습니다. 그런 읽기는 나가는 것이 아니므로 뺍니다.
using System;

namespace SecurityCheck.Core
{
    public static class ReadRules
    {
        static readonly string[] Quiet = { "system", "explorer", "searchindexer", "searchprotocolhost", "searchfilterhost", "searchhost", "msmpeng", "nissrv", "mssense",
            "svchost", "dllhost", "tiworker", "trustedinstaller", "compattelrunner", "sihost", "taskhostw", "smartscreen", "mrt", "sdxhelper", "claude", "prevhost", "wermgr" };
        static readonly string[] QuietPrefixes = { "v3", "asd", "ahn", "mpdefender" };

        /// <summary>백신·색인·탐색기처럼 파일을 읽어도 밖으로 보내지 않는 프로그램, 또는 이 프로그램 자신.</summary>
        public static bool IsQuiet(string exe, string self)
        {
            string n = SendRules.BareName(exe);
            if (n.Length == 0 || n == (self ?? "")) return true;
            if (Array.IndexOf(Quiet, n) >= 0) return true;
            foreach (string p in QuietPrefixes) if (n.StartsWith(p, StringComparison.Ordinal)) return true;
            return false;
        }

        /// <summary>이 읽기를 기록할지: 브라우저·메신저·메일·전송 프로그램이면 기록. allApps면 조용한 프로그램만 빼고 모두.</summary>
        public static bool Worth(string exe, bool allApps, string self)
        {
            if (IsQuiet(exe, self)) return false;
            return allApps || SendRules.Classify(exe) != AppKind.Other;
        }

        /// <summary>같은 프로그램이 같은 파일을 이 시간 안에 다시 읽은 것은 한 번으로 칩니다(파일 하나를 여러 번 나눠 읽기 때문).</summary>
        public const int SameReadSeconds = 60;
    }
}
