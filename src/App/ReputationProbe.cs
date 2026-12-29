// 해시 평판 조회의 통신이 이 PC에서 실제로 되는지 확인하는 시험입니다(명령줄 --reputation-test <결과 파일>).
// 이 PC의 파일은 하나도 쓰지 않습니다. 누구에게나 똑같은 공개 값 두 개만 조회합니다:
//   1) 내용이 없는 파일(0바이트)의 SHA-256  2) 어떤 파일에도 없는 꾸며 낸 값
// 화면 문구가 아니어서 번역 대상에서 뺐습니다.
using System;
using System.IO;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    static class ReputationProbe
    {
        const string EmptyFile = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        const string MadeUp = "00000000000000000000000000000000000000000000000000000000deadbeef";

        public static int Run(string outFile)
        {
            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 평판 조회 통신 시험 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            log.Append("조회 서버: " + Reputation.Host + " (이 PC의 파일 해시는 보내지 않음, 공개 값 2개만 조회)\r\n");
            IHashLookup http = new HttpHashLookup();
            int fail = 0;
            fail += One(log, http, "빈 파일(0바이트)의 SHA-256", EmptyFile);
            fail += One(log, http, "꾸며 낸 값", MadeUp);
            log.Append(fail == 0 ? "결과: 서버 응답을 받고 해석함\r\n" : "결과: 실패 " + fail + "건\r\n");
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return fail == 0 ? 0 : 1;
        }

        static int One(StringBuilder log, IHashLookup http, string label, string sha)
        {
            DateTime t0 = DateTime.Now;
            HashInfo info = http.Lookup(sha);
            double sec = (DateTime.Now - t0).TotalSeconds;
            log.Append((info.Error == null ? "[응답] " : "[실패] ") + label + " — " + Reputation.Describe(info)
                + (info.Known ? " · 이름 " + info.FileName + " · 출처 " + info.Source : "") + " · " + sec.ToString("0.0") + "초\r\n");
            return info.Error == null ? 0 : 1;
        }
    }
}
