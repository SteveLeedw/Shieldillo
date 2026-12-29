// 해시 평판 조회의 통신 부분. 이 프로그램에서 인터넷으로 나가는 코드는 이 파일 하나뿐이고,
// 사용자가 '환경' 화면에서 평판 조회를 켠 뒤 '평판 조회'를 눌러 확인 창에서 승인했을 때만 불립니다.
// 보내는 것: SHA-256 값이 들어간 주소 한 줄(GET). 파일 내용·이름·경로, PC 이름, 사용자 이름은 보내지 않습니다.
using System;
using System.IO;
using System.Net;
using System.Text;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public class HttpHashLookup : IHashLookup
    {
        public HashInfo Lookup(string sha256)
        {
            HashInfo fail = new HashInfo();
            if (!Reputation.IsSha256(sha256)) { fail.Error = I18n.T("SHA-256 아님"); return fail; }
            try
            {
                ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072;     // TLS 1.2
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(Reputation.Url(sha256));
                req.Method = "GET";
                req.Accept = "application/json";
                req.UserAgent = "Shieldillo";
                req.Timeout = 8000;
                req.ReadWriteTimeout = 8000;
                req.AllowAutoRedirect = false;
                try
                {
                    using (HttpWebResponse res = (HttpWebResponse)req.GetResponse())
                        return Reputation.Parse((int)res.StatusCode, ReadBody(res));
                }
                catch (WebException e)
                {
                    HttpWebResponse res = e.Response as HttpWebResponse;
                    if (res != null) using (res) return Reputation.Parse((int)res.StatusCode, "");
                    fail.Error = e.Status.ToString();
                    return fail;
                }
            }
            catch (Exception e) { fail.Error = e.GetType().Name; return fail; }
        }

        static string ReadBody(HttpWebResponse res)
        {
            using (Stream s = res.GetResponseStream())
            using (StreamReader r = new StreamReader(s, Encoding.UTF8))
            {
                char[] buf = new char[65536];      // 응답은 작습니다. 그보다 길면 앞부분만 읽습니다.
                int n = r.ReadBlock(buf, 0, buf.Length);
                return new string(buf, 0, n);
            }
        }
    }
}
