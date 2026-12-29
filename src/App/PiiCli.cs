// 개인정보 검사를 명령줄로 돌려 결과를 글 파일에 적습니다(시험·확인용).  --pii-scan <폴더> --out <결과 파일>
// 화면 문구가 아니어서 번역 대상에서 뺐습니다. 번호는 가린 값만 적습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.App
{
    static class PiiCli
    {
        public static int Run(string folder, string outFile)
        {
            StringBuilder log = new StringBuilder();
            log.Append("Shieldillo " + Program.Version + " 개인정보 파일 검사 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            log.Append("폴더: " + folder + "\r\n");
            int code = 0;
            try
            {
                List<string> roots = new List<string>();
                roots.Add(folder);
                PiiScanResult r = new PiiScanner().Run(roots, null, null, null);
                log.Append("검사한 파일 " + r.Scanned + " · 개인정보 파일 " + r.Files.Count + " · 일부만 읽음 " + r.Partial + " · 클라우드에만 있음 " + r.CloudOnly
                    + " · 너무 큼 " + r.TooBig + " · 못 읽음 " + r.Unreadable + " · " + r.Seconds.ToString("0.0") + "초\r\n\r\n");
                if (r.IncompleteCount > 0) log.Append(MainForm.IncompleteText(r)).Append("\r\n");
                foreach (PiiFile f in r.Files)
                {
                    string rel = f.Path.StartsWith(folder, StringComparison.OrdinalIgnoreCase) ? f.Path.Substring(folder.Length).TrimStart('\\', '/') : f.Path;
                    log.Append(rel + "\r\n    " + f.Found.Describe() + "\r\n    " + f.Found.SampleText(6) + (f.Note == null ? "" : "\r\n    참고: " + f.Note) + "\r\n");
                }
            }
            catch (Exception e) { log.Append("오류: " + e + "\r\n"); code = 1; }
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return code;
        }
    }
}
