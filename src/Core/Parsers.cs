// 문자열 해석: 제거 명령 분해, Defender 명령줄 출력 해석, 레지스트리 날짜 형식.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public class CommandSpec
    {
        public string File;
        public string Arguments;
    }

    public static class UninstallCommand
    {
        static readonly string[] Exts = { ".exe", ".com", ".bat", ".cmd", ".msi", ".sys" };

        /// <summary>
        /// 레지스트리의 제거 명령을 실행 파일과 인수로 나눕니다.
        /// 예: "C:\Program Files\A B\unins.exe" /S  →  파일과 "/S"
        ///     C:\Program Files\A B\unins.exe /S    →  따옴표가 없어도 .exe 까지를 파일로 봅니다.
        ///     MsiExec.exe /I{GUID}                 →  제거가 되도록 /I 를 /X 로 바꿉니다.
        /// 해석할 수 없으면 null.
        /// </summary>
        public static CommandSpec Parse(string raw)
        {
            if (raw == null) return null;
            string s = raw.Trim();
            if (s.Length == 0) return null;
            CommandSpec c = new CommandSpec();
            if (s[0] == '"')
            {
                int end = s.IndexOf('"', 1);
                if (end < 0) return null;
                c.File = s.Substring(1, end - 1);
                c.Arguments = s.Substring(end + 1).Trim();
            }
            else
            {
                int cut = -1;
                string lower = s.ToLowerInvariant();
                foreach (string ext in Exts)
                {
                    int from = 0;
                    while (true)
                    {
                        int i = lower.IndexOf(ext, from, StringComparison.Ordinal);
                        if (i < 0) break;
                        int after = i + ext.Length;
                        if (after == s.Length || s[after] == ' ')
                        {
                            if (cut < 0 || after < cut) cut = after;
                            break;
                        }
                        from = after;
                    }
                }
                if (cut < 0)
                {
                    int sp = s.IndexOf(' ');
                    cut = sp < 0 ? s.Length : sp;
                }
                c.File = s.Substring(0, cut).Trim();
                c.Arguments = s.Substring(cut).Trim();
            }
            if (c.File.Length == 0) return null;
            if (PathRules.FileName(c.File).ToLowerInvariant().StartsWith("msiexec", StringComparison.Ordinal))
            {
                string a = c.Arguments;
                int i = a.IndexOf("/I{", StringComparison.OrdinalIgnoreCase);
                if (i >= 0) c.Arguments = a.Substring(0, i) + "/X{" + a.Substring(i + 3);
            }
            return c;
        }
    }

    public class DefenderDetection
    {
        public string Threat;
        public string File;
    }

    public static class DefenderOutput
    {
        /// <summary>
        /// MpCmdRun.exe -Scan ... -DisableRemediation 의 출력에서 탐지 목록을 뽑습니다.
        /// "Threat : 이름" 줄 뒤에 오는 "file : 경로" 줄들을 그 위협의 파일로 봅니다.
        /// </summary>
        public static List<DefenderDetection> Parse(string output)
        {
            List<DefenderDetection> list = new List<DefenderDetection>();
            if (output == null) return list;
            string threat = null;
            foreach (string raw in output.Replace("\r", "").Split('\n'))
            {
                int colon = raw.IndexOf(':');
                if (colon <= 0) continue;
                string key = raw.Substring(0, colon).Trim().ToLowerInvariant();
                string val = raw.Substring(colon + 1).Trim();
                if (key == "threat") threat = val;
                else if (key == "file" && val.Length > 0)
                {
                    DefenderDetection d = new DefenderDetection();
                    d.Threat = threat ?? I18n.T("이름 확인 불가");
                    // 압축 파일 안의 항목은 "경로->내부이름" 형태로 나옵니다. 바깥 파일 경로만 씁니다.
                    int arrow = val.IndexOf("->", StringComparison.Ordinal);
                    d.File = arrow > 0 ? val.Substring(0, arrow) : val;
                    list.Add(d);
                }
            }
            return list;
        }
    }

    public static class RegistryDate
    {
        /// <summary>레지스트리 InstallDate(yyyyMMdd)를 yyyy-MM-dd로. 형식이 다르면 "확인 불가".</summary>
        public static string Format(string raw)
        {
            string s = (raw ?? "").Trim();
            if (s.Length == 8)
            {
                int y, m, d;
                if (int.TryParse(s.Substring(0, 4), out y) && int.TryParse(s.Substring(4, 2), out m) && int.TryParse(s.Substring(6, 2), out d)
                    && y >= 1990 && y <= 2100 && m >= 1 && m <= 12 && d >= 1 && d <= 31)
                    return s.Substring(0, 4) + "-" + s.Substring(4, 2) + "-" + s.Substring(6, 2);
            }
            return I18n.T("확인 불가");
        }
    }
}
