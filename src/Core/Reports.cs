// 점검 결과를 CSV와 HTML 파일로 저장합니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public static class Reports
    {
        static readonly string[] Header = {
            I18n.T("판정"), I18n.T("점수"), I18n.T("파일"), I18n.T("크기(바이트)"), "SHA-256", I18n.T("서명"), I18n.T("서명자"), "Defender", "AMSI", I18n.T("판단 근거")
        };

        static string[] Row(FileCheckResult r)
        {
            return new string[] {
                r.VerdictText, r.Score.ToString(), r.Path, r.Size.ToString(), r.Sha256 ?? I18n.T("확인 불가"),
                Labels.Of(r.Signature), r.Signer ?? "",
                Labels.Of(r.Defender) + (string.IsNullOrEmpty(r.DefenderDetail) ? "" : " (" + r.DefenderDetail + ")"),
                Labels.Of(r.Amsi) + (string.IsNullOrEmpty(r.AmsiDetail) ? "" : " (" + r.AmsiDetail + ")"),
                string.Join(" / ", r.Reasons.ToArray())
            };
        }

        public static string CsvField(string s)
        {
            s = s ?? "";
            // 엑셀이 수식으로 실행하지 않도록 = + - @ 로 시작하는 값 앞에 작은따옴표를 붙입니다.
            if (s.Length > 1 && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@')) s = "'" + s;
            if (s.IndexOfAny(new char[] { ',', '"', '\r', '\n' }) >= 0) return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }

        public static string ToCsv(IEnumerable<FileCheckResult> results)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(string.Join(",", Header)).Append("\r\n");
            foreach (FileCheckResult r in results)
            {
                string[] row = Row(r);
                for (int i = 0; i < row.Length; i++)
                {
                    if (i > 0) sb.Append(',');
                    sb.Append(CsvField(row[i]));
                }
                sb.Append("\r\n");
            }
            return sb.ToString();
        }

        public static string Html(string s)
        {
            return (s ?? "").Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
        }

        public static string ToHtml(IList<FileCheckResult> results, string environmentNote, DateTime when)
        {
            int danger = 0, caution = 0, safe = 0;
            foreach (FileCheckResult r in results)
            {
                if (r.Verdict == Verdict.Danger) danger++;
                else if (r.Verdict == Verdict.Caution) caution++;
                else safe++;
            }
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><title>보안 점검 보고서</title><style>"))
              .Append("body{font-family:'Malgun Gothic',sans-serif;margin:24px;color:#222}h1{font-size:20px}")
              .Append("table{border-collapse:collapse;width:100%;font-size:12px}th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-all}")
              .Append("th{background:#f0f0f0}.v2{background:#fde0e0}.v1{background:#fff4d6}.mono{font-family:Consolas,monospace}")
              .Append(I18n.T("</style></head><body><h1>보안 점검 보고서</h1>"));
            sb.Append(I18n.T("<p>작성: ")).Append(Html(when.ToString("yyyy-MM-dd HH:mm:ss")))
              .Append(I18n.T(" · 파일 ")).Append(results.Count).Append(I18n.T("개 · 위험 ")).Append(danger)
              .Append(I18n.T(" · 주의 ")).Append(caution).Append(I18n.T(" · 안전 ")).Append(safe).Append("</p>");
            if (!string.IsNullOrEmpty(environmentNote)) sb.Append("<p>").Append(Html(environmentNote)).Append("</p>");
            sb.Append("<table><tr>");
            foreach (string h in Header) sb.Append("<th>").Append(Html(h)).Append("</th>");
            sb.Append("</tr>");
            foreach (FileCheckResult r in results)
            {
                string[] row = Row(r);
                sb.Append("<tr class=\"v").Append((int)r.Verdict).Append("\">");
                for (int i = 0; i < row.Length; i++)
                    sb.Append(i == 4 ? "<td class=\"mono\">" : "<td>").Append(Html(row[i])).Append("</td>");
                sb.Append("</tr>");
            }
            sb.Append("</table></body></html>");
            return sb.ToString();
        }

        public static void SaveCsv(string path, IEnumerable<FileCheckResult> results)
        {
            File.WriteAllText(path, ToCsv(results), new UTF8Encoding(true));
        }

        public static void SaveHtml(string path, IList<FileCheckResult> results, string environmentNote)
        {
            File.WriteAllText(path, ToHtml(results, environmentNote, DateTime.Now), new UTF8Encoding(false));
        }
    }
}
