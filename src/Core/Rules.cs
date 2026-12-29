// 경로 규칙과 점수 판정. Windows API를 쓰지 않는 순수 로직이라 어디서든 시험할 수 있습니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public static class PathRules
    {
        static readonly string[] ExecutableExts = {
            ".exe", ".dll", ".sys", ".ocx", ".scr", ".com", ".cpl", ".msi", ".msp", ".drv", ".efi",
            ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".sct", ".hta", ".jar", ".lnk", ".pif"
        };
        // 글로 된 실행 파일(스크립트). 내용 규칙을 적용하는 대상입니다.
        static readonly string[] ScriptExts = {
            ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".sct", ".hta"
        };
        // 서명을 넣을 수 있는 형식만 서명 확인 대상입니다(스크립트의 "서명 없음"은 정상입니다).
        static readonly string[] SignableExts = {
            ".exe", ".dll", ".sys", ".ocx", ".scr", ".com", ".cpl", ".msi", ".msp", ".drv", ".efi"
        };
        static readonly string[] DocumentLikeExts = {
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".hwp", ".txt", ".jpg", ".jpeg",
            ".png", ".gif", ".mp3", ".mp4", ".avi", ".zip", ".rar", ".7z"
        };

        /// <summary>경로에서 파일 이름만. 운영체제와 관계없이 \ 와 / 를 모두 구분자로 봅니다.</summary>
        public static string FileName(string path)
        {
            if (path == null) return "";
            int i = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
            return i >= 0 ? path.Substring(i + 1) : path;
        }

        public static string Extension(string path)
        {
            string name = FileName(path);
            int i = name.LastIndexOf('.');
            return i > 0 ? name.Substring(i).ToLowerInvariant() : "";
        }

        public static bool IsExecutableType(string path)
        {
            return Array.IndexOf(ExecutableExts, Extension(path)) >= 0;
        }

        public static bool IsSignableType(string path)
        {
            return Array.IndexOf(SignableExts, Extension(path)) >= 0;
        }

        public static bool IsScriptType(string path)
        {
            return Array.IndexOf(ScriptExts, Extension(path)) >= 0;
        }

        /// <summary>문서·그림·영상·압축 파일처럼 실행되지 않아야 하는 확장자인지.</summary>
        public static bool IsDocumentLike(string path)
        {
            return Array.IndexOf(DocumentLikeExts, Extension(path)) >= 0;
        }

        /// <summary>"보고서.pdf.exe"처럼 문서 확장자 뒤에 실행 확장자가 붙은 이름.</summary>
        public static bool HasDoubleExtension(string path)
        {
            if (!IsExecutableType(path)) return false;
            string name = FileName(path);
            string withoutLast = name.Substring(0, name.LastIndexOf('.'));
            int i = withoutLast.LastIndexOf('.');
            if (i <= 0) return false;
            string inner = withoutLast.Substring(i).ToLowerInvariant().TrimEnd(' ');
            return Array.IndexOf(DocumentLikeExts, inner) >= 0;
        }

        static string Normalize(string p)
        {
            return (p ?? "").Replace('/', '\\').TrimEnd('\\').ToLowerInvariant();
        }

        /// <summary>path가 dir 안(또는 dir 자신)에 있는지. 대소문자와 구분자 차이는 무시합니다.</summary>
        public static bool IsUnder(string path, string dir)
        {
            string p = Normalize(path), d = Normalize(dir);
            if (d.Length == 0) return false;
            return p == d || p.StartsWith(d + "\\", StringComparison.Ordinal);
        }

        public static bool IsUnderAny(string path, IEnumerable<string> dirs)
        {
            if (dirs == null) return false;
            foreach (string d in dirs) if (IsUnder(path, d)) return true;
            return false;
        }
    }

    public static class Scoring
    {
        public const int DangerAt = 70;
        public const int CautionAt = 30;

        /// <summary>
        /// 결과의 신호들을 점수로 합쳐 Score, Verdict, Reasons를 채웁니다.
        /// 백신 탐지는 그 자체로 위험이고, 서명 없음 같은 약한 신호는 하나만으로는 위험이 되지 않습니다.
        /// </summary>
        public static void Apply(FileCheckResult r)
        {
            int score = 0;
            List<string> why = new List<string>();

            if (r.Defender == AvStatus.Detected)
            {
                score += 70;
                why.Add(I18n.T("Microsoft Defender 탐지: ") + (r.DefenderDetail ?? I18n.T("이름 확인 불가")) + " (+70)");
            }
            if (r.Amsi == AvStatus.Detected)
            {
                score += 70;
                why.Add(I18n.T("AMSI(설치된 백신) 탐지 (+70)"));
            }

            if (r.Signature == SignatureStatus.Tampered)
            {
                score += 50;
                why.Add(I18n.T("디지털 서명 손상: 서명 이후 파일 내용이 바뀜 (+50)"));
            }
            else if (r.Signature == SignatureStatus.Untrusted)
            {
                score += 25;
                why.Add(I18n.T("디지털 서명을 신뢰할 수 없음") + Detail(r.SignatureDetail) + " (+25)");
            }
            else if (r.Signature == SignatureStatus.Unsigned)
            {
                score += 15;
                why.Add(I18n.T("실행 파일에 디지털 서명 없음 (+15)"));
            }
            else if (r.Signature == SignatureStatus.Error)
            {
                why.Add(I18n.T("디지털 서명 확인 불가") + Detail(r.SignatureDetail));
            }

            if (r.SuspiciousLocation && r.IsExecutableType)
            {
                score += 20;
                why.Add(I18n.T("임시 폴더·AppData 등 주의 위치의 실행 파일 (+20)"));
            }
            if (r.DoubleExtension)
            {
                score += 30;
                why.Add(I18n.T("문서처럼 보이게 한 이중 확장자 (+30)"));
            }
            if (r.HashBlocked)
            {
                score += 100;
                why.Add(I18n.T("차단 목록에 등록된 파일(해시 일치) (+100)"));
            }
            if (r.Heuristics != null)
            {
                foreach (HeuristicHit h in r.Heuristics)
                {
                    score += h.Points;
                    why.Add(h.ToString());
                }
            }
            if (r.FromInternet && r.IsExecutableType)
            {
                score += 10;
                why.Add(I18n.T("인터넷에서 받은 실행 파일") + Detail(r.InternetSource) + " (+10)");
            }

            // 유효한 서명은 점수를 낮추지만, 백신이 탐지한 파일에는 적용하지 않습니다.
            bool avDetected = r.Defender == AvStatus.Detected || r.Amsi == AvStatus.Detected;
            bool validSig = !avDetected && (r.Signature == SignatureStatus.Valid || r.Signature == SignatureStatus.ValidCatalog);
            if (validSig && r.SignerTrusted)
            {
                score -= 30;
                why.Add(I18n.T("신뢰 목록의 서명자가 서명: ") + r.Signer + " (-30)");
            }
            else if (validSig)
            {
                score -= 10;
                why.Add(I18n.T("유효한 서명: ") + (r.Signer ?? I18n.T("서명자 확인 불가")) + " (-10)");
            }

            if (score < 0) score = 0;
            if (score > 100) score = 100;
            r.Score = score;
            r.Verdict = score >= DangerAt ? Verdict.Danger : score >= CautionAt ? Verdict.Caution : Verdict.Safe;

            if (!r.AvChecked)
                why.Add(I18n.T("백신 검사를 하지 못함: Defender ") + Labels.Of(r.Defender) + ", AMSI " + Labels.Of(r.Amsi));
            if (r.Error != null) why.Add(I18n.T("파일 읽기 오류: ") + r.Error);
            r.Reasons = why;
        }

        static string Detail(string d)
        {
            return string.IsNullOrEmpty(d) ? "" : " [" + d + "]";
        }
    }
}
