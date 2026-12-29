// 백신이 붙인 탐지 이름을 쉬운 말로 풉니다. 예) Trojan:Win32/Wacatac.H!ml
//   종류(Trojan) : 대상(Win32) / 이름(Wacatac) . 변종(H) ! 붙임말(ml)
// 이름의 뜻만 풀 뿐이고, 그 파일이 실제로 무엇인지는 판단하지 않습니다. 이름 규칙은 Microsoft가 공개한 표기 방식입니다.
using System;
using System.Collections.Generic;
using System.Text;

namespace SecurityCheck.Core
{
    public class ThreatNameInfo
    {
        public string Raw = "", Type = "", Platform = "", Family = "", Suffix = "";
        /// <summary>종류를 쉬운 말로.</summary>
        public string Kind = "";
        /// <summary>얼마나 확실한 이름인지(추정 판정이면 그 설명). 없으면 빈 글.</summary>
        public string Certainty = "";
        /// <summary>추정(기계 학습·행동·평판) 판정이라 오탐일 수 있는가.</summary>
        public bool Heuristic;
        /// <summary>대체로 덜 급한 종류인가(원하지 않는 프로그램, 도구류).</summary>
        public bool LowSeverity;
    }

    /// <summary>백신이 그 탐지를 어떻게 처리했는지.</summary>
    public enum AvOutcome { Unknown, None, Handled, Allowed, Failed, Unclear }

    public static class ThreatNames
    {
        public static ThreatNameInfo Parse(string name)
        {
            ThreatNameInfo info = new ThreatNameInfo();
            info.Raw = (name ?? "").Trim();
            string rest = info.Raw;
            int colon = rest.IndexOf(':');
            if (colon > 0) { info.Type = rest.Substring(0, colon); rest = rest.Substring(colon + 1); }
            int bang = rest.LastIndexOf('!');
            if (bang >= 0) { info.Suffix = rest.Substring(bang + 1); rest = rest.Substring(0, bang); }
            int slash = rest.IndexOf('/');
            if (slash >= 0) { info.Platform = rest.Substring(0, slash); rest = rest.Substring(slash + 1); }
            int dot = rest.IndexOf('.');
            info.Family = dot > 0 ? rest.Substring(0, dot) : rest;
            info.Kind = KindOf(info.Type, out info.LowSeverity);
            info.Certainty = CertaintyOf(info.Type, info.Suffix, out info.Heuristic);
            return info;
        }

        static string KindOf(string type, out bool low)
        {
            low = false;
            switch ((type ?? "").ToLowerInvariant())
            {
                case "trojan": return I18n.T("정상 프로그램인 척하는 악성 프로그램(트로이 목마)");
                case "trojandownloader": case "trojandropper": return I18n.T("다른 악성 프로그램을 내려받거나 풀어 놓는 프로그램");
                case "trojanspy": case "pws": case "spyware": return I18n.T("암호나 개인 정보를 훔치는 프로그램");
                case "backdoor": return I18n.T("바깥에서 이 PC를 조종할 수 있게 뒷문을 여는 프로그램");
                case "ransom": return I18n.T("파일을 암호화하고 돈을 요구하는 프로그램(랜섬웨어)");
                case "worm": return I18n.T("스스로 다른 PC로 퍼지는 프로그램(웜)");
                case "virus": return I18n.T("다른 파일에 붙어 퍼지는 프로그램(바이러스)");
                case "exploit": return I18n.T("프로그램의 보안 허점을 찌르는 파일");
                case "behavior": return I18n.T("파일이 아니라 프로그램의 '행동'이 수상해서 막은 것");
                case "hacktool": low = true; return I18n.T("해킹에 쓰일 수 있는 도구(직접 받은 것이 아니라면 주의)");
                case "pua": case "pup": case "app": case "adware": case "browsermodifier": case "softwarebundler":
                    low = true; return I18n.T("악성은 아니지만 원하지 않았을 수 있는 프로그램(광고, 끼워 넣기)");
                case "tool": case "program": case "misleading": case "joke": low = true; return I18n.T("위험할 수 있는 도구나 속이는 프로그램");
                case "script": case "vbs": case "js": case "o97m": case "macro": return I18n.T("악성 스크립트나 문서 매크로");
                default: return string.IsNullOrEmpty(type) ? I18n.T("종류가 적히지 않은 탐지") : I18n.T("악성으로 분류된 것(종류: ") + type + ")";
            }
        }

        static string CertaintyOf(string type, string suffix, out bool heuristic)
        {
            heuristic = false;
            string s = (suffix ?? "").ToLowerInvariant();
            if (s == "ml" || s == "mtb" || s == "msr" || s.StartsWith("cl", StringComparison.Ordinal))
            {
                heuristic = true;
                return I18n.T("기계 학습·클라우드의 추정 판정입니다. 정상 파일을 잘못 잡는 일(오탐)이 있는 종류입니다.");
            }
            if (s == "rfn" || s == "bit" || s == "atmn" || s == "pz")
            {
                heuristic = true;
                return I18n.T("비슷한 모양을 보고 내린 추정 판정입니다. 오탐일 수 있습니다.");
            }
            if (string.Equals(type, "Behavior", StringComparison.OrdinalIgnoreCase))
            {
                heuristic = true;
                return I18n.T("행동을 보고 막은 것이라, 개발 도구나 관리 도구가 걸리기도 합니다.");
            }
            return "";
        }

        /// <summary>백신(Defender) 기록의 조치 번호를 결과로 바꿉니다. eventId: 1117 조치함, 1118·1119 조치 실패. actionId: 1 치료, 2 격리, 3 제거, 6 허용, 8 사용자 지정, 9 조치 안 함, 10 차단.</summary>
        public static AvOutcome OutcomeOf(int eventId, string actionId)
        {
            if (eventId == 1118 || eventId == 1119) return AvOutcome.Failed;
            if (eventId != 1117) return AvOutcome.None;
            switch ((actionId ?? "").Trim())
            {
                case "1": case "2": case "3": case "10": return AvOutcome.Handled;
                case "6": return AvOutcome.Allowed;
                default: return AvOutcome.Unclear;       // 사용자 지정(8), 조치 안 함(9), 번호 없음
            }
        }

        /// <summary>전에 쓰던 모양: handled가 참이면 조치함, 거짓이면 기록 없음, null이면 모름.</summary>
        public static string Explain(string name, bool? handled, string target)
        {
            return Explain(name, handled == true ? AvOutcome.Handled : handled == false ? AvOutcome.None : AvOutcome.Unknown, null, target);
        }

        /// <summary>
        /// 쉬운 말 풀이 여러 줄. outcome: 백신이 그 탐지를 어떻게 처리했는지. actionName: 백신이 기록에 적은 조치 이름(있으면 그대로 보여 줌). target: 걸린 파일이나 프로그램.
        /// </summary>
        public static string Explain(string name, AvOutcome outcome, string actionName, string target) { return Explain(name, outcome, actionName, target, ""); }

        /// <summary>
        /// source: 기록이 말하는 '어디서 걸렸나'(EventRules.PathKind). "amsi"이면 target은 걸린 파일이 아니라 백신에 검사를 맡긴 프로그램입니다.
        /// 이것을 가리지 않으면 "그 프로그램이 악성으로 탐지됐다"로 잘못 읽게 되므로 풀이를 따로 적습니다.
        /// </summary>
        public static string Explain(string name, AvOutcome outcome, string actionName, string target, string source)
        {
            bool viaAmsi = source == "amsi";
            ThreatNameInfo i = Parse(name);
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("이름: ")).Append(i.Raw.Length == 0 ? I18n.T("이름 모름") : i.Raw).Append("\r\n");
            sb.Append(I18n.T("뜻: ")).Append(i.Kind).Append("\r\n");
            if (i.Certainty.Length > 0) sb.Append(I18n.T("확실한 정도: ")).Append(i.Certainty).Append("\r\n");
            if (viaAmsi)
            {
                if (!string.IsNullOrEmpty(target)) sb.Append(I18n.T("검사를 맡긴 프로그램: ")).Append(target).Append("\r\n");
                sb.Append(I18n.T("어디서 걸렸나: 위 프로그램 파일이 걸린 것이 아닙니다. 그 프로그램이 백신에 \"이 내용을 검사해 달라\"고 넘긴 내용에서 걸렸습니다. 보안 도구·PowerShell·Office가 파일이나 스크립트를 열어 볼 때 생기는 기록입니다.")).Append("\r\n");
                if (IsThisProgram(target)) sb.Append(I18n.T("이 프로그램(Shieldillo)이 검사하면서 백신에 보여 준 파일에서 나온 기록입니다. Shieldillo가 탐지된 것이 아니고, 걸린 파일은 검사 결과 목록에 '백신 탐지'로 따로 나옵니다.")).Append("\r\n");
            }
            else if (!string.IsNullOrEmpty(target)) sb.Append(I18n.T("걸린 것: ")).Append(target).Append("\r\n");
            sb.Append(I18n.T("백신의 처리: "));
            if (viaAmsi && outcome == AvOutcome.Handled) sb.Append(I18n.T("백신이 그 내용을 막았습니다. 검사를 맡긴 프로그램 파일과, 검사받은 원래 파일은 이 기록만으로는 지워지지 않습니다."));
            else if (outcome == AvOutcome.Handled) sb.Append(I18n.T("백신이 이미 조치했습니다(격리 또는 제거)."));
            else if (outcome == AvOutcome.Allowed) sb.Append(I18n.T("'허용'으로 처리됐습니다. 백신이 이 파일을 막지 않고, 파일은 그대로 있습니다."));
            else if (outcome == AvOutcome.Failed) sb.Append(I18n.T("백신이 조치하려 했지만 끝내지 못했습니다."));
            else if (outcome == AvOutcome.Unclear) sb.Append(I18n.T("조치 기록은 있지만 격리·제거인지는 기록만으로 알 수 없습니다. 파일이 남아 있을 수 있습니다."));
            else if (outcome == AvOutcome.None) sb.Append(I18n.T("조치한 기록이 없습니다. Windows 보안의 '보호 기록'에서 상태를 확인하세요."));
            else sb.Append(I18n.T("기록만으로는 알 수 없습니다. Windows 보안의 '보호 기록'에서 확인하세요."));
            if (!string.IsNullOrEmpty(actionName)) sb.Append(" ").Append(string.Format(I18n.T("(백신이 적은 조치: {0})"), actionName.Trim()));
            sb.Append("\r\n").Append(I18n.T("지금 할 일: ")).Append(NextStep(i, outcome));
            return sb.ToString();
        }

        /// <summary>기록에 적힌 프로그램이 지금 돌고 있는 이 프로그램인지(파일 이름으로 견줌).</summary>
        public static bool IsThisProgram(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path)) return false;
                System.Reflection.Assembly entry = System.Reflection.Assembly.GetEntryAssembly();
                if (entry == null) return false;
                string mine = System.IO.Path.GetFileName(entry.Location);
                int cut = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
                string theirs = cut >= 0 ? path.Substring(cut + 1) : path;
                return mine.Length > 0 && string.Equals(mine, theirs.Trim(), StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception) { return false; }
        }

        /// <summary>한 줄로 줄인 뜻(목록에 덧붙일 때).</summary>
        public static string Short(string name)
        {
            ThreatNameInfo i = Parse(name);
            return i.Kind + (i.Heuristic ? I18n.T(" · 추정 판정(오탐일 수 있음)") : "");
        }

        static string NextStep(ThreatNameInfo i, AvOutcome outcome)
        {
            if (outcome == AvOutcome.Failed)
                return I18n.T("Windows 보안 → 바이러스 및 위협 방지 → 보호 기록에서 이 항목을 열어 [작업]에서 다시 조치하세요. PC를 다시 시작해야 끝나는 경우가 있습니다.");
            if (outcome == AvOutcome.Allowed)
                return I18n.T("직접 허용했고 믿는 파일이면 그대로 두면 됩니다. 허용한 기억이 없으면 Windows 보안 → 바이러스 및 위협 방지 → 허용된 위협에서 이 항목을 고르고 [허용 안 함]을 누르세요.");
            if (i.Heuristic)
                return I18n.T("직접 만들었거나 믿는 곳에서 받은 프로그램이면 오탐일 가능성이 큽니다. 그렇지 않다면 백신이 막은 대로 두세요. 모르겠으면 그대로 두는 쪽이 안전합니다.");
            if (i.LowSeverity)
                return I18n.T("직접 설치한 것이 아니면 '설치된 프로그램'에서 지우세요. 알고 쓰는 것이면 그대로 두어도 됩니다.");
            if (outcome == AvOutcome.Handled)
                return I18n.T("백신이 처리했으니 더 할 일은 없습니다. 같은 이름이 다시 나오면 그 파일을 받은 곳(메일, 사이트, USB)을 의심하고 암호를 바꾸세요.");
            return I18n.T("Windows 보안 → 바이러스 및 위협 방지 → 보호 기록에서 이 항목을 열어 [작업] → [제거] 또는 [격리]를 누르세요. 그 뒤 '빠른 검사'를 한 번 돌리세요.");
        }
    }
}
