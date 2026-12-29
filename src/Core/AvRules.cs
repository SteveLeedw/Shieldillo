// 백신 감독: 판정은 백신이 하므로, 백신이 제대로 일할 수 있는 상태인지 봅니다(Microsoft Defender).
// 다른 백신이 보호 중이면 Defender는 스스로 물러나 있으므로 '해당 없음'으로 적습니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    /// <summary>Defender가 알려 주는 상태. 읽지 못한 값은 null.</summary>
    public class DefenderStatus
    {
        public string Error;                 // 조회 자체가 안 됐으면 그 까닭
        public bool? AntivirusEnabled, RealTimeEnabled, TamperProtected;
        public string RunningMode;           // Normal, Passive Mode, Not running …
        public int? SignatureAgeDays, QuickScanAgeDays;
        public int? ControlledFolderAccess;  // 0 꺼짐, 1 켜짐, 2 감사
        public List<string> Exclusions;      // 경로·프로세스·확장자. 볼 권한이 없으면 null
        public bool ExclusionsHidden;
    }

    public static class AvRules
    {
        const string Open = "windowsdefender://threat";

        static HardeningItem Item(string id, string title, CheckStatus status, string detail, string advice, int weight)
        {
            HardeningItem h = new HardeningItem();
            h.Id = id; h.Area = I18n.T("백신 감독"); h.Title = title; h.Status = status; h.Detail = detail; h.Advice = advice; h.OpenCommand = Open; h.Weight = weight;
            return h;
        }

        /// <summary>Defender가 이 PC의 보호를 맡고 있는가(다른 백신이 맡으면 Defender는 수동 모드이거나 꺼져 있음).</summary>
        public static bool DefenderActive(DefenderStatus d)
        {
            if (d == null || d.Error != null) return false;
            if (d.RunningMode != null && d.RunningMode.IndexOf("Normal", StringComparison.OrdinalIgnoreCase) < 0) return false;
            return d.AntivirusEnabled == true;
        }

        public static List<HardeningItem> Check(DefenderStatus d, string otherAv)
        {
            List<HardeningItem> list = new List<HardeningItem>();
            // 다른 백신이 보호 중이면 Defender는 꺼져 있어 상태 조회가 실패하기도 합니다. 그것은 오류가 아닙니다.
            if ((d == null || d.Error != null) && string.IsNullOrEmpty(otherAv))
            {
                list.Add(Item("av-health", I18n.T("백신 상태 자세히 보기"), CheckStatus.Unknown, I18n.T("Defender 상태를 읽지 못함") + (d == null || d.Error == null ? "" : ": " + d.Error), null, 0));
                return list;
            }
            if (!DefenderActive(d))
            {
                list.Add(Item("av-health", I18n.T("백신 상태 자세히 보기"), CheckStatus.Info,
                    string.IsNullOrEmpty(otherAv) ? I18n.T("Defender가 꺼져 있거나 수동 모드임") : I18n.T("다른 백신이 보호 중(") + otherAv + I18n.T(") — Defender 세부 항목은 해당 없음. 최신 여부는 '백신 실시간 보호' 항목에서 봅니다."),
                    string.IsNullOrEmpty(otherAv) ? I18n.T("실시간 보호가 켜진 백신이 있는지 '백신 실시간 보호' 항목을 확인하세요.") : null, 0));
                return list;
            }

            // 진단 데이터가 며칠 됐는가
            if (d.SignatureAgeDays.HasValue)
            {
                int age = d.SignatureAgeDays.Value;
                CheckStatus st = age > 14 ? CheckStatus.Bad : age > 3 ? CheckStatus.Caution : CheckStatus.Good;
                list.Add(Item("av-sig", I18n.T("백신 진단 데이터"), st, I18n.T("마지막 갱신 뒤 ") + age + I18n.T("일"),
                    st == CheckStatus.Good ? null : I18n.T("Windows 보안 > 바이러스 및 위협 방지 > '바이러스 및 위협 방지 업데이트' 아래 '보호 업데이트' > '업데이트 확인'을 누르세요. 오래된 진단 데이터로는 새 악성코드를 알아보지 못합니다."), 10));
            }
            // 검사 제외 목록
            if (d.ExclusionsHidden || d.Exclusions == null)
                list.Add(Item("av-excl", I18n.T("백신 검사 제외 목록"), CheckStatus.Unknown, I18n.T("관리자 권한이 있어야 볼 수 있음"), I18n.T("관리자 권한으로 다시 실행하면 제외 목록을 읽습니다."), 0));
            else
            {
                List<string> odd = new List<string>();
                foreach (string e in d.Exclusions) if (RiskyExclusion(e) != null) odd.Add(e + " (" + RiskyExclusion(e) + ")");
                if (d.Exclusions.Count == 0) list.Add(Item("av-excl", I18n.T("백신 검사 제외 목록"), CheckStatus.Good, I18n.T("제외한 것이 없음"), null, 8));
                else if (odd.Count == 0) list.Add(Item("av-excl", I18n.T("백신 검사 제외 목록"), CheckStatus.Info, I18n.T("제외 ") + d.Exclusions.Count + I18n.T("개: ") + Few(d.Exclusions), I18n.T("직접 넣은 것이 맞는지 확인하세요."), 0));
                else list.Add(Item("av-excl", I18n.T("백신 검사 제외 목록"), CheckStatus.Caution, I18n.T("살펴볼 제외 ") + odd.Count + I18n.T("개: ") + Few(odd),
                    I18n.T("악성코드는 자기 폴더를 검사 제외에 몰래 넣곤 합니다. 직접 넣은 것이 아니면 Windows 보안 > 바이러스 및 위협 방지 > '바이러스 및 위협 방지 설정' 아래 '설정 관리' > 맨 아래 '제외'의 '제외 추가 또는 제거'에서 지우세요."), 8));
            }
            // 변조 보호
            if (d.TamperProtected.HasValue)
                list.Add(d.TamperProtected.Value
                    ? Item("av-tamper", I18n.T("백신 변조 보호"), CheckStatus.Good, I18n.T("켜져 있음"), null, 6)
                    : Item("av-tamper", I18n.T("백신 변조 보호"), CheckStatus.Caution, I18n.T("꺼져 있음"), I18n.T("켜 두면 악성코드가 백신 설정을 끄지 못합니다. Windows 보안 > 바이러스 및 위협 방지 > '바이러스 및 위협 방지 설정' 아래 '설정 관리' > '변조 보호'(Windows 버전에 따라 '변조 방지')를 켜세요."), 6));
            // 랜섬웨어 방지
            if (d.ControlledFolderAccess.HasValue)
                list.Add(d.ControlledFolderAccess.Value == 1
                    ? Item("av-cfa", I18n.T("랜섬웨어 방지(제어된 폴더 액세스)"), CheckStatus.Good, I18n.T("켜져 있음"), null, 0)
                    : Item("av-cfa", I18n.T("랜섬웨어 방지(제어된 폴더 액세스)"), CheckStatus.Info, d.ControlledFolderAccess.Value == 2 ? I18n.T("감사 모드(막지 않고 기록만)") : I18n.T("꺼져 있음"),
                        I18n.T("켜면 모르는 프로그램이 문서 폴더의 파일을 바꾸지 못합니다. 일부 프로그램의 저장이 막힐 수 있어 선택 사항입니다. Windows 보안 > 바이러스 및 위협 방지 > 맨 아래 '랜섬웨어 방지 관리' > '제어된 폴더 액세스'."), 0));
            // 마지막 검사
            if (d.QuickScanAgeDays.HasValue && d.QuickScanAgeDays.Value > 30 && d.QuickScanAgeDays.Value < 100000)
                list.Add(Item("av-scan", I18n.T("백신의 마지막 검사"), CheckStatus.Info, I18n.T("빠른 검사 뒤 ") + d.QuickScanAgeDays.Value + I18n.T("일"), I18n.T("Windows 보안 > 바이러스 및 위협 방지 > '빠른 검사'를 한 번 돌려 두세요."), 0));
            return list;
        }

        static string Few(List<string> items)
        {
            List<string> part = items.Count > 4 ? items.GetRange(0, 4) : items;
            return string.Join(", ", part.ToArray()) + (items.Count > 4 ? I18n.T(" 외") : "");
        }

        /// <summary>제외 항목이 위험해 보이는 까닭(아니면 null).</summary>
        public static string RiskyExclusion(string e)
        {
            string s = (e ?? "").Trim().ToLowerInvariant();
            if (s.Length == 0) return null;
            if (s.Length <= 3 && s.EndsWith(":\\") || s.Length == 2 && s.EndsWith(":")) return I18n.T("드라이브 전체");
            if (s == "exe" || s == ".exe" || s == "dll" || s == ".dll" || s == "ps1" || s == ".ps1" || s == "bat" || s == ".bat" || s == "*") return I18n.T("실행 파일 확장자 전체");
            if (s.Contains("\\appdata\\local\\temp") || s.Contains("\\windows\\temp") || s.EndsWith("\\temp") || s.Contains("\\temp\\")) return I18n.T("임시 폴더");
            if (s.Contains("\\downloads")) return I18n.T("다운로드 폴더");
            if (s.Contains("\\users\\public") || s.Contains("\\programdata")) return I18n.T("누구나 쓸 수 있는 폴더");
            if (s.EndsWith("\\appdata") || s.EndsWith("\\appdata\\roaming") || s.EndsWith("\\appdata\\local") || s.StartsWith("c:\\users") && s.Split('\\').Length <= 3) return I18n.T("사용자 폴더 전체");
            if (s.EndsWith("powershell.exe") || s.EndsWith("cmd.exe") || s.EndsWith("wscript.exe") || s.EndsWith("mshta.exe") || s.EndsWith("rundll32.exe")) return I18n.T("명령 해석기");
            return null;
        }
    }
}
