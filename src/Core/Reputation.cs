// 해시 평판 조회(선택 기능)의 판단 부분. 기본은 꺼져 있고, 사용자가 '환경' 화면에서 켠 뒤 버튼을 눌렀을 때만 조회합니다.
// 보내는 것은 파일의 SHA-256 값뿐입니다. 파일 내용·이름·경로는 보내지 않습니다.
// 조회하는 곳은 CIRCL hashlookup(https://www.circl.lu/services/hashlookup/)입니다. NIST NSRL 등 "알려진 파일" 목록을 모은 공개 서비스로,
// 목록에 있다는 것은 널리 배포된 파일이라는 뜻이지 안전하다는 보증은 아닙니다. 그래서 판정을 자동으로 바꾸지 않고 사용자에게 알려 주기만 합니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public class HashInfo
    {
        public bool Known;               // 알려진 파일 목록에 있는지
        public int Trust = -1;           // 서비스가 매긴 신뢰도 0~100(여러 출처에 나오면 50보다 큼). 없으면 -1
        public string FileName, Source, Product;
        public string Error;             // 조회 실패 사유. 성공이면 null
    }

    public interface IHashLookup
    {
        /// <summary>SHA-256(16진수 64자) 하나를 조회합니다. 실패는 예외 대신 HashInfo.Error로 돌려줍니다.</summary>
        HashInfo Lookup(string sha256);
    }

    public static class Reputation
    {
        public const string Host = "hashlookup.circl.lu";
        public const string Service = "CIRCL hashlookup";
        /// <summary>이 값 이상이면 "여러 출처에 나오는 알려진 파일"로 봅니다(서비스 설명 기준: 50 초과는 여러 출처).</summary>
        public const int TrustedAt = 50;

        public static bool IsSha256(string text)
        {
            if (text == null || text.Length != 64) return false;
            foreach (char c in text)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
            return true;
        }

        public static string Url(string sha256) { return "https://" + Host + "/lookup/sha256/" + sha256.ToLowerInvariant(); }

        /// <summary>서비스의 응답을 해석합니다. 200은 목록에 있음, 404는 목록에 없음, 그 밖은 실패.</summary>
        public static HashInfo Parse(int status, string body)
        {
            HashInfo info = new HashInfo();
            if (status == 404) return info;
            if (status != 200) { info.Error = "HTTP " + status; return info; }
            object root = MiniJson.TryParse(body ?? "");
            Dictionary<string, object> o = MiniJson.AsObj(root);
            if (o == null) { info.Error = I18n.T("응답을 해석하지 못함"); return info; }
            info.Known = true;
            object v;
            if (o.TryGetValue("hashlookup:trust", out v)) { int? t = MiniJson.AsInt(v); if (t.HasValue) info.Trust = t.Value; }
            if (o.TryGetValue("FileName", out v)) info.FileName = MiniJson.AsString(v);
            if (o.TryGetValue("source", out v)) info.Source = MiniJson.AsString(v);
            if (info.Source == null && o.TryGetValue("db", out v)) info.Source = MiniJson.AsString(v);
            info.Product = MiniJson.AsString(MiniJson.Get(root, "ProductCode", "ProductName"));
            return info;
        }

        /// <summary>허용 후보인지: 목록에 있고 신뢰도가 기준 이상.</summary>
        public static bool LooksKnownGood(HashInfo info) { return info != null && info.Error == null && info.Known && info.Trust >= TrustedAt; }

        public static string Describe(HashInfo info)
        {
            if (info == null) return "";
            if (info.Error != null) return I18n.T("평판 조회 실패: ") + info.Error;
            if (!info.Known) return I18n.T("평판: 알려진 파일 목록에 없음");
            string what = !string.IsNullOrEmpty(info.Product) ? info.Product : (info.FileName ?? "");
            if (what.Length > 60) what = what.Substring(0, 60);
            return I18n.T("평판: 알려진 파일 목록에 있음") + (what.Length > 0 ? " — " + what : "") + (info.Trust >= 0 ? I18n.T(" (신뢰도 ") + info.Trust + "/100)" : "");
        }
    }
}
