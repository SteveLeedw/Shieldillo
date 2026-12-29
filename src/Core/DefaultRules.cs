// 기본 탐지 규칙(config\detect-rules.txt 가 없을 때 이 내용으로 새로 만듭니다).
// 읽을 수 있는 글은 bin\config\detect-rules.txt 에 있습니다. 여기에는 같은 내용을 Base64로 넣었습니다.
// 규칙의 패턴(악성코드가 쓰는 명령·함수 이름)이 실행 파일에 그대로 들어가면 이 프로그램 자신이
// 자기 규칙에 걸리기 때문입니다. 이 파일은 손으로 고치지 않습니다.
using System;
using System.Text;

namespace SecurityCheck.Core
{
    static class DefaultRules
    {
        static readonly string[] Parts = {
            "IyDsnpDssrQg7YOQ7KeAIOq3nOy5meyeheuLiOuLpC4g7ZWcIOykhOyXkCDqt5zsuZkg7ZWY64KYLCAj7J2AIOyjvOyEneyeheuLiOuLpC4g66mU66qo7J6l",
            "7Jy866GcIOqzoOy5oCDsiJgg7J6I7Iq164uI64ukLgojIO2YleyLnTogIOydtOumhCB8IOygkOyImCB8IOuMgOyDgSB8IOyhsOqxtCB8IO2MqO2EtCA7OyDt",
            "jKjthLQgOzsg4oCmCiMgICDsoJDsiJggICDsnbzsuZjtlZjrqbQg642U7ZWgIOygkOyImCgxfjEwMCkuIO2VqeqzhCA3MOygkCDsnbTsg4Eg7JyE7ZeYLCAz",
            "MOygkCDsnbTsg4Eg7KO87J2Y7J6F64uI64ukLgojICAg64yA7IOBICAgc2NyaXB0KOyKpO2BrOumve2KuCDtjIzsnbwpLCBsbmso67CU66GcIOqwgOq4sCks",
            "IGNtZCjsnpDrj5kg7Iuk7ZaJwrftlITroZzshLjsiqTsnZgg66qF66C57KSEKSwgcGUo7Iuk7ZaJIO2MjOydvCksCiMgICAgICAgICAgcGUtdW5zaWduZWQo",
            "7Jyg7Zqo7ZWcIOyEnOuqheydtCDsl4bripQg7Iuk7ZaJIO2MjOydvCksIGFueSjrqqjrk6Ag7YyM7J28wrfrqoXroLnspIQpLiDsibztkZzroZwg7Jes65+s",
            "IOqwnC4KIyAgIOyhsOqxtCAgIGFsbCjrqqjrk6Ag66y27J2MIOydvOy5mCksIGFueSjtlZjrgpjrnbzrj4Qg7J287LmYKSwg7Iir7J6QKOq3uCDsiJgg7J20",
            "7IOB7J2YIOustuydjCDsnbzsuZgpCiMgICDtjKjthLQgICA7OyDroZwg66y27J2M7J2EIOuCmOuIhOqzoCwg66y27J2MIOyViOyXkOyEnCB8fCDroZwg64yA",
            "7JWI7J2EIOuCmOuIleuLiOuLpC4g64yA7IaM66y47J6Q64qUIOq1rOu2hO2VmOyngCDslYrsirXri4jri6QuCiMgICAgICAgICAg7Yyo7YS0IOyVnuuSpOyd",
            "mCDqs7XrsLHsnYAgPHNwPiDroZwg7KCB7Iq164uI64ukLiDsmIHrrLjCt+yIq+yekMK36riw7Zi466eMIOyTuCDsiJgg7J6I7Iq164uI64ukLgojIOydtCDq",
            "t5zsuZnsnYAg67Cx7Iug7J2YIOynhOuLqCDrjbDsnbTthLDrsqDsnbTsiqTqsIAg7JWE64uZ64uI64ukLiDslYXshLHsvZTrk5zqsIAg7Z2U7Z6IIOyTsOuK",
            "lCDsiJjrspXsnZgg7Z2U7KCB7J2EIOywvuuKlCDqsoPsnbTrnbwKIyDqtIDrpqwg64+E6rWs64KYIOyEpOy5mCDsiqTtgazrpr3tirjrj4Qg6rG466a0IOyI",
            "mCDsnojsirXri4jri6QuIO2MkOygleydgCDqt7zqsbDrpbwg67O06rOgIOyngeygkSDtmZXsnbjtlZjshLjsmpQuCgojIC0tLS0tIOuCtOugpOuwm+yVhCDs",
            "i6TtlokgLS0tLS0K7Iqk7YGs66a97Yq466GcIO2MjOydvOydhCDrgrTroKTrsJvslYQg67CU66GcIOyLpO2WiSB8IDQwIHwgc2NyaXB0LGNtZCxsbmsgfCBh",
            "bGwgfCBkb3dubG9hZHN0cmluZ3x8ZG93bmxvYWRmaWxlfHxkb3dubG9hZGRhdGF8fGludm9rZS13ZWJyZXF1ZXN0fHxzdGFydC1iaXRzdHJhbnNmZXJ8fG5l",
            "dC53ZWJjbGllbnQgOzsgaWV4fHxpbnZva2UtZXhwcmVzc2lvbnx8c3RhcnQtcHJvY2Vzc3x8aW52b2tlLWl0ZW0KY2VydHV0aWzroZwg7YyM7J28IOuCtOug",
            "pOuwm+q4sMK37ZKA6riwIHwgMzAgfCBzY3JpcHQsY21kLGxuayB8IGFsbCB8IGNlcnR1dGlsIDs7IC11cmxjYWNoZXx8L3VybGNhY2hlfHwtZGVjb2RlfHwv",
            "ZGVjb2RlCmJpdHNhZG1pbuycvOuhnCDtjIzsnbwg64K066Ck67Cb6riwIHwgMjUgfCBzY3JpcHQsY21kLGxuayB8IGFsbCB8IGJpdHNhZG1pbiA7OyAvdHJh",
            "bnNmZXIKbXNodGHroZwg7JuQ6rKpwrfrgrTsnqUg7Iqk7YGs66a97Yq4IOyLpO2WiSB8IDQwIHwgc2NyaXB0LGNtZCxsbmsgfCBhbGwgfCBtc2h0YSA7OyBo",
            "dHRwOi8vfHxodHRwczovL3x8amF2YXNjcmlwdDp8fHZic2NyaXB0OgpyZWdzdnIzMuuhnCDsm5Dqsqkg7Iqk7YGs66a97Yq4IOyLpO2WiSB8IDQwIHwgc2Ny",
            "aXB0LGNtZCxsbmsgfCBhbGwgfCByZWdzdnIzMiA7OyAvaTpodHRwfHxzY3JvYmouZGxsCnJ1bmRsbDMy66GcIOyKpO2BrOumve2KuCDsi6TtlokgfCA0NSB8",
            "IHNjcmlwdCxjbWQsbG5rIHwgYWxsIHwgcnVuZGxsMzIgOzsgamF2YXNjcmlwdDp8fHZic2NyaXB0Onx8cnVuaHRtbGFwcGxpY2F0aW9uCuywveydhCDsiKjq",
            "uLDqs6Ag7Iuk7ZaJIOygleyxheydhCDsmrDtmoztlZjripQgUG93ZXJTaGVsbCB8IDE1IHwgc2NyaXB0LGNtZCxsbmsgfCBhbGwgfCBwb3dlcnNoZWxsfHxw",
            "d3NoIDs7IC13PHNwPmhpZGRlbnx8LXdpbmRvd3N0eWxlPHNwPmhpZGRlbnx8LXdpbjxzcD5oaWRkZW4gOzsgLWVwPHNwPmJ5cGFzc3x8LWV4ZWN1dGlvbnBv",
            "bGljeTxzcD5ieXBhc3N8fC1leGVjPHNwPmJ5cGFzc3x8LW5vcArsiqTtgazrpr3tirgg7Iuk7ZaJ6riw66GcIOuCtOugpOuwm+yVhCDsi6TtlokoVkJTwrdK",
            "UyDrk5zroZztjbwpIHwgMzUgfCBzY3JpcHQgfCBhbGwgfCB3c2NyaXB0LnNoZWxsfHxzaGVsbC5hcHBsaWNhdGlvbiA7OyB4bWxodHRwfHx3aW5odHRwcmVx",
            "dWVzdHx8YWRvZGIuc3RyZWFtIDs7IC5ydW58fC5leGVjfHxzaGVsbGV4ZWN1dGUK64Kc64+F7ZmU7ZWcIEpTY3JpcHQgfCAzMCB8IHNjcmlwdCB8IGFsbCB8",
            "IGV2YWwoIDs7IGZyb21jaGFyY29kZSA7OyBhY3RpdmV4b2JqZWN0CuuwlOuhnCDqsIDquLDroZwg7Iqk7YGs66a97Yq4IOyLpO2Wieq4sCDtmLjstpwgfCA0",
            "MCB8IGxuayB8IGFsbCB8IHBvd2Vyc2hlbGx8fG1zaHRhfHx3c2NyaXB0fHxjc2NyaXB0fHxyZWdzdnIzMnx8cnVuZGxsMzJ8fGNtZC5leGUgOzsgaHR0cDov",
            "L3x8aHR0cHM6Ly98fDxzcD4tZW5jfHwtdzxzcD5oaWRkZW58fC13aW5kb3dzdHlsZTxzcD5oaWRkZW58fGZyb21iYXNlNjRzdHJpbmd8fGlleDxzcD4KCiMg",
            "LS0tLS0g67O07JWIIOq4sOuKpSDrgYTquLAgLS0tLS0KTWljcm9zb2Z0IERlZmVuZGVyIOuztO2YuCDrgYTquLAgfCA0NSB8IHNjcmlwdCxjbWQsbG5rIHwg",
            "YWxsIHwgc2V0LW1wcHJlZmVyZW5jZSA7OyAtZGlzYWJsZXJlYWx0aW1lbW9uaXRvcmluZ3x8LWRpc2FibGVpb2F2cHJvdGVjdGlvbnx8LWRpc2FibGViZWhh",
            "dmlvcm1vbml0b3Jpbmd8fC1kaXNhYmxlc2NyaXB0c2Nhbm5pbmcKTWljcm9zb2Z0IERlZmVuZGVyIOqygOyCrCDsoJzsmbgg7LaU6rCAIHwgMzAgfCBzY3Jp",
            "cHQsY21kLGxuayB8IGFsbCB8IGFkZC1tcHByZWZlcmVuY2UgOzsgLWV4Y2x1c2lvbnBhdGh8fC1leGNsdXNpb25wcm9jZXNzfHwtZXhjbHVzaW9uZXh0ZW5z",
            "aW9uCuugiOyngOyKpO2KuOumrOuhnCDrsLHsi6Ag64GE6riwIHwgNDAgfCBzY3JpcHQsY21kLGxuayB8IGFueSB8IGRpc2FibGVhbnRpc3B5d2FyZXx8ZGlz",
            "YWJsZWFudGl2aXJ1cwrrsKntmZTrsr0g64GE6riwIHwgMzUgfCBzY3JpcHQsY21kLGxuayB8IGFsbCB8IG5ldHNoIDs7IGFkdmZpcmV3YWxsfHxmaXJld2Fs",
            "bCA7OyBzdGF0ZTxzcD5vZmZ8fG9wbW9kZTxzcD5kaXNhYmxlfHxvcG1vZGU8c3A+bW9kZT1kaXNhYmxlCuyCrOyaqeyekCDqs4TsoJUg7Luo7Yq466GkKFVB",
            "Qykg64GE6riwIHwgMzUgfCBzY3JpcHQsY21kLGxuayB8IGFsbCB8IGVuYWJsZWx1YSA7OyAvZDxzcD4wfHwtdmFsdWU8c3A+MArsnbTrsqTtirgg66Gc6re4",
            "IOyngOyasOq4sCB8IDMwIHwgc2NyaXB0LGNtZCxsbmsgfCBhbnkgfCB3ZXZ0dXRpbDxzcD5jbDxzcD58fHdldnR1dGlsLmV4ZTxzcD5jbDxzcD58fHdldnR1",
            "dGlsPHNwPmNsZWFyLWxvZ3x8Y2xlYXItZXZlbnRsb2cKCiMgLS0tLS0g656c7ISs7Juo7Ja0IOyImOuylSAtLS0tLQrrs7Xqtazsmqkg67Cx7JeFKOyEgOuP",
            "hCDrs7Xsgqzrs7gpIOyCreygnCB8IDUwIHwgc2NyaXB0LGNtZCxsbmsscGUtdW5zaWduZWQgfCBhbnkgfCB2c3NhZG1pbjxzcD5kZWxldGU8c3A+c2hhZG93",
            "c3x8dnNzYWRtaW4uZXhlPHNwPmRlbGV0ZTxzcD5zaGFkb3dzfHxzaGFkb3djb3B5PHNwPmRlbGV0ZXx8d2JhZG1pbjxzcD5kZWxldGU8c3A+Y2F0YWxvZ3x8",
            "ZGVsZXRlPHNwPnN5c3RlbXN0YXRlYmFja3VwCldpbmRvd3Mg67O16rWsIOq4sOuKpSDrgYTquLAgfCA0NSB8IHNjcmlwdCxjbWQsbG5rLHBlLXVuc2lnbmVk",
            "IHwgYWxsIHwgYmNkZWRpdCA7OyByZWNvdmVyeWVuYWJsZWQ8c3A+bm98fGJvb3RzdGF0dXNwb2xpY3k8c3A+aWdub3JlYWxsZmFpbHVyZXMKCiMgLS0tLS0g",
            "7J6Q64+ZIOyLpO2WiSDrk7HroZ0gLS0tLS0K7Iqk7YGs66a97Yq466GcIOyekOuPmSDsi6Ttlokg65Ox66GdIHwgMTUgfCBzY3JpcHQsbG5rIHwgYWxsIHwg",
            "cmVnPHNwPmFkZHx8bmV3LWl0ZW1wcm9wZXJ0eXx8c2V0LWl0ZW1wcm9wZXJ0eSA7OyBjdXJyZW50dmVyc2lvblxydW4KCiMgLS0tLS0g7ISc66qFIOyXhuuK",
            "lCDsi6Ttlokg7YyM7J287J2YIOyImOyDge2VnCDquLDriqUg7KGw7ZWpIC0tLS0tCuuLpOuluCDtlITroZzshLjsiqTsl5Ag7L2U65OcIOyjvOyehShBUEkg",
            "7KGw7ZWpKSB8IDIwIHwgcGUtdW5zaWduZWQgfCBhbGwgfCB2aXJ0dWFsYWxsb2NleCA7OyB3cml0ZXByb2Nlc3NtZW1vcnkgOzsgY3JlYXRlcmVtb3RldGhy",
            "ZWFkfHxudGNyZWF0ZXRocmVhZGV4fHxxdWV1ZXVzZXJhcGN8fHJ0bGNyZWF0ZXVzZXJ0aHJlYWQK7ZSE66Gc7IS47IqkIOuwlOq/lOy5mOq4sChBUEkg7KGw",
            "7ZWpKSB8IDI1IHwgcGUtdW5zaWduZWQgfCBhbGwgfCBudHVubWFwdmlld29mc2VjdGlvbnx8end1bm1hcHZpZXdvZnNlY3Rpb24gOzsgd3JpdGVwcm9jZXNz",
            "bWVtb3J5IDs7IHJlc3VtZXRocmVhZCA7OyBzZXR0aHJlYWRjb250ZXh0Cu2CpCDsnoXroKUg6rCA66Gc7LGE6riwKEFQSSDsobDtlakpIHwgMTUgfCBwZS11",
            "bnNpZ25lZCB8IDMgfCBnZXRhc3luY2tleXN0YXRlIDs7IHNldHdpbmRvd3Nob29rZXggOzsgZ2V0a2V5Ym9hcmRzdGF0ZSA7OyBnZXRmb3JlZ3JvdW5kd2lu",
            "ZG93IDs7IGdldHdpbmRvd3RleHQK67iM65287Jqw7KCA7JeQIOyggOyepeuQnCDruYTrsIDrsojtmLgg7KCR6re8IHwgMzAgfCBwZS11bnNpZ25lZCxzY3Jp",
            "cHQgfCBhbGwgfCBsb2dpbjxzcD5kYXRhIDs7IHVzZXI8c3A+ZGF0YSA7OyBjcnlwdHVucHJvdGVjdGRhdGF8fG9zX2NyeXB0fHxlbmNyeXB0ZWRfa2V5Cuup",
            "lOyLoOyggCDthqDtgbAg7YOI7LeoIO2dlOyggSB8IDM1IHwgcGUtdW5zaWduZWQsc2NyaXB0IHwgYWxsIHwgZGlzY29yZCA7OyBsZXZlbGRiIDs7IGFwaS93",
            "ZWJob29rcwoKIyAtLS0tLSDssYTqtbTCt+2VtO2CuSDrj4TqtawgLS0tLS0K6rCA7IOB7ZmU7Y+QIOyxhOq1tCDtkoAg7KCR7IaNIOyjvOyGjCB8IDQ1IHwg",
            "YW55IHwgYW55IHwgc3RyYXR1bSt0Y3A6Ly98fHN0cmF0dW0rc3NsOi8vfHxzdHJhdHVtMit0Y3A6Ly8K6rCA7IOB7ZmU7Y+QIOyxhOq1tCDtlITroZzqt7jr",
            "nqgg7Z2U7KCBIHwgMzAgfCBwZS11bnNpZ25lZCxzY3JpcHQsY21kIHwgMiB8IHhtcmlnIDs7IC0tZG9uYXRlLWxldmVsIDs7IHJhbmRvbXh8fGNyeXB0b25p",
            "Z2h0IDs7IC0tY29pbnx8LS1hbGdvCuqzhOyglSDsoJXrs7Qg7YOI7LeoIOuPhOq1rCDtnZTsoIEgfCA2MCB8IGFueSB8IGFueSB8IHNla3VybHNhOjp8fGxz",
            "YWR1bXA6Onx8aW52b2tlLW1pbWlrYXR6fHxrZXJiZXJvczo6cHR0Cg=="
        };

        public static string[] Lines()
        {
            string text = Encoding.UTF8.GetString(Convert.FromBase64String(string.Concat(Parts)));
            return text.Replace("\r", "").TrimEnd('\n').Split('\n');
        }
    }
}
