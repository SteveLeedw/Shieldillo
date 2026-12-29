// MITRE ATT&CK 기법 꼬리표.
//
// 점검에서 나온 문제를 공격자가 실제로 쓰는 수법(MITRE ATT&CK Enterprise 기법)에 연결합니다.
// 이렇게 하면 "자동 실행에 서명 없는 프로그램이 있다" 같은 발견이 "T1547.001 — 레지스트리 Run 키로
// 지속성 확보"라는, 보안 담당자와 다른 도구가 함께 쓰는 공통 번호로 설명됩니다.
//
// ARTEX(공격용 자동 침투 도구)의 knowledge 팩에서 가져온 생각입니다. ARTEX는 공격 대상에
// 쓰는 도구라 코드 자체는 Shieldillo과 맞지 않지만, "발견을 표준 기법 번호에 묶는다"는 방식만
// 방어용으로 옮겨 왔습니다. 번호·이름·설명의 출처는 MITRE ATT&CK이며, 번호와 이름은 그대로,
// 설명만 짧게 한국어로 적었습니다(출처 표기는 보고서와 '환경' 화면에 넣습니다).
//
// 원칙: 깔끔하게 들어맞는 기법이 없으면 억지로 붙이지 않고 비워 둡니다. 틀린 번호를 붙이면
// 오히려 담당자를 잘못 이끌기 때문입니다.
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    /// <summary>MITRE ATT&CK 기법 하나.</summary>
    public class AttackTechnique
    {
        public readonly string Id;       // 예: T1547.001
        public readonly string Name;     // MITRE의 영문 이름
        public readonly string Korean;   // 무엇을 뜻하는지 한 줄 한국어
        public readonly string Tactic;   // 전술(목적). 예: 지속성

        public AttackTechnique(string id, string name, string korean, string tactic)
        {
            Id = id; Name = name; Korean = korean; Tactic = tactic;
        }

        public string Url { get { return "https://attack.mitre.org/techniques/" + Id.Replace(".", "/") + "/"; } }
        public override string ToString() { return Id + " (" + Korean + ")"; }
    }

    public static class Attack
    {
        // 출처 표기(MITRE ATT&CK 이용 약관이 요구). 보고서와 '환경' 화면에 넣습니다.
        public static readonly string Attribution = I18n.T("기법 번호는 MITRE ATT&CK®(© The MITRE Corporation)에서 가져왔습니다. https://attack.mitre.org");

        static AttackTechnique T(string id, string name, string ko, string tactic) { return new AttackTechnique(id, name, ko, tactic); }

        // 이 프로그램이 쓰는 기법만 담은 작은 표. 전체 ATT&CK(700여 개)를 넣을 이유가 없습니다.
        static readonly Dictionary<string, AttackTechnique> Catalog = Build();

        static Dictionary<string, AttackTechnique> Build()
        {
            AttackTechnique[] list =
            {
                T("T1547.001", "Registry Run Keys / Startup Folder", I18n.T("레지스트리 Run 키·시작프로그램 폴더로 부팅 때 자동 실행"), I18n.T("지속성")),
                T("T1053.005", "Scheduled Task", I18n.T("예약 작업으로 자동 실행·지속성 확보"), I18n.T("지속성·실행")),
                T("T1543.003", "Windows Service", I18n.T("Windows 서비스로 자동 실행·지속성 확보"), I18n.T("지속성")),
                T("T1547.006", "Kernel Modules and Extensions", I18n.T("드라이버(커널 모듈)로 부팅 때 로드되게 함"), I18n.T("지속성")),
                T("T1547", "Boot or Logon Autostart Execution", I18n.T("부팅·로그온 때 자동 실행되게 하는 수법"), I18n.T("지속성")),
                T("T1547.009", "Shortcut Modification", I18n.T("바로 가기를 고쳐 다른 명령이 함께 실행되게 함"), I18n.T("지속성")),
                T("T1176", "Browser Extensions", I18n.T("브라우저 확장으로 지속성·정보 수집"), I18n.T("지속성")),
                T("T1562.001", "Impair Defenses: Disable or Modify Tools", I18n.T("백신·보안 기능을 끄거나 약하게 만듦"), I18n.T("방어 무력화")),
                T("T1003.001", "OS Credential Dumping: LSASS Memory", I18n.T("LSASS 메모리에서 로그인 암호를 빼냄"), I18n.T("자격 증명 탈취")),
                T("T1548.002", "Abuse Elevation Control: Bypass UAC", I18n.T("UAC를 우회해 관리자 권한을 얻음"), I18n.T("권한 상승")),
                T("T1021.001", "Remote Services: RDP", I18n.T("원격 데스크톱으로 원격 접속"), I18n.T("측면 이동")),
                T("T1021.002", "Remote Services: SMB/Windows Admin Shares", I18n.T("공유 폴더(SMB)로 다른 PC에서 접근·전파"), I18n.T("측면 이동")),
                T("T1219", "Remote Access Software", I18n.T("원격 지원·원격 제어 도구로 접속"), I18n.T("명령·제어")),
                T("T1210", "Exploitation of Remote Services", I18n.T("낡은 네트워크 서비스(SMBv1 등)의 취약점을 악용"), I18n.T("측면 이동")),
                T("T1078", "Valid Accounts", I18n.T("암호 없는·게스트 계정 등 정당한 계정을 악용"), I18n.T("초기 접근·지속성")),
                T("T1091", "Replication Through Removable Media", I18n.T("USB 자동 실행 등 이동식 매체로 전파"), I18n.T("초기 접근·전파")),
                T("T1070.001", "Indicator Removal: Clear Windows Event Logs", I18n.T("이벤트 로그를 지워 흔적을 없앰"), I18n.T("방어 회피")),
                T("T1110", "Brute Force", I18n.T("암호를 여러 번 넣어 맞혀 보는 시도"), I18n.T("자격 증명 탈취")),
                T("T1056.001", "Input Capture: Keylogging", I18n.T("키 입력을 몰래 기록함(키로거)"), I18n.T("자격 증명 탈취·수집")),
                T("T1027.002", "Obfuscated Files: Software Packing", I18n.T("패커로 눌러 담아 분석·탐지를 피함"), I18n.T("방어 회피")),
                T("T1059.001", "Command and Scripting: PowerShell", I18n.T("PowerShell 스크립트로 명령 실행"), I18n.T("실행")),
            };
            Dictionary<string, AttackTechnique> d = new Dictionary<string, AttackTechnique>();
            foreach (AttackTechnique t in list) d[t.Id] = t;
            return d;
        }

        public static AttackTechnique Get(string id)
        {
            AttackTechnique t;
            return Catalog.TryGetValue(id, out t) ? t : null;
        }

        static void Add(List<AttackTechnique> into, string id)
        {
            AttackTechnique t = Get(id);
            if (t == null) return;
            foreach (AttackTechnique x in into) if (x.Id == id) return;   // 중복 없이
            into.Add(t);
        }

        /// <summary>점검 설정(PC 설정) 항목의 ID에 맞는 기법. 깔끔히 들어맞는 것만.</summary>
        public static void ForHardening(string id, List<AttackTechnique> into)
        {
            switch (id)
            {
                case "av": case "smartscreen": Add(into, "T1562.001"); break;
                case "wdigest": case "lsa": Add(into, "T1003.001"); break;
                case "uac": Add(into, "T1548.002"); break;
                case "rdp": Add(into, "T1021.001"); break;
                case "ra": Add(into, "T1219"); break;
                case "smb1": Add(into, "T1210"); break;
                case "shares": Add(into, "T1021.002"); break;
                case "acct": Add(into, "T1078"); break;
                case "autoplay": Add(into, "T1091"); break;
                case "evt-clear": Add(into, "T1070.001"); break;
                case "evt-service": Add(into, "T1543.003"); break;
                case "evt-logon": Add(into, "T1110"); break;
                case "evt-ps": Add(into, "T1059.001"); break;
                // fw, wu, os, eol, hosts, proxy, ports 등은 한 기법으로 깔끔히 묶이지 않아 비워 둠.
            }
        }

        /// <summary>자동 실행 종류에 맞는 기법.</summary>
        public static void ForAutorun(AutorunKind kind, List<AttackTechnique> into)
        {
            switch (kind)
            {
                case AutorunKind.RunKey: case AutorunKind.StartupFolder: Add(into, "T1547.001"); break;
                case AutorunKind.ScheduledTask: Add(into, "T1053.005"); break;
                case AutorunKind.Service: Add(into, "T1543.003"); break;
                case AutorunKind.Driver: Add(into, "T1547.006"); break;
                default: Add(into, "T1547"); break;
            }
        }

        /// <summary>파일 판정 근거(서명·발견 내용)에서 읽어낼 수 있는 기법.</summary>
        public static void ForFileDetail(string detail, List<AttackTechnique> into)
        {
            if (string.IsNullOrEmpty(detail)) return;
            if (detail.IndexOf("키 입력", System.StringComparison.Ordinal) >= 0 || detail.IndexOf("keystroke", System.StringComparison.OrdinalIgnoreCase) >= 0) Add(into, "T1056.001");
            if (detail.IndexOf("패커", System.StringComparison.Ordinal) >= 0 || detail.IndexOf("packer", System.StringComparison.OrdinalIgnoreCase) >= 0) Add(into, "T1027.002");
            if (detail.IndexOf("PowerShell", System.StringComparison.OrdinalIgnoreCase) >= 0) Add(into, "T1059.001");
        }

        /// <summary>브라우저 확장은 모두 브라우저 확장 기법.</summary>
        public static void ForBrowserExtension(List<AttackTechnique> into) { Add(into, "T1176"); }

        /// <summary>브라우저 점검 항목(제목)에서 읽어낼 수 있는 기법.</summary>
        public static void ForBrowserFinding(string title, List<AttackTechnique> into)
        {
            if (string.IsNullOrEmpty(title)) return;
            if (title.IndexOf("바로 가기", System.StringComparison.Ordinal) >= 0 || title.IndexOf("shortcut", System.StringComparison.OrdinalIgnoreCase) >= 0) Add(into, "T1547.009");
            if (title.IndexOf("확장", System.StringComparison.Ordinal) >= 0 || title.IndexOf("extension", System.StringComparison.OrdinalIgnoreCase) >= 0) Add(into, "T1176");
            // 정책·시작 페이지·알림 등은 깔끔한 기법이 없어 비워 둠.
        }
    }
}
