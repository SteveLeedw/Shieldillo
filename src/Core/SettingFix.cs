// PC 설정 조치: 점검에서 나온 취약한 설정을 이 프로그램이 직접 고칩니다.
//
// 고칠 수 있는 항목과 하는 일
//   fw       Windows 방화벽      꺼져 있는 네트워크 종류의 방화벽을 켬
//   uac      사용자 계정 컨트롤  UAC를 켜고 확인 수준을 기본값으로(다시 시작한 뒤 적용)
//   rdp      원격 데스크톱       들어오는 연결을 거부
//   ra       원격 지원           원격 지원 요청을 끔
//   acct     Guest 계정          사용 안 함으로 바꿈
//   wdigest  암호 평문 보관      끔
//   autoplay USB·디스크 자동 실행 현재 사용자에 대해 끔(관리자 권한 불필요)
//   shares   공유 폴더           공유를 해제(폴더와 파일은 그대로)
//
// 모든 조치는 바꾸기 전의 값을 기록하고, 그 기록으로 되돌릴 수 있습니다.
// Windows를 실제로 읽고 쓰는 부분은 ISystemSettings 뒤에 있어, 이 파일의 판단과 기록은
// Windows 없이도 시험할 수 있습니다.
//
// 설정을 고치는 데 PowerShell이나 숨긴 명령 창을 쓰지 않습니다. 레지스트리와 Windows 관리
// 기능을 직접 부릅니다(숨긴 PowerShell은 백신과 이 프로그램의 규칙이 의심하는 모양입니다).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class ShareInfo
    {
        public string Name;
        public string Path;
        public string Description;
    }

    /// <summary>조치가 Windows를 읽고 쓰는 창구. 실제 구현은 Windows 쪽에, 시험용 구현은 자가 진단에 있습니다.</summary>
    public interface ISystemSettings
    {
        int? GetDword(bool machine, string key, string name);
        void SetDword(bool machine, string key, string name, int value);
        void DeleteValue(bool machine, string key, string name);
        /// <summary>방화벽이 켜져 있는지: 도메인, 개인, 공용 순서. 읽지 못한 것은 null.</summary>
        bool?[] GetFirewall();
        /// <summary>profile: 0 도메인, 1 개인, 2 공용.</summary>
        void SetFirewall(int profile, bool on);
        bool? GuestEnabled();
        void SetGuestEnabled(bool on);
        /// <summary>일반 공유 폴더(C$ 같은 관리 공유와 print$는 빼고).</summary>
        List<ShareInfo> Shares();
        void RemoveShare(string name);
        void AddShare(ShareInfo share);
    }

    /// <summary>조치 한 건의 기록. Undo에 든 작업을 거꾸로 실행하면 조치 전으로 돌아갑니다.</summary>
    public class FixRecord
    {
        public DateTime When;
        public string Id;
        public string Title;
        public string Summary;      // 무엇을 바꿨는지
        public bool Undone;
        public List<string> Undo = new List<string>();

        /// <summary>기록을 가리키는 값(되돌릴 때 씀).</summary>
        public string Key { get { return When.Ticks.ToString(CultureInfo.InvariantCulture) + "-" + Id; } }
    }

    public static class SettingFix
    {
        internal const string KeyPolicySystem = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        internal const string KeyTerminal = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
        internal const string KeyRemoteAssist = @"SYSTEM\CurrentControlSet\Control\Remote Assistance";
        internal const string KeyWDigest = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
        internal const string KeyExplorerPolicy = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
        internal const string KeyAutoplay = @"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers";
        // 부를 때마다 지금 언어로 정합니다(기록을 만들 때는 한글로 고정되므로 미리 만들어 두지 않습니다).
        static string ProfileName(int i) { return i == 0 ? I18n.T("도메인") : i == 1 ? I18n.T("개인") : I18n.T("공용"); }

        /// <summary>이 항목을 지금 상태에서 이 프로그램이 고칠 수 있는지.</summary>
        public static bool CanFix(HardeningItem h)
        {
            if (h == null) return false;
            switch (h.Id)
            {
                case "fw": case "uac": case "rdp": return h.Status == CheckStatus.Bad || h.Status == CheckStatus.Caution;
                case "acct": case "wdigest": return h.Status == CheckStatus.Bad;     // acct의 '주의'(암호 없는 계정)는 대신 고칠 수 없음
                case "ra": case "autoplay": return h.Status == CheckStatus.Info;
                case "shares": return h.Status == CheckStatus.Caution;
                default: return false;
            }
        }

        /// <summary>관리자 권한이 필요한 조치인지.</summary>
        public static bool NeedsAdmin(string id) { return id != "autoplay"; }

        /// <summary>조치가 무엇을 하는지 한 줄 설명(확인 창에 씀).</summary>
        public static string Describe(string id)
        {
            switch (id)
            {
                case "fw": return I18n.T("꺼져 있는 네트워크 종류의 Windows 방화벽을 켭니다.");
                case "uac": return I18n.T("UAC를 켜고 확인 수준을 기본값으로 올립니다. 꺼져 있었다면 다시 시작한 뒤 적용됩니다.");
                case "rdp": return I18n.T("이 PC로 들어오는 원격 데스크톱 연결을 거부합니다. 원격 데스크톱으로 이 PC를 쓰고 있다면 조치하지 마세요.");
                case "ra": return I18n.T("원격 지원 요청을 끕니다.");
                case "acct": return I18n.T("Guest 계정을 사용 안 함으로 바꿉니다.");
                case "wdigest": return I18n.T("로그온 암호를 메모리에 평문으로 두는 설정(WDigest)을 끕니다.");
                case "autoplay": return I18n.T("USB·디스크를 꽂았을 때 자동으로 실행되지 않게 합니다(현재 사용자).");
                case "shares": return I18n.T("공유 폴더의 공유를 해제합니다. 폴더와 파일은 그대로 남습니다. 다른 PC에서 이 공유를 쓰고 있다면 조치하지 마세요.");
                default: return "";
            }
        }

        /// <summary>조치하면 쓰는 사람에게 무엇이 달라지는지 한 줄(확인 창에 씀). 달라지는 것이 없으면 그렇게 적습니다.</summary>
        public static string Effect(string id)
        {
            switch (id)
            {
                case "fw": return I18n.T("달라지는 것: 일부 프로그램이 처음 통신할 때 허용할지 묻는 창이 뜰 수 있습니다.");
                case "uac": return I18n.T("달라지는 것: 프로그램을 설치하거나 시스템 설정을 바꿀 때 승인 창이 뜹니다.");
                case "rdp": return I18n.T("달라지는 것: 다른 PC에서 이 PC로 원격 데스크톱 접속을 할 수 없습니다.");
                case "ra": return I18n.T("달라지는 것: 다른 사람이 내 화면을 보며 도와주는 '원격 지원' 요청을 보낼 수 없습니다.");
                case "acct": return I18n.T("달라지는 것: Guest 계정으로 로그인할 수 없습니다.");
                case "wdigest": return I18n.T("달라지는 것: 평소 쓰는 데에는 없습니다.");
                case "autoplay": return I18n.T("달라지는 것: USB·디스크를 꽂아도 자동 실행 창이 뜨지 않습니다(탐색기에서 직접 열면 됩니다).");
                case "shares": return I18n.T("달라지는 것: 다른 PC에서 이 공유 폴더에 접속할 수 없습니다.");
                default: return "";
            }
        }

        /// <summary>
        /// 쓰는 방식에 따라 켜 두는 것이 맞을 수도 있는 설정인지(원격 데스크톱, 공유 폴더, 원격 지원, 자동 실행 창).
        /// 이런 항목은 '모두 조치'에 넣지 않고, 직접 체크했을 때만 조치합니다.
        /// </summary>
        public static bool IsUsageChoice(string id)
        {
            return id == "rdp" || id == "shares" || id == "ra" || id == "autoplay";
        }

        static string RegOp(bool machine, string key, string name, int? previous)
        {
            return "reg\u001e" + (machine ? "M" : "U") + "\u001e" + key + "\u001e" + name + "\u001e" + (previous.HasValue ? previous.Value.ToString(CultureInfo.InvariantCulture) : "");
        }

        /// <summary>값을 바꾸고, 바꾸기 전 값을 되돌리기 목록에 적습니다. 이미 그 값이면 아무것도 하지 않습니다.</summary>
        static bool SetReg(ISystemSettings s, FixRecord r, bool machine, string key, string name, int value)
        {
            int? before = s.GetDword(machine, key, name);
            if (before == value) return false;
            s.SetDword(machine, key, name, value);
            r.Undo.Add(RegOp(machine, key, name, before));
            return true;
        }

        /// <summary>
        /// 항목 하나를 조치합니다. 실패하면 예외를 던집니다. 바꾼 것이 없으면(이미 안전) Undo가 비어 있는 기록을 돌려줍니다.
        /// </summary>
        public static FixRecord Apply(string id, string title, ISystemSettings s)
        {
            FixRecord r = new FixRecord();
            // 내역 파일에는 이름과 요약을 한글로 남기고, 보여 줄 때 I18n.Show로 지금 언어에 맞춥니다.
            // 설정을 바꾸는 호출은 한글 고정 구간 밖에 둡니다(실패했을 때의 안내는 지금 언어로 나와야 하므로).
            r.When = DateTime.Now; r.Id = id; r.Title = I18n.Canon(title ?? id);
            List<string> did = new List<string>();
            switch (id)
            {
                case "fw":
                {
                    bool?[] on = s.GetFirewall();
                    List<int> turned = new List<int>();
                    for (int i = 0; i < 3; i++)
                    {
                        if (on != null && i < on.Length && on[i] == false)
                        {
                            s.SetFirewall(i, true);
                            r.Undo.Add("fw\u001e" + i + "\u001e0");
                            turned.Add(i);
                        }
                    }
                    using (I18n.Korean())
                    {
                        foreach (int i in turned) did.Add(ProfileName(i));
                        r.Summary = did.Count == 0 ? I18n.T("바꿀 것이 없었습니다(이미 켜져 있음).") : I18n.T("방화벽을 켬: ") + string.Join(", ", did.ToArray());
                    }
                    break;
                }
                case "uac":
                {
                    bool lua = SetReg(s, r, true, KeyPolicySystem, "EnableLUA", 1);
                    int? consent = s.GetDword(true, KeyPolicySystem, "ConsentPromptBehaviorAdmin");
                    bool level = false;
                    if (consent == 0) { level = SetReg(s, r, true, KeyPolicySystem, "ConsentPromptBehaviorAdmin", 5); SetReg(s, r, true, KeyPolicySystem, "PromptOnSecureDesktop", 1); }
                    using (I18n.Korean())
                        r.Summary = !lua && !level ? I18n.T("바꿀 것이 없었습니다.") : (lua ? I18n.T("UAC를 켬(다시 시작한 뒤 적용). ") : "") + (level ? I18n.T("확인 수준을 기본값으로 올림.") : "");
                    break;
                }
                case "rdp":
                {
                    bool changed = SetReg(s, r, true, KeyTerminal, "fDenyTSConnections", 1);
                    using (I18n.Korean()) r.Summary = changed ? I18n.T("원격 데스크톱 연결을 거부하도록 바꿈.") : I18n.T("바꿀 것이 없었습니다.");
                    break;
                }
                case "ra":
                {
                    bool changed = SetReg(s, r, true, KeyRemoteAssist, "fAllowToGetHelp", 0);
                    using (I18n.Korean()) r.Summary = changed ? I18n.T("원격 지원을 끔.") : I18n.T("바꿀 것이 없었습니다.");
                    break;
                }
                case "wdigest":
                {
                    bool changed = SetReg(s, r, true, KeyWDigest, "UseLogonCredential", 0);
                    using (I18n.Korean()) r.Summary = changed ? I18n.T("WDigest 평문 보관을 끔.") : I18n.T("바꿀 것이 없었습니다.");
                    break;
                }
                case "autoplay":
                {
                    bool a = SetReg(s, r, false, KeyAutoplay, "DisableAutoplay", 1);
                    bool b = SetReg(s, r, false, KeyExplorerPolicy, "NoDriveTypeAutoRun", 255);
                    using (I18n.Korean()) r.Summary = a || b ? I18n.T("자동 실행을 끔(현재 사용자).") : I18n.T("바꿀 것이 없었습니다.");
                    break;
                }
                case "acct":
                {
                    bool changed = false;
                    if (s.GuestEnabled() == true)
                    {
                        s.SetGuestEnabled(false);
                        r.Undo.Add("guest\u001e1");
                        changed = true;
                    }
                    using (I18n.Korean()) r.Summary = changed ? I18n.T("Guest 계정을 사용 안 함으로 바꿈.") : I18n.T("바꿀 것이 없었습니다(Guest가 이미 꺼져 있음).");
                    break;
                }
                case "shares":
                {
                    foreach (ShareInfo share in s.Shares())
                    {
                        s.RemoveShare(share.Name);
                        r.Undo.Add("share\u001e" + share.Name + "\u001e" + (share.Path ?? "") + "\u001e" + (share.Description ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' '));
                        did.Add(share.Name);
                    }
                    using (I18n.Korean()) r.Summary = did.Count == 0 ? I18n.T("바꿀 것이 없었습니다(공유 폴더 없음).") : I18n.T("공유 해제: ") + string.Join(", ", did.ToArray());
                    break;
                }
                default:
                    throw new InvalidOperationException(I18n.T("이 항목은 자동으로 조치할 수 없습니다: ") + id);
            }
            return r;
        }

        /// <summary>기록된 조치를 되돌립니다(나중에 한 것부터 거꾸로). 실패하면 예외를 던집니다.</summary>
        public static void Undo(FixRecord r, ISystemSettings s)
        {
            for (int i = r.Undo.Count - 1; i >= 0; i--)
            {
                string[] p = r.Undo[i].Split('\u001e');
                switch (p[0])
                {
                    case "reg":
                    {
                        bool machine = p[1] == "M";
                        if (p[4].Length == 0) s.DeleteValue(machine, p[2], p[3]);
                        else s.SetDword(machine, p[2], p[3], int.Parse(p[4], CultureInfo.InvariantCulture));
                        break;
                    }
                    case "fw": s.SetFirewall(int.Parse(p[1], CultureInfo.InvariantCulture), p[2] == "1"); break;
                    case "guest": s.SetGuestEnabled(p[1] == "1"); break;
                    case "share":
                    {
                        ShareInfo share = new ShareInfo();
                        share.Name = p[1]; share.Path = p[2]; share.Description = p.Length > 3 ? p[3] : "";
                        s.AddShare(share);
                        break;
                    }
                    default: throw new InvalidOperationException(I18n.T("알 수 없는 되돌리기 기록: ") + p[0]);
                }
            }
        }

        /// <summary>되돌리면 무엇이 일어나는지 사람이 읽을 수 있게.</summary>
        public static string DescribeUndo(FixRecord r)
        {
            List<string> lines = new List<string>();
            foreach (string op in r.Undo)
            {
                string[] p = op.Split('\u001e');
                if (p[0] == "reg") lines.Add("  · " + p[3] + (p[4].Length == 0 ? I18n.T(" 값을 지움(조치 전에는 없던 값)") : " = " + p[4] + I18n.T(" (조치 전 값)")));
                else if (p[0] == "fw") lines.Add("  · " + ProfileName(int.Parse(p[1], CultureInfo.InvariantCulture)) + I18n.T(" 방화벽을 다시 끔"));
                else if (p[0] == "guest") lines.Add(I18n.T("  · Guest 계정을 다시 켬"));
                else if (p[0] == "share") lines.Add("  · '" + p[1] + I18n.T("' 공유를 다시 만듦(") + p[2] + I18n.T(", 공유 권한은 Windows 기본값)"));
            }
            return string.Join("\r\n", lines.ToArray());
        }
    }

    /// <summary>조치 내역에 적을 항목 제목(점검 화면의 제목과 같게).</summary>
    public static class SettingFixTitles
    {
        public static string Of(string id)
        {
            switch (id)
            {
                case "fw": return I18n.T("Windows 방화벽");
                case "uac": return I18n.T("사용자 계정 컨트롤(UAC)");
                case "rdp": return I18n.T("원격 데스크톱");
                case "ra": return I18n.T("원격 지원");
                case "acct": return I18n.T("로컬 계정(Guest)");
                case "wdigest": return I18n.T("메모리에 암호 평문 보관(WDigest)");
                case "autoplay": return I18n.T("USB·디스크 자동 실행");
                case "shares": return I18n.T("공유 폴더");
                default: return id;
            }
        }
    }

    /// <summary>조치 내역 파일. 한 줄에 한 건: 때, 항목, 제목, 요약, 되돌렸는지, 되돌리기 작업들.</summary>
    public class FixHistory
    {
        readonly string path;

        public FixHistory(string dataDir) { path = Path.Combine(dataDir, "fix-history.txt"); }
        public string FilePath { get { return path; } }

        static string Clean(string s) { return (s ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' '); }

        public List<FixRecord> Load()
        {
            List<FixRecord> list = new List<FixRecord>();
            if (!File.Exists(path)) return list;
            foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
            {
                if (raw.Length == 0 || raw[0] == '#') continue;
                string[] p = raw.Split('\t');
                if (p.Length < 6) continue;
                long ticks;
                if (!long.TryParse(p[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out ticks)) continue;
                FixRecord r = new FixRecord();
                r.When = new DateTime(ticks); r.Id = p[1]; r.Title = p[2]; r.Summary = p[3]; r.Undone = p[4] == "1";
                if (p[5].Length > 0) r.Undo.AddRange(p[5].Split('\u001f'));
                list.Add(r);
            }
            return list;
        }

        void Save(List<FixRecord> list)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("# Shieldillo 조치 내역. 직접 고치지 마세요(되돌리기에 씁니다).\r\n"));
            foreach (FixRecord r in list)
                sb.Append(r.When.Ticks.ToString(CultureInfo.InvariantCulture)).Append('\t').Append(Clean(r.Id)).Append('\t').Append(Clean(r.Title)).Append('\t')
                  .Append(Clean(r.Summary)).Append('\t').Append(r.Undone ? "1" : "0").Append('\t').Append(string.Join("\u001f", r.Undo.ToArray())).Append("\r\n");
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        public void Add(FixRecord r)
        {
            List<FixRecord> list = Load();
            list.Add(r);
            Save(list);
        }

        public FixRecord Find(string key)
        {
            foreach (FixRecord r in Load()) if (r.Key == key) return r;
            return null;
        }

        public bool MarkUndone(string key)
        {
            List<FixRecord> list = Load();
            foreach (FixRecord r in list)
                if (r.Key == key) { r.Undone = true; Save(list); return true; }
            return false;
        }
    }
}
