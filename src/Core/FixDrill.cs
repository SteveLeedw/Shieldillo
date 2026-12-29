// 조치 시험: 고칠 수 있는 설정 8개를 일부러 "고쳐야 하는 상태"로 만든 다음 조치 → 확인 → 되돌리기 → 확인을 실제로 해 봅니다.
// 설정을 일부러 약하게 만들기 때문에 실제로 쓰는 PC에서는 실행하지 않습니다. Windows Sandbox(껐다 켜면 사라지는 일회용 Windows) 안에서만 실행되게
// Program 쪽에서 막아 두었고, 자가 진단에서는 가짜 설정으로 이 순서 자체를 시험합니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public class DrillStep
    {
        public string Id, What, Detail;
        public bool Ok;
    }

    public static class FixDrill
    {
        public static List<DrillStep> Run(ISystemSettings s, string sharePath)
        {
            List<DrillStep> log = new List<DrillStep>();
            Guard(log, "fw", delegate { Firewall(log, s); });
            Guard(log, "uac", delegate
            {
                Registry(log, s, "uac", true, new string[] { SettingFix.KeyPolicySystem, SettingFix.KeyPolicySystem }, new string[] { "EnableLUA", "ConsentPromptBehaviorAdmin" }, new int[] { 0, 0 }, new int[] { 1, 5 });
            });
            Guard(log, "rdp", delegate { Registry(log, s, "rdp", true, new string[] { SettingFix.KeyTerminal }, new string[] { "fDenyTSConnections" }, new int[] { 0 }, new int[] { 1 }); });
            Guard(log, "ra", delegate { Registry(log, s, "ra", true, new string[] { SettingFix.KeyRemoteAssist }, new string[] { "fAllowToGetHelp" }, new int[] { 1 }, new int[] { 0 }); });
            Guard(log, "wdigest", delegate { Registry(log, s, "wdigest", true, new string[] { SettingFix.KeyWDigest }, new string[] { "UseLogonCredential" }, new int[] { 1 }, new int[] { 0 }); });
            Guard(log, "autoplay", delegate
            {
                Registry(log, s, "autoplay", false, new string[] { SettingFix.KeyAutoplay, SettingFix.KeyExplorerPolicy }, new string[] { "DisableAutoplay", "NoDriveTypeAutoRun" }, new int[] { 0, 145 }, new int[] { 1, 255 });
            });
            Guard(log, "acct", delegate { Guest(log, s); });
            Guard(log, "shares", delegate { Shares(log, s, sharePath); });
            return log;
        }

        static void Guard(List<DrillStep> log, string id, Action body)
        {
            try { body(); }
            catch (Exception e) { Add(log, id, "실행 중 오류", false, e.GetType().Name + " — " + e.Message); }
        }

        static void Add(List<DrillStep> log, string id, string what, bool ok, string detail)
        {
            DrillStep step = new DrillStep();
            step.Id = id; step.What = what; step.Ok = ok; step.Detail = detail ?? "";
            log.Add(step);
        }

        static string Show(int? v) { return v.HasValue ? v.Value.ToString() : "없음"; }

        static void Restore(ISystemSettings s, bool machine, string key, string name, int? original)
        {
            if (original.HasValue) s.SetDword(machine, key, name, original.Value);
            else s.DeleteValue(machine, key, name);
        }

        /// <summary>레지스트리 값으로 판정하는 항목: 나쁜 값으로 만들고 → 조치 → 좋은 값인지 → 되돌리기 → 나쁜 값으로 돌아왔는지 → 원래 값 복구.</summary>
        static void Registry(List<DrillStep> log, ISystemSettings s, string id, bool machine, string[] keys, string[] names, int[] bad, int[] good)
        {
            int n = names.Length;
            int?[] original = new int?[n];
            for (int i = 0; i < n; i++) original[i] = s.GetDword(machine, keys[i], names[i]);
            try
            {
                for (int i = 0; i < n; i++) s.SetDword(machine, keys[i], names[i], bad[i]);
                bool prepared = true; string seen = "";
                for (int i = 0; i < n; i++) { int? v = s.GetDword(machine, keys[i], names[i]); seen += names[i] + "=" + Show(v) + " "; if (v != bad[i]) prepared = false; }
                Add(log, id, "준비(고쳐야 하는 상태로 만듦)", prepared, seen.Trim());
                if (!prepared) return;

                FixRecord rec = SettingFix.Apply(id, id, s);
                bool fixedOk = true; seen = "";
                for (int i = 0; i < n; i++) { int? v = s.GetDword(machine, keys[i], names[i]); seen += names[i] + "=" + Show(v) + " "; if (v != good[i]) fixedOk = false; }
                Add(log, id, "조치", fixedOk && rec.Undo.Count > 0, seen.Trim() + " · " + rec.Summary);

                SettingFix.Undo(rec, s);
                bool undone = true; seen = "";
                for (int i = 0; i < n; i++) { int? v = s.GetDword(machine, keys[i], names[i]); seen += names[i] + "=" + Show(v) + " "; if (v != bad[i]) undone = false; }
                Add(log, id, "되돌리기", undone, seen.Trim());
            }
            finally
            {
                for (int i = 0; i < n; i++) { try { Restore(s, machine, keys[i], names[i], original[i]); } catch { } }
            }
        }

        static string Fw(bool?[] f)
        {
            string t = "";
            for (int i = 0; i < 3; i++) t += (i == 0 ? "도메인 " : i == 1 ? "개인 " : "공용 ") + (f == null || i >= f.Length || !f[i].HasValue ? "?" : f[i].Value ? "켜짐" : "꺼짐") + (i < 2 ? ", " : "");
            return t;
        }

        static bool All(bool?[] f, bool want)
        {
            if (f == null || f.Length < 3) return false;
            for (int i = 0; i < 3; i++) if (f[i] != want) return false;
            return true;
        }

        static void Firewall(List<DrillStep> log, ISystemSettings s)
        {
            bool?[] original = s.GetFirewall();
            try
            {
                for (int i = 0; i < 3; i++) s.SetFirewall(i, false);
                bool?[] now = s.GetFirewall();
                Add(log, "fw", "준비(고쳐야 하는 상태로 만듦)", All(now, false), Fw(now));
                if (!All(now, false)) return;
                FixRecord rec = SettingFix.Apply("fw", "fw", s);
                now = s.GetFirewall();
                Add(log, "fw", "조치", All(now, true) && rec.Undo.Count == 3, Fw(now) + " · " + rec.Summary);
                SettingFix.Undo(rec, s);
                now = s.GetFirewall();
                Add(log, "fw", "되돌리기", All(now, false), Fw(now));
            }
            finally
            {
                for (int i = 0; i < 3; i++) { try { s.SetFirewall(i, original == null || i >= original.Length || original[i] != false); } catch { } }
            }
        }

        static void Guest(List<DrillStep> log, ISystemSettings s)
        {
            bool? original = s.GuestEnabled();
            if (!original.HasValue) { Add(log, "acct", "준비(고쳐야 하는 상태로 만듦)", false, "Guest 계정 상태를 읽지 못함"); return; }
            try
            {
                s.SetGuestEnabled(true);
                bool? now = s.GuestEnabled();
                Add(log, "acct", "준비(고쳐야 하는 상태로 만듦)", now == true, "Guest " + (now == true ? "사용" : "사용 안 함"));
                if (now != true) return;
                FixRecord rec = SettingFix.Apply("acct", "acct", s);
                now = s.GuestEnabled();
                Add(log, "acct", "조치", now == false && rec.Undo.Count > 0, "Guest " + (now == true ? "사용" : "사용 안 함") + " · " + rec.Summary);
                SettingFix.Undo(rec, s);
                now = s.GuestEnabled();
                Add(log, "acct", "되돌리기", now == true, "Guest " + (now == true ? "사용" : "사용 안 함"));
            }
            finally { try { s.SetGuestEnabled(original.Value); } catch { } }
        }

        static bool HasShare(ISystemSettings s, string name)
        {
            foreach (ShareInfo share in s.Shares()) if (string.Equals(share.Name, name, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        static void Shares(List<DrillStep> log, ISystemSettings s, string sharePath)
        {
            const string name = "ShieldilloDrill";
            try
            {
                ShareInfo share = new ShareInfo();
                share.Name = name; share.Path = sharePath; share.Description = "drill";
                s.AddShare(share);
                bool made = HasShare(s, name);
                Add(log, "shares", "준비(고쳐야 하는 상태로 만듦)", made, made ? name + " → " + sharePath : "시험용 공유를 만들지 못함");
                if (!made) return;
                FixRecord rec = SettingFix.Apply("shares", "shares", s);
                Add(log, "shares", "조치", !HasShare(s, name) && rec.Undo.Count > 0, "남은 일반 공유 " + s.Shares().Count + "개 · " + rec.Summary);
                SettingFix.Undo(rec, s);
                Add(log, "shares", "되돌리기", HasShare(s, name), HasShare(s, name) ? name + " 다시 생김" : "공유가 돌아오지 않음");
            }
            finally { try { if (HasShare(s, name)) s.RemoveShare(name); } catch { } }
        }

        public static string Report(List<DrillStep> log, string header)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            sb.Append(header).Append("\r\n");
            int pass = 0, fail = 0;
            foreach (DrillStep step in log)
            {
                if (step.Ok) pass++; else fail++;
                sb.Append(step.Ok ? "[통과] " : "[실패] ").Append(step.Id).Append(": ").Append(step.What).Append(step.Detail.Length > 0 ? " — " + step.Detail : "").Append("\r\n");
            }
            sb.Append("결과: 통과 ").Append(pass).Append(" · 실패 ").Append(fail).Append("\r\n");
            return sb.ToString();
        }
    }
}
