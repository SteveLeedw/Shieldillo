// 조치 기록: 이 프로그램이 한 일 가운데 다른 기록 파일이 없는 것을 적어 둡니다.
//   자동 실행 끄기(다시 켤 때 필요한 값 이름), 프로그램 제거(되돌릴 수 없지만 무엇을 했는지 보이게).
// 격리한 파일·바꾼 PC 설정·허용한 항목은 각자의 기록(격리함 목록, fix-history.txt, allowed.txt)이 따로 있습니다.
// '조치·복구' 화면이 이 넷을 한데 모아 보여 줍니다.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace SecurityCheck.Core
{
    public class ActionEntry
    {
        public const string AutorunOff = "autorun-off", Uninstall = "uninstall";

        public DateTime When;
        public string Kind = "";
        public string Title = "";       // 대상 이름(프로그램·항목 이름)
        public string Detail = "";      // 위치나 결과
        public string A = "", B = "", C = "";   // 자동 실행: 하이브, StartupApproved 키, 값 이름

        public string Key { get { return Kind + "|" + A + "|" + B + "|" + C + "|" + (Kind == AutorunOff ? "" : When.Ticks.ToString(CultureInfo.InvariantCulture)); } }
    }

    public class ActionLog
    {
        public const int Keep = 500;
        readonly string path;

        public ActionLog(string dataDir) { path = dataDir == null ? null : Path.Combine(dataDir, "actions.tsv"); }
        public string FilePath { get { return path; } }

        static string Clean(string s) { return (s ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' '); }

        public List<ActionEntry> Load()
        {
            List<ActionEntry> list = new List<ActionEntry>();
            if (path == null || !File.Exists(path)) return list;
            foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
            {
                if (raw.Length == 0 || raw[0] == '#') continue;
                string[] p = raw.Split('\t');
                long ticks;
                if (p.Length < 7 || !long.TryParse(p[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out ticks)) continue;
                ActionEntry e = new ActionEntry();
                try { e.When = new DateTime(ticks); } catch (ArgumentOutOfRangeException) { continue; }
                e.Kind = p[1]; e.Title = p[2]; e.Detail = p[3]; e.A = p[4]; e.B = p[5]; e.C = p[6];
                list.Add(e);
            }
            return list;
        }

        void Save(List<ActionEntry> list)
        {
            if (path == null) return;
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            StringBuilder sb = new StringBuilder();
            sb.Append("# Shieldillo actions. ticks<TAB>kind<TAB>title<TAB>detail<TAB>a<TAB>b<TAB>c\r\n");
            int from = list.Count > Keep ? list.Count - Keep : 0;
            for (int i = from; i < list.Count; i++)
            {
                ActionEntry e = list[i];
                sb.Append(e.When.Ticks.ToString(CultureInfo.InvariantCulture)).Append('\t').Append(Clean(e.Kind)).Append('\t').Append(Clean(e.Title)).Append('\t')
                  .Append(Clean(e.Detail)).Append('\t').Append(Clean(e.A)).Append('\t').Append(Clean(e.B)).Append('\t').Append(Clean(e.C)).Append("\r\n");
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        /// <summary>적습니다. 같은 자동 실행 항목을 다시 끄면 앞의 기록을 새 것으로 바꿉니다(한 항목에 한 줄).</summary>
        public void Add(ActionEntry e)
        {
            List<ActionEntry> list = Load();
            if (e.Kind == ActionEntry.AutorunOff) list.RemoveAll(delegate(ActionEntry x) { return x.Key == e.Key; });
            list.Add(e);
            Save(list);
        }

        /// <summary>그 기록을 지웁니다(자동 실행을 다시 켰을 때). 지운 수를 돌려줍니다.</summary>
        public int Remove(string key)
        {
            List<ActionEntry> list = Load();
            int n = list.RemoveAll(delegate(ActionEntry x) { return x.Key == key; });
            if (n > 0) Save(list);
            return n;
        }

        public static ActionEntry Autorun(string name, string location, string hive, string approvedKey, string valueName, DateTime when)
        {
            ActionEntry e = new ActionEntry();
            e.Kind = ActionEntry.AutorunOff; e.When = when; e.Title = name ?? ""; e.Detail = location ?? "";
            e.A = hive ?? ""; e.B = approvedKey ?? ""; e.C = valueName ?? "";
            return e;
        }

        public static ActionEntry Removed(string program, string result, DateTime when)
        {
            ActionEntry e = new ActionEntry();
            e.Kind = ActionEntry.Uninstall; e.When = when; e.Title = program ?? ""; e.Detail = result ?? "";
            return e;
        }
    }
}
