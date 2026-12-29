// 이벤트 기록 점검의 읽는 부분(Windows 전용). Windows 이벤트 로그에서 필요한 종류의 기록만 골라 읽습니다. 읽기만 하고 아무것도 바꾸지 않습니다.
// 보안 로그(로그온 실패, 보안 로그 삭제)는 관리자 권한이 있어야 읽을 수 있어서, 일반 권한으로 실행하면 그 항목은 "확인 불가"로 나옵니다.
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Xml;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public static class EventLogs
    {
        /// <summary>이벤트 기록 점검 5개를 실행합니다. score는 스크립트 글에 명령줄 규칙을 적용한 점수를 돌려주는 함수입니다.</summary>
        /// <summary>마지막으로 읽은 기록을 시각이 붙은 신호로 바꾼 것(사건 묶기의 재료).</summary>
        public static List<Signal> LastSignals = new List<Signal>();

        public static List<HardeningItem> Run(Func<string, int> score, int cautionAt)
        {
            List<HardeningItem> items = new List<HardeningItem>();
            if (!Platform.IsWindows) return items;
            long days = EventRules.Days * 86400000L, logonDays = EventRules.LogonDays * 86400000L;
            EventBatch av = Query("Microsoft-Windows-Windows Defender/Operational", "(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119)", days, 2000);     // 시험용 탐지가 많이 쌓여도 실제 탐지가 밀려나지 않게 넉넉히 읽음
            EventBatch logon = Query("Security", "(EventID=4625)", logonDays, 500);
            EventBatch svc = Query("System", "(EventID=7045)", days, 200);
            EventBatch clearedSystem = Query("System", "(EventID=104)", days, 50), clearedSecurity = Query("Security", "(EventID=1102)", days, 50);
            EventBatch ps = Query("Microsoft-Windows-PowerShell/Operational", "(EventID=4104) and (Level=3)", days, 100);
            items.Add(EventRules.AvDetections(av));
            items.Add(EventRules.LogonFailures(logon));
            items.Add(EventRules.NewServices(svc));
            items.Add(EventRules.LogCleared(clearedSystem, clearedSecurity));
            items.Add(EventRules.PowerShellWarnings(ps, score, cautionAt));
            LastSignals = EventRules.Signals(av, logon, svc, clearedSystem, clearedSecurity, ps, score, cautionAt);
            return items;
        }

        /// <summary>한 로그에서 조건에 맞는 최근 기록을 새것부터 max개까지 읽습니다.</summary>
        public static EventBatch Query(string log, string condition, long withinMs, int max)
        {
            EventBatch batch = new EventBatch();
            try
            {
                string xpath = "*[System[" + condition + " and TimeCreated[timediff(@SystemTime) <= " + withinMs + "]]]";
                EventLogQuery query = new EventLogQuery(log, PathType.LogName, xpath);
                query.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(query))
                {
                    while (true)
                    {
                        using (EventRecord rec = reader.ReadEvent())
                        {
                            if (rec == null) break;
                            if (batch.Events.Count >= max) { batch.Truncated = true; break; }
                            EventLite e = new EventLite();
                            e.Id = rec.Id;
                            e.When = rec.TimeCreated.HasValue ? rec.TimeCreated.Value : DateTime.MinValue;
                            try { ReadFields(rec.ToXml(), e.Fields); } catch { }
                            batch.Events.Add(e);
                        }
                    }
                }
            }
            catch (UnauthorizedAccessException) { batch.Denied = true; }
            catch (EventLogNotFoundException) { batch.Missing = true; }
            catch (EventLogException e)
            {
                // 권한이 없을 때 UnauthorizedAccessException 대신 이 예외로 오는 경우가 있습니다.
                string m = e.Message ?? "";
                if (e is EventLogReadingException && m.Length == 0) batch.Error = e.GetType().Name;
                else if (m.IndexOf("denied", StringComparison.OrdinalIgnoreCase) >= 0 || m.IndexOf("거부", StringComparison.Ordinal) >= 0 || m.IndexOf("unauthorized", StringComparison.OrdinalIgnoreCase) >= 0) batch.Denied = true;
                else if (m.IndexOf("not found", StringComparison.OrdinalIgnoreCase) >= 0 || m.IndexOf("찾을 수 없", StringComparison.Ordinal) >= 0 || m.IndexOf("could not be found", StringComparison.OrdinalIgnoreCase) >= 0) batch.Missing = true;
                else batch.Error = m.Length > 120 ? m.Substring(0, 120) : m;
            }
            catch (Exception e) { batch.Error = e.GetType().Name; }
            return batch;
        }

        /// <summary>
        /// 이벤트 XML에서 값을 이름과 함께 꺼냅니다.
        /// EventData의 Data는 Name 속성이 이름이고, UserData 아래 요소는 요소 이름이 이름입니다.
        /// </summary>
        public static void ReadFields(string xml, Dictionary<string, string> into)
        {
            if (string.IsNullOrEmpty(xml)) return;
            XmlDocument doc = new XmlDocument();
            doc.XmlResolver = null;
            doc.LoadXml(xml);
            foreach (XmlNode section in doc.DocumentElement.ChildNodes)
            {
                if (section.LocalName == "EventData")
                {
                    int n = 0;
                    foreach (XmlNode data in section.ChildNodes)
                    {
                        if (data.NodeType != XmlNodeType.Element) continue;
                        XmlAttribute name = data.Attributes == null ? null : data.Attributes["Name"];
                        string key = name != null && name.Value.Length > 0 ? name.Value : "Data" + n;
                        n++;
                        if (!into.ContainsKey(key)) into[key] = data.InnerText ?? "";
                    }
                }
                else if (section.LocalName == "UserData")
                {
                    foreach (XmlNode holder in section.ChildNodes)
                        foreach (XmlNode leaf in holder.ChildNodes)
                            if (leaf.NodeType == XmlNodeType.Element && !into.ContainsKey(leaf.LocalName)) into[leaf.LocalName] = leaf.InnerText ?? "";
                }
            }
        }
    }
}
