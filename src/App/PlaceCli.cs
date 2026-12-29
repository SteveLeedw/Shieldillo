// 실제 USB 드라이브(또는 클라우드 동기화 폴더)에서 개인정보 이동 알림·기록을 시험합니다(시험·확인용).
//   --place-test usb|cloud --source <꾸며 낸 문서 폴더> --out <결과 파일>
// 그 드라이브에 "Shieldillo-test-…" 폴더 하나를 만들어 꾸며 낸 시험 문서만 넣었다가, 끝나면 그 폴더를 지웁니다. 다른 파일은 건드리지 않습니다.
// 화면 문구가 아니어서 번역 대상에서 뺐습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    static class PlaceCli
    {
        public static int Run(string which, string source, string outFile)
        {
            StringBuilder log = new StringBuilder();
            bool usb = !string.Equals(which, "cloud", StringComparison.OrdinalIgnoreCase);
            log.Append("Shieldillo " + Program.Version + " " + (usb ? "USB 드라이브" : "클라우드 동기화 폴더") + " 실측 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\r\n");
            int pass = 0, fail = 0;
            Guard guard = null;
            string testDir = null, local = Path.Combine(Path.GetTempPath(), "shieldillo-place-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                List<Place> places = usb ? Places.Removable() : Places.Cloud();
                if (places.Count == 0) throw new InvalidOperationException(usb ? "이동식 드라이브를 찾지 못했습니다(Windows가 '이동식'으로 보는 드라이브만 셉니다. 외장 하드는 '고정 디스크'로 잡히기도 합니다)." : "클라우드 동기화 폴더를 찾지 못했습니다.");
                Place place = places[0];
                string format = "";
                try { format = new DriveInfo(Path.GetPathRoot(place.Path)).DriveFormat; } catch { }
                log.Append("대상: " + Places.Label(place) + " — " + place.Path + (format.Length > 0 ? " (" + format + ")" : "") + (places.Count > 1 ? " · 찾은 곳 " + places.Count + "개 중 첫째" : "") + "\r\n");
                string doc = null, clean = null;
                foreach (string f in Directory.GetFiles(source))
                {
                    string name = Path.GetFileName(f);
                    if (name.EndsWith(".docx", StringComparison.OrdinalIgnoreCase) && !name.Contains("clean")) doc = f;
                    if (name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) && name.Contains("clean")) clean = f;
                }
                if (doc == null || clean == null) throw new InvalidOperationException("시험 문서를 찾지 못함: " + source);

                testDir = Path.Combine(place.Path, "Shieldillo-test-" + Guid.NewGuid().ToString("N").Substring(0, 8));
                Directory.CreateDirectory(testDir);
                File.WriteAllText(Path.Combine(testDir, ".shieldillo-test"), "Shieldillo test folder. Safe to delete.");
                string inside = Path.Combine(local, "pc"), data = Path.Combine(local, "data");
                Directory.CreateDirectory(inside); Directory.CreateDirectory(data);

                AppConfig config = AppConfig.Load(Program.ConfigDir);
                PiiTracker tracker = new PiiTracker(data);
                List<GuardEvent> alerts = new List<GuardEvent>();
                guard = new Guard(new Scanner(config, EnvironmentInfo.Detect()), config, new QuarantineStore(Path.Combine(data, "q")));
                guard.WatchFiles = false; guard.WatchProcesses = false; guard.WatchAutoruns = false; guard.AutoInventory = false;
                guard.WatchPiiUsb = usb; guard.WatchPiiCloud = !usb;
                guard.TrackPiiLocal = true;
                guard.LocalRoots = new List<string>(new string[] { inside });
                guard.Tracker = tracker;
                guard.Event += delegate(GuardEvent ev) { lock (alerts) if (ev.Verdict != Verdict.Safe && ev.Subject != null && ev.Subject.StartsWith(testDir, StringComparison.OrdinalIgnoreCase)) alerts.Add(ev); };
                guard.Start();
                Thread.Sleep(1500);

                string a = Path.Combine(inside, "계약서.docx"), b = Path.Combine(testDir, "계약서_사본.docx"), b2 = Path.Combine(testDir, "이름바꾼것.docx");
                TrackCli.Step(log, ref pass, ref fail, "1. PC 안에 개인정보 문서가 생김 → '새로 생김', 알림 없음", tracker, alerts, delegate { File.Copy(doc, a); }, "new", a, null, 0);
                TrackCli.Step(log, ref pass, ref fail, "2. " + (usb ? "USB로" : "클라우드 폴더로") + " 복사 → '복사됨' + 원본 경로, 알림 1건", tracker, alerts, delegate { File.Copy(a, b); }, "copy", b, a, 1);
                PiiMove last = tracker.Recent(1).Count > 0 ? tracker.Recent(1)[0] : null;
                TrackCli.Line(log, ref pass, ref fail, last != null && last.Place == Places.Label(place), "3. 기록의 '나간 곳'이 그 " + (usb ? "드라이브" : "폴더") + "로 적힘 (" + (last == null ? "기록 없음" : last.Place) + ")");
                TrackCli.Step(log, ref pass, ref fail, "4. 그 안에서 이름 바꿈 → '이름 바뀜'", tracker, alerts, delegate { File.Move(b, b2); }, "rename", b2, b, 0);
                TrackCli.Step(log, ref pass, ref fail, "5. 개인정보 없는 파일을 둠 → 기록 없음", tracker, alerts, delegate { File.Copy(clean, Path.Combine(testDir, "메모.txt")); }, null, null, null, 0);
                TrackCli.Step(log, ref pass, ref fail, "6. 사본을 지움 → '지워짐'", tracker, alerts, delegate { File.Delete(b2); }, "delete", b2, null, 0);
                guard.Stop(); guard = null;

                log.Append("\r\n남은 이동 기록(최근 것부터)\r\n");
                foreach (PiiMove m in tracker.Recent(100))
                    log.Append("  " + m.When.ToString("HH:mm:ss") + "  " + PiiTracker.KindLabel(m.Kind) + "  " + Path.GetFileName(m.Path) + (m.From.Length > 0 ? "  ← " + Path.GetFileName(m.From) : "") + (m.Place.Length > 0 ? "  [" + m.Place + "]" : "") + "  " + m.Summary + "\r\n");
            }
            catch (Exception e) { log.Append("오류: " + e.Message + "\r\n"); fail++; }
            finally
            {
                if (guard != null) try { guard.Stop(); } catch { }
                // 뒷정리: 이 시험이 만든 폴더(표시 파일이 있는 것)만 지웁니다.
                try
                {
                    if (testDir != null && File.Exists(Path.Combine(testDir, ".shieldillo-test"))) { Directory.Delete(testDir, true); log.Append("\r\n뒷정리: 시험 폴더를 지웠습니다 (" + testDir + ")\r\n"); }
                }
                catch (Exception e) { log.Append("\r\n뒷정리 실패: " + testDir + " 폴더가 남았습니다. 직접 지워 주세요. (" + e.Message + ")\r\n"); fail++; }
                try { if (Directory.Exists(local)) Directory.Delete(local, true); } catch { }
            }
            log.Append("\r\n결과: 통과 " + pass + " · 실패 " + fail + "\r\n");
            try { File.WriteAllText(outFile, log.ToString(), new UTF8Encoding(true)); } catch { return 3; }
            return fail == 0 ? 0 : 1;
        }
    }
}
