// 파일이 PC 밖으로 나가는 길목이 되는 장소: 클라우드 동기화 폴더, 이동식 드라이브.
// 폴더 이름과 드라이브 종류만 봅니다. 클라우드 서비스에 접속하거나 계정 정보를 읽지 않습니다.
using System;
using System.Collections.Generic;
using System.IO;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public class Place
    {
        public string Kind;      // "cloud" 또는 "removable"
        public string Name;      // "OneDrive", "E:\" …
        public string Path;
    }

    public static class Places
    {
        public static List<Place> Cloud()
        {
            List<Place> list = new List<Place>();
            IdleCloud = new List<Place>();
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            AddEnv(list, "OneDrive", "OneDrive");
            AddEnv(list, "OneDriveConsumer", "OneDrive");
            AddEnv(list, "OneDriveCommercial", "OneDrive");
            if (!string.IsNullOrEmpty(home))
            {
                Add(list, "Dropbox", System.IO.Path.Combine(home, "Dropbox"));
                Add(list, "Google Drive", System.IO.Path.Combine(home, "Google Drive"));
                Add(list, "Google Drive", System.IO.Path.Combine(home, "My Drive"));
                Add(list, "iCloud Drive", System.IO.Path.Combine(home, "iCloudDrive"));
                Add(list, "Box", System.IO.Path.Combine(home, "Box"));
                Add(list, "MEGA", System.IO.Path.Combine(home, "MEGA"));
                Add(list, "Naver MYBOX", System.IO.Path.Combine(home, "NAVER MYBOX"));
                try
                {
                    foreach (string d in Directory.GetDirectories(home, "OneDrive - *")) Add(list, "OneDrive", d);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Network) continue;
                    string label = "";
                    try { if (d.IsReady) label = d.VolumeLabel ?? ""; } catch (IOException) { } catch (UnauthorizedAccessException) { }
                    if (label.IndexOf("Google Drive", StringComparison.OrdinalIgnoreCase) >= 0) Add(list, "Google Drive", d.RootDirectory.FullName);
                }
            }
            catch (IOException) { }
            return list;
        }

        public static List<Place> Removable()
        {
            List<Place> list = new List<Place>();
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    if (d.DriveType != DriveType.Removable) continue;
                    bool ready = false;
                    try { ready = d.IsReady; } catch (IOException) { }
                    if (!ready) continue;
                    Place p = new Place();
                    string label = "";
                    try { label = d.VolumeLabel ?? ""; } catch (IOException) { } catch (UnauthorizedAccessException) { }
                    p.Kind = "removable"; p.Name = d.Name.TrimEnd('\\') + (label.Length > 0 ? " (" + label + ")" : ""); p.Path = d.RootDirectory.FullName;
                    list.Add(p);
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return list;
        }

        static void AddEnv(List<Place> list, string variable, string name)
        {
            Add(list, name, Environment.GetEnvironmentVariable(variable));
        }

        /// <summary>동기화 프로그램이 지금 실행 중인지 확인하는 방법(자가 진단에서 바꿔 끼움).</summary>
        public static Func<string, bool> IsRunning = DefaultRunning;

        static bool DefaultRunning(string processName)
        {
            try
            {
                System.Diagnostics.Process[] found = System.Diagnostics.Process.GetProcessesByName(processName);
                foreach (System.Diagnostics.Process p in found) p.Dispose();
                return found.Length > 0;
            }
            catch (Exception) { return false; }
        }

        /// <summary>그 클라우드의 동기화 프로그램 이름들. 모르는 서비스는 null(폴더가 있으면 동기화되는 것으로 봄).</summary>
        static string[] SyncPrograms(string name)
        {
            switch (name)
            {
                case "OneDrive": return new string[] { "OneDrive" };
                case "Dropbox": return new string[] { "Dropbox" };
                case "Google Drive": return new string[] { "GoogleDriveFS", "googledrivesync" };
                case "iCloud Drive": return new string[] { "iCloudDrive", "iCloudServices" };
                case "Box": return new string[] { "Box", "BoxSync" };
                case "MEGA": return new string[] { "MEGAsync" };
                default: return null;
            }
        }

        /// <summary>폴더는 있지만 동기화 프로그램이 꺼져 있어 '나가는 곳'으로 보지 않은 클라우드 폴더(안내용). Cloud()를 부르면 갱신됩니다.</summary>
        public static List<Place> IdleCloud = new List<Place>();

        static void Add(List<Place> list, string name, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try { if (!Directory.Exists(path)) return; } catch (Exception) { return; }
            // 폴더 이름이 OneDrive여도 동기화 프로그램이 돌고 있지 않으면 올라가는 것이 없습니다. 그때는 PC 안 폴더로 봅니다.
            string[] programs = SyncPrograms(name);
            if (programs != null)
            {
                bool running = false;
                foreach (string program in programs) if (IsRunning(program)) { running = true; break; }
                if (!running)
                {
                    Place idle = new Place();
                    idle.Kind = "cloud"; idle.Name = name; idle.Path = path;
                    bool dup = false;
                    foreach (Place have in IdleCloud) if (string.Equals(have.Path.TrimEnd('\\'), path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) dup = true;
                    if (!dup) IdleCloud.Add(idle);
                    return;
                }
            }
            foreach (Place have in list) if (string.Equals(have.Path.TrimEnd('\\'), path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return;
            Place p = new Place();
            p.Kind = "cloud"; p.Name = name; p.Path = path;
            list.Add(p);
        }

        /// <summary>이 경로가 들어 있는 길목(없으면 null). 여러 개면 가장 깊은 것.</summary>
        public static Place Find(string path, IList<Place> places)
        {
            // 나가는 길목(USB·클라우드·지정 폴더)이 PC 안 폴더보다 먼저입니다: 문서 폴더가 OneDrive 안에 있으면 OneDrive로 봅니다.
            Place best = null;
            foreach (Place p in places)
            {
                if (!PathRules.IsUnder(path, p.Path)) continue;
                if (best == null) { best = p; continue; }
                bool bestLocal = best.Kind == "local", local = p.Kind == "local";
                if (bestLocal != local) { if (bestLocal) best = p; continue; }
                if (p.Path.Length > best.Path.Length) best = p;
            }
            return best;
        }

        public static string Label(Place p)
        {
            if (p == null || p.Kind == "local") return "";
            return p.Kind == "removable" ? I18n.T("이동식 드라이브 ") + p.Name.TrimEnd('\\') : p.Kind == "watch" ? I18n.T("지정한 폴더") : p.Name + I18n.T(" 동기화 폴더");
        }
    }
}
