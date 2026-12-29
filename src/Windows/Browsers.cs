// 브라우저 점검: 설치된 확장 프로그램, 보호 기능 설정, 알림 허용 사이트, 시작 페이지, 브라우저 정책, 바로 가기 변조.
// 브라우저의 설정 파일과 레지스트리를 읽기만 합니다. 방문 기록·저장된 암호·쿠키는 읽지 않습니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Microsoft.Win32;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public class BrowserAudit
    {
        public List<BrowserExtension> Extensions = new List<BrowserExtension>();
        public List<BrowserFinding> Findings = new List<BrowserFinding>();
        /// <summary>찾은 브라우저와 프로필(예: "Chrome: Default, Profile 1").</summary>
        public List<string> Profiles = new List<string>();
        public List<string> Errors = new List<string>();
    }

    public static class Browsers
    {
        class Chromium
        {
            public string Name;
            public string UserData;      // LOCALAPPDATA 아래 경로
            public string PolicyKey;     // SOFTWARE\Policies 아래 경로
            public string ExtensionKey;  // 다른 프로그램이 확장을 등록하는 레지스트리 경로(SOFTWARE 아래)
            public string Exe;
            public Chromium(string name, string userData, string policyKey, string extKey, string exe)
            {
                Name = name; UserData = userData; PolicyKey = policyKey; ExtensionKey = extKey; Exe = exe;
            }
        }

        static readonly Chromium[] Known = {
            new Chromium("Chrome", @"Google\Chrome\User Data", @"Google\Chrome", @"Google\Chrome\Extensions", "chrome.exe"),
            new Chromium("Edge", @"Microsoft\Edge\User Data", @"Microsoft\Edge", @"Microsoft\Edge\Extensions", "msedge.exe"),
            new Chromium("Whale", @"Naver\Naver Whale\User Data", @"Naver\Whale", @"Naver\Whale\Extensions", "whale.exe"),
            new Chromium("Brave", @"BraveSoftware\Brave-Browser\User Data", @"BraveSoftware\Brave", @"BraveSoftware\Brave-Browser\Extensions", "brave.exe")
        };

        static readonly string[] BrowserExes = { "chrome.exe", "msedge.exe", "whale.exe", "brave.exe", "firefox.exe", "iexplore.exe", "opera.exe" };

        // 회사 관리 PC가 아닌데 걸려 있으면 브라우저 가로채기를 의심할 정책
        static readonly string[] HijackPolicies = {
            "ExtensionInstallForcelist", "ExtensionSettings", "ProxyServer", "ProxyMode", "ProxySettings", "ProxyPacUrl", "HomepageLocation",
            "RestoreOnStartupURLs", "DefaultSearchProviderSearchURL", "NewTabPageLocation", "SafeBrowsingProtectionLevel", "SmartScreenEnabled",
            "ExtensionInstallSources", "ManagedBookmarks"
        };

        public static BrowserAudit Run(bool managedPc)
        {
            BrowserAudit a = new BrowserAudit();
            if (!Platform.IsWindows) { a.Errors.Add(I18n.T("Windows에서만 브라우저를 점검할 수 있습니다.")); return a; }
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            foreach (Chromium c in Known)
            {
                string root = Path.Combine(local, c.UserData);
                try { if (Directory.Exists(root)) ScanChromiumRoot(c.Name, root, a, managedPc); }
                catch (Exception e) { a.Errors.Add(c.Name + I18n.T(" 프로필을 읽지 못함: ") + e.GetType().Name); }
                try { ReadPolicies(c, a, managedPc); }
                catch (Exception e) { a.Errors.Add(c.Name + I18n.T(" 정책을 읽지 못함: ") + e.GetType().Name); }
            }
            try
            {
                string ff = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Mozilla\Firefox\Profiles");
                if (Directory.Exists(ff)) ScanFirefoxRoot(ff, a);
            }
            catch (Exception e) { a.Errors.Add(I18n.T("Firefox 프로필을 읽지 못함: ") + e.GetType().Name); }
            try { CheckShortcuts(a); }
            catch (Exception e) { a.Errors.Add(I18n.T("브라우저 바로 가기를 확인하지 못함: ") + e.GetType().Name); }
            return a;
        }

        static string ReadText(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (fs.Length > 64L * 1024 * 1024) throw new IOException(I18n.T("파일이 너무 큼"));
                using (StreamReader r = new StreamReader(fs, Encoding.UTF8, true)) return r.ReadToEnd();
            }
        }

        static object ReadJson(string path)
        {
            try { return File.Exists(path) ? MiniJson.TryParse(ReadText(path)) : null; }
            catch { return null; }
        }

        static BrowserFinding Finding(string browser, string profile, string title, CheckStatus status, string detail, string advice)
        {
            BrowserFinding f = new BrowserFinding();
            f.Browser = browser; f.Profile = profile; f.Title = title; f.Status = status; f.Detail = detail; f.Advice = advice;
            return f;
        }

        // ---------- Chromium 계열(Chrome, Edge, Whale, Brave) ----------

        /// <summary>브라우저의 사용자 데이터 폴더 하나를 점검합니다(프로필마다 확장과 설정).</summary>
        public static void ScanChromiumRoot(string browser, string userDataDir, BrowserAudit a, bool managedPc)
        {
            List<string> profiles = new List<string>();
            foreach (string dir in Directory.GetDirectories(userDataDir))
            {
                string name = Path.GetFileName(dir);
                if (name == "System Profile" || name == "Guest Profile") continue;
                if (!File.Exists(Path.Combine(dir, "Preferences"))) continue;
                profiles.Add(name);
                try { ScanChromiumProfile(browser, name, dir, a, managedPc); }
                catch (Exception e) { a.Errors.Add(browser + " " + name + I18n.T(" 프로필을 읽지 못함: ") + e.GetType().Name); }
            }
            if (profiles.Count > 0) a.Profiles.Add(browser + ": " + string.Join(", ", profiles.ToArray()));
        }

        static void ScanChromiumProfile(string browser, string profile, string dir, BrowserAudit a, bool managedPc)
        {
            object prefs = ReadJson(Path.Combine(dir, "Preferences"));
            object secure = ReadJson(Path.Combine(dir, "Secure Preferences"));
            if (prefs == null) a.Errors.Add(browser + " " + profile + I18n.T(": 설정 파일(Preferences)을 해석하지 못함"));

            // 확장 목록: 브라우저가 기록해 둔 설치 정보가 있으면 그것을 따르고, 없으면 Extensions 폴더를 직접 훑습니다.
            Dictionary<string, object> settings = MiniJson.AsObj(MiniJson.Get(secure, "extensions", "settings"));
            if (settings == null || settings.Count == 0) settings = MiniJson.AsObj(MiniJson.Get(prefs, "extensions", "settings"));
            string extDir = Path.Combine(dir, "Extensions");
            Dictionary<string, bool> done = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            if (settings != null)
            {
                foreach (KeyValuePair<string, object> kv in settings)
                {
                    Dictionary<string, object> s = MiniJson.AsObj(kv.Value);
                    if (s == null) continue;
                    int loc = MiniJson.AsInt(MiniJson.Get(s, "location")) ?? -1;
                    if (loc == 5 || loc == 10) continue;   // 브라우저 기본 구성 요소
                    string rel = MiniJson.AsString(MiniJson.Get(s, "path"));
                    object manifest = null;
                    string full = null;
                    if (!string.IsNullOrEmpty(rel))
                    {
                        rel = rel.Replace('\\', Path.DirectorySeparatorChar);
                        full = Path.IsPathRooted(rel) ? rel : Path.Combine(extDir, rel);
                        manifest = ReadJson(Path.Combine(full, "manifest.json"));
                    }
                    if (manifest == null) manifest = MiniJson.Get(s, "manifest");
                    if (manifest == null) continue;        // 지워진 확장의 흔적 등
                    BrowserExtension x = FromManifest(browser, profile, kv.Key, manifest, full);
                    x.Location = loc;
                    x.FromStore = MiniJson.AsBool(MiniJson.Get(s, "from_webstore"));
                    int? state = MiniJson.AsInt(MiniJson.Get(s, "state"));
                    object reasons = MiniJson.Get(s, "disable_reasons");
                    if (state.HasValue) x.Enabled = state.Value == 1;
                    else if (reasons is List<object>) x.Enabled = ((List<object>)reasons).Count == 0;
                    else if (reasons is double) x.Enabled = (double)reasons == 0;
                    else x.Enabled = true;
                    ExtensionRisk.Evaluate(x, managedPc);
                    a.Extensions.Add(x);
                    done[kv.Key] = true;
                }
            }
            if (Directory.Exists(extDir))
            {
                foreach (string idDir in Directory.GetDirectories(extDir))
                {
                    string id = Path.GetFileName(idDir);
                    if (done.ContainsKey(id) || id == "Temp") continue;
                    if (settings != null && settings.ContainsKey(id)) continue;   // 기본 구성 요소로 건너뛴 것
                    string[] versions = Directory.GetDirectories(idDir);
                    if (versions.Length == 0) continue;
                    Array.Sort(versions, StringComparer.OrdinalIgnoreCase);
                    string vdir = versions[versions.Length - 1];
                    object manifest = ReadJson(Path.Combine(vdir, "manifest.json"));
                    if (manifest == null) continue;
                    BrowserExtension x = FromManifest(browser, profile, id, manifest, vdir);
                    ExtensionRisk.Evaluate(x, managedPc);
                    if (settings == null) x.Reasons.Add(I18n.T("브라우저의 설치 기록을 읽지 못해 설치 경로·사용 여부는 확인 불가"));
                    a.Extensions.Add(x);
                }
            }
            if (prefs == null) return;

            // 보호 기능
            if (browser == "Edge")
            {
                bool? ss = MiniJson.AsBool(MiniJson.Get(prefs, "smartscreen", "enabled"));
                if (ss == false) a.Findings.Add(Finding(browser, profile, I18n.T("SmartScreen(위험 사이트·다운로드 차단) 꺼짐"), CheckStatus.Caution, "smartscreen.enabled=false",
                    I18n.T("Edge 설정 > 개인 정보, 검색 및 서비스 > 보안에서 Microsoft Defender SmartScreen을 켜세요.")));
            }
            else if (browser == "Chrome" || browser == "Brave")
            {
                bool? sb = MiniJson.AsBool(MiniJson.Get(prefs, "safebrowsing", "enabled"));
                if (sb == false) a.Findings.Add(Finding(browser, profile, I18n.T("세이프 브라우징(위험 사이트·다운로드 차단) 꺼짐"), CheckStatus.Caution, "safebrowsing.enabled=false",
                    I18n.T("브라우저 설정 > 개인 정보 및 보안 > 보안에서 표준 보호 이상으로 켜세요.")));
            }

            // 알림 허용 사이트: "바이러스에 감염됐습니다" 같은 가짜 경고 팝업의 주된 통로입니다.
            Dictionary<string, object> notif = MiniJson.AsObj(MiniJson.Get(prefs, "profile", "content_settings", "exceptions", "notifications"));
            if (notif != null)
            {
                List<string> allowed = new List<string>();
                foreach (KeyValuePair<string, object> kv in notif)
                {
                    if (MiniJson.AsInt(MiniJson.Get(kv.Value, "setting")) != 1) continue;
                    allowed.Add(NotifyRules.Site(kv.Key));
                }
                if (allowed.Count > 0)
                {
                    // 가짜 경고·광고를 보내는 곳처럼 보이는 주소를 앞에 모으고, 하나라도 있으면 '주의'로 올립니다.
                    List<string> suspicious = new List<string>(), others = new List<string>();
                    NotifyRules.Sort(allowed, suspicious, others);
                    string where = browser == "Edge" ? "edge://settings/content/notifications" : "chrome://settings/content/notifications";
                    string how = I18n.T("브라우저 주소 칸에 ") + where + I18n.T(" 를 넣어 열고, '허용' 아래에서 모르는 사이트 오른쪽의 ⋮ → [삭제]를 누르세요.");
                    if (suspicious.Count > 0)
                        a.Findings.Add(Finding(browser, profile, I18n.T("가짜 경고를 보낼 수 있는 알림 허용 사이트 ") + suspicious.Count + I18n.T("개"), CheckStatus.Caution,
                            Cut(suspicious, 8) + (others.Count > 0 ? I18n.T(" · 그 밖에 허용한 사이트 ") + others.Count + I18n.T("개") : ""),
                            I18n.T("화면 구석에 뜨는 \"바이러스에 감염됐습니다\" 같은 가짜 경고는 대부분 이런 사이트의 알림입니다. 백신은 이것을 막지 않습니다. ") + how));
                    else
                        a.Findings.Add(Finding(browser, profile, I18n.T("알림을 보낼 수 있는 사이트 ") + allowed.Count + I18n.T("개"), CheckStatus.Info, Cut(others, 12),
                            I18n.T("화면 구석에 뜨는 가짜 감염 경고·광고는 대부분 알림 허용에서 옵니다. 모르는 사이트가 있으면 지우세요. ") + how));
                }
            }

            // 시작 페이지·홈페이지: 바뀌어 있으면 가로채기일 수 있습니다.
            if (MiniJson.AsInt(MiniJson.Get(prefs, "session", "restore_on_startup")) == 4)
            {
                List<object> urls = MiniJson.AsList(MiniJson.Get(prefs, "session", "startup_urls"));
                if (urls != null && urls.Count > 0)
                {
                    List<string> list = new List<string>();
                    foreach (object u in urls) if (u is string) list.Add((string)u);
                    a.Findings.Add(Finding(browser, profile, I18n.T("브라우저를 열 때 자동으로 여는 페이지"), CheckStatus.Info, Cut(list, 6),
                        I18n.T("직접 정한 페이지가 아니라면 브라우저 설정 > 시작 그룹에서 지우세요.")));
                }
            }
            string home = MiniJson.AsString(MiniJson.Get(prefs, "homepage"));
            if (!string.IsNullOrEmpty(home) && MiniJson.AsBool(MiniJson.Get(prefs, "homepage_is_newtabpage")) == false)
                a.Findings.Add(Finding(browser, profile, I18n.T("홈 버튼에 지정된 페이지"), CheckStatus.Info, home, I18n.T("직접 정한 페이지가 아니라면 브라우저 설정 > 모양에서 바꾸세요.")));
        }

        static string Cut(List<string> items, int max)
        {
            if (items.Count <= max) return string.Join(", ", items.ToArray());
            return string.Join(", ", items.GetRange(0, max).ToArray()) + I18n.T(" 외 ") + (items.Count - max) + I18n.Pick("개", " more");
        }

        static BrowserExtension FromManifest(string browser, string profile, string id, object manifest, string dir)
        {
            BrowserExtension x = new BrowserExtension();
            x.Browser = browser;
            x.Profile = profile;
            x.Id = id;
            x.Path = dir ?? "";
            x.Version = MiniJson.AsString(MiniJson.Get(manifest, "version")) ?? "";
            x.UpdateUrl = MiniJson.AsString(MiniJson.Get(manifest, "update_url")) ?? "";
            x.Name = LocalizedName(MiniJson.AsString(MiniJson.Get(manifest, "name")) ?? "", MiniJson.AsString(MiniJson.Get(manifest, "default_locale")), dir);
            AddStrings(x.Permissions, MiniJson.Get(manifest, "permissions"));
            AddStrings(x.Permissions, MiniJson.Get(manifest, "host_permissions"));
            List<object> scripts = MiniJson.AsList(MiniJson.Get(manifest, "content_scripts"));
            if (scripts != null)
                foreach (object s in scripts) AddStrings(x.Permissions, MiniJson.Get(s, "matches"));
            return x;
        }

        static void AddStrings(List<string> to, object list)
        {
            List<object> l = MiniJson.AsList(list);
            if (l == null) return;
            foreach (object o in l)
            {
                string s = o as string;
                if (s != null && !to.Contains(s)) to.Add(s);
            }
        }

        /// <summary>확장 이름이 "__MSG_이름__" 꼴이면 확장의 언어 파일에서 실제 이름을 찾습니다.</summary>
        static string LocalizedName(string name, string defaultLocale, string dir)
        {
            if (!name.StartsWith("__MSG_", StringComparison.OrdinalIgnoreCase) || !name.EndsWith("__", StringComparison.Ordinal) || string.IsNullOrEmpty(dir)) return name;
            string key = name.Substring(6, name.Length - 8);
            foreach (string locale in new string[] { "ko", defaultLocale, "en", "en_US" })
            {
                if (string.IsNullOrEmpty(locale)) continue;
                Dictionary<string, object> msgs = MiniJson.AsObj(ReadJson(Path.Combine(Path.Combine(Path.Combine(dir, "_locales"), locale), "messages.json")));
                if (msgs == null) continue;
                foreach (KeyValuePair<string, object> kv in msgs)
                {
                    if (!string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase)) continue;
                    string m = MiniJson.AsString(MiniJson.Get(kv.Value, "message"));
                    if (!string.IsNullOrEmpty(m)) return m;
                }
            }
            return name;
        }

        // ---------- 정책·레지스트리 ----------

        static void ReadPolicies(Chromium c, BrowserAudit a, bool managedPc)
        {
            List<string> all = new List<string>(), hijack = new List<string>();
            foreach (RegistryHive hive in new RegistryHive[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            {
                using (RegistryKey root = RegistryKey.OpenBaseKey(hive, hive == RegistryHive.LocalMachine ? RegistryView.Registry64 : RegistryView.Default))
                using (RegistryKey k = root.OpenSubKey(@"SOFTWARE\Policies\" + c.PolicyKey))
                {
                    if (k == null) continue;
                    foreach (string v in k.GetValueNames())
                    {
                        if (v.Length == 0) continue;
                        string shown = v + "=" + Short(Convert.ToString(k.GetValue(v)));
                        all.Add(shown);
                        if (Array.IndexOf(HijackPolicies, v) >= 0) hijack.Add(shown);
                    }
                    foreach (string sub in k.GetSubKeyNames())
                    {
                        using (RegistryKey s = k.OpenSubKey(sub))
                        {
                            int n = s == null ? 0 : s.ValueCount;
                            if (n == 0) continue;
                            List<string> vals = new List<string>();
                            foreach (string vn in s.GetValueNames()) vals.Add(Short(Convert.ToString(s.GetValue(vn))));
                            string shown = sub + "(" + n + I18n.T("개: ") + Cut(vals, 3) + ")";
                            all.Add(shown);
                            if (Array.IndexOf(HijackPolicies, sub) >= 0) hijack.Add(shown);
                        }
                    }
                }
            }
            if (all.Count > 0)
            {
                if (managedPc)
                    a.Findings.Add(Finding(c.Name, "", I18n.T("브라우저 정책 ") + all.Count + I18n.T("개 적용 중(회사 관리 PC)"), CheckStatus.Info, Cut(all, 8), null));
                else if (hijack.Count > 0)
                    a.Findings.Add(Finding(c.Name, "", I18n.T("회사 관리 PC가 아닌데 브라우저 정책으로 확장·시작 페이지·검색·프록시가 고정됨"), CheckStatus.Bad, Cut(hijack, 8),
                        I18n.T("직접 설정한 것이 아니라면 브라우저 가로채기 수법입니다. 주소창에 ") + c.Name.ToLowerInvariant() + I18n.T("://policy 를 넣어 확인하고, 레지스트리 SOFTWARE\\Policies\\") + c.PolicyKey + I18n.T(" 의 해당 값을 지우세요.")));
                else
                    a.Findings.Add(Finding(c.Name, "", I18n.T("브라우저 정책 ") + all.Count + I18n.T("개 적용 중"), CheckStatus.Info, Cut(all, 8),
                        I18n.T("보안 프로그램이나 설정 도구가 넣었을 수 있습니다. 주소창에 ") + c.Name.ToLowerInvariant() + I18n.T("://policy 를 넣으면 전체를 볼 수 있습니다.")));
            }

            List<string> ids = new List<string>();
            foreach (RegistryHive hive in new RegistryHive[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
                foreach (RegistryView view in new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 })
                {
                    if (hive == RegistryHive.CurrentUser && view == RegistryView.Registry32) continue;
                    try
                    {
                        using (RegistryKey root = RegistryKey.OpenBaseKey(hive, view))
                        using (RegistryKey k = root.OpenSubKey(@"SOFTWARE\" + c.ExtensionKey))
                        {
                            if (k == null) continue;
                            foreach (string id in k.GetSubKeyNames()) if (!ids.Contains(id)) ids.Add(id);
                        }
                    }
                    catch { }
                }
            if (ids.Count > 0)
                a.Findings.Add(Finding(c.Name, "", I18n.T("다른 프로그램이 레지스트리로 등록한 확장 ") + ids.Count + I18n.T("개"), CheckStatus.Info, Cut(ids, 6),
                    I18n.T("설치한 프로그램(백신, PDF 프로그램 등)이 함께 넣는 확장입니다. 확장 목록에서 같은 ID의 항목을 확인하세요.")));
        }

        static string Short(string s)
        {
            s = (s ?? "").Replace("\r", " ").Replace("\n", " ");
            return s.Length > 80 ? s.Substring(0, 80) + "…" : s;
        }

        // ---------- Firefox ----------

        public static void ScanFirefoxRoot(string profilesDir, BrowserAudit a)
        {
            List<string> profiles = new List<string>();
            foreach (string dir in Directory.GetDirectories(profilesDir))
            {
                object json = ReadJson(Path.Combine(dir, "extensions.json"));
                List<object> addons = MiniJson.AsList(MiniJson.Get(json, "addons"));
                if (addons == null) continue;
                string profile = Path.GetFileName(dir);
                profiles.Add(profile);
                foreach (object o in addons)
                {
                    if (MiniJson.AsString(MiniJson.Get(o, "type")) != "extension") continue;
                    string location = MiniJson.AsString(MiniJson.Get(o, "location")) ?? "";
                    if (location == "app-builtin" || location == "app-system-defaults" || location == "app-builtin-addons") continue;
                    BrowserExtension x = new BrowserExtension();
                    x.Browser = "Firefox";
                    x.Profile = profile;
                    x.Id = MiniJson.AsString(MiniJson.Get(o, "id")) ?? "";
                    x.Name = MiniJson.AsString(MiniJson.Get(o, "defaultLocale", "name")) ?? x.Id;
                    x.Version = MiniJson.AsString(MiniJson.Get(o, "version")) ?? "";
                    x.Path = MiniJson.AsString(MiniJson.Get(o, "path")) ?? "";
                    x.Enabled = MiniJson.AsBool(MiniJson.Get(o, "active"));
                    string source = MiniJson.AsString(MiniJson.Get(o, "sourceURI")) ?? "";
                    int signed = MiniJson.AsInt(MiniJson.Get(o, "signedState")) ?? 0;
                    if (MiniJson.AsBool(MiniJson.Get(o, "temporarilyInstalled")) == true) x.Location = 4;
                    else if (location.StartsWith("winreg", StringComparison.OrdinalIgnoreCase)) x.Location = 3;
                    else if (location == "app-profile") x.Location = 1;
                    else x.Location = 2;
                    if (source.Length > 0) x.FromStore = ExtensionRisk.IsStoreUrl(source);
                    else if (signed >= 2) x.FromStore = true;
                    AddStrings(x.Permissions, MiniJson.Get(o, "userPermissions", "permissions"));
                    AddStrings(x.Permissions, MiniJson.Get(o, "userPermissions", "origins"));
                    ExtensionRisk.Evaluate(x, false);
                    a.Extensions.Add(x);
                }
            }
            if (profiles.Count > 0) a.Profiles.Add("Firefox: " + string.Join(", ", profiles.ToArray()));
        }

        // ---------- 바로 가기 변조 ----------

        static readonly string[] BadFlags = { "--load-extension", "--proxy-server", "--disable-web-security", "--remote-debugging-port", "--disable-extensions-except", "--host-rules", "--ignore-certificate-errors" };

        /// <summary>
        /// 브라우저 바로 가기의 인수를 판단합니다. 문제가 없으면 null.
        /// 악성 프로그램은 바로 가기 끝에 광고·피싱 주소를 붙이거나, 확장을 몰래 불러오는 옵션을 넣습니다.
        /// </summary>
        public static string JudgeShortcutArgs(string arguments)
        {
            string args = (arguments ?? "").Trim();
            if (args.Length == 0) return null;
            string lower = args.ToLowerInvariant();
            foreach (string f in BadFlags)
                if (lower.IndexOf(f, StringComparison.Ordinal) >= 0) return I18n.T("보안을 낮추거나 확장을 몰래 불러오는 옵션: ") + f;
            foreach (string token in AutorunRules.SplitArgs(args))
            {
                string t = token.ToLowerInvariant();
                if (t.StartsWith("http://", StringComparison.Ordinal) || t.StartsWith("https://", StringComparison.Ordinal))
                    return I18n.T("바로 가기에 사이트 주소가 붙어 있음: ") + token;
            }
            return null;
        }

        static void CheckShortcuts(BrowserAudit a)
        {
            List<string> dirs = new List<string>();
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Programs));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms));
            dirs.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"));
            int checkedCount = 0;
            foreach (string d in dirs)
            {
                if (string.IsNullOrEmpty(d) || !Directory.Exists(d)) continue;
                string[] files;
                try { files = Directory.GetFiles(d, "*.lnk", SearchOption.TopDirectoryOnly); }
                catch { continue; }
                foreach (string f in files)
                {
                    ShortcutInfo s = Shortcuts.Resolve(f);
                    if (s == null) continue;
                    string exe = PathRules.FileName(s.Target).ToLowerInvariant();
                    if (Array.IndexOf(BrowserExes, exe) < 0) continue;
                    checkedCount++;
                    string why = JudgeShortcutArgs(s.Arguments);
                    if (why != null)
                        a.Findings.Add(Finding(exe, "", I18n.T("브라우저 바로 가기가 변조됐을 수 있음"), CheckStatus.Caution, f + " — " + why,
                            I18n.T("직접 만든 바로 가기가 아니라면 지우고 새로 만드세요(바로 가기 속성의 '대상' 끝에 붙은 내용을 지워도 됩니다).")));
                }
            }
            a.Profiles.Add(I18n.T("확인한 브라우저 바로 가기: ") + checkedCount + I18n.T("개"));
        }
    }
}
