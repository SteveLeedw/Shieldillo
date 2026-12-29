// '개인정보' 화면: 문서 속 개인정보를 찾아 어느 파일에 있는지, 그 파일이 PC 밖으로 나가는 폴더에 있는지 보여 줍니다.
// 검사는 읽기만 합니다. 번호는 가린 값만 보여 주고, 결과를 파일로 저장하지 않습니다.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;
using SecurityCheck.Core;
using SecurityCheck.Engine;
using SecurityCheck.Windows;

namespace SecurityCheck.App
{
    public partial class MainForm
    {
        ListView piiList;
        Label piiSummary;
        Button piiRun, piiStop;
        PiiScanResult lastPii;
        volatile bool piiCancel;
        // 이동 기록: 개인정보가 든 파일이 어디서 어디로 복사·이동됐는지(이 PC에만 저장, 번호는 저장하지 않음)
        PiiTracker piiTracker;
        ListView piiMoveList;
        Button piiViewToggle, piiOpen, piiKinds, piiExport, piiClear, piiPick, piiNot, piiIncomplete;
        bool piiMoveView;
        string piiScanSummary;

        TabPage BuildPiiTab()
        {
            TabPage page = new TabPage("개인정보");
            piiList = Grid(false, I18n.T("판정"), 66, I18n.T("파일"), 420, I18n.T("찾은 개인정보"), 300, I18n.T("가린 예"), 320, I18n.T("있는 곳"), 150, I18n.T("수정한 날"), 110, I18n.T("크기"), 80, I18n.T("참고"), 200);
            Cards(piiList, I18n.T("아직 검사하지 않았습니다"), I18n.T("'개인정보 검사'를 누르면 문서·바탕 화면·다운로드 폴더의 문서에서 주민등록번호·카드 번호 같은 개인정보를 찾습니다."), 0, 1, new int[] { 2, 3 }, new int[] { 4 }, 7);
            piiList.DoubleClick += delegate { ShowPiiDetail(); };

            piiMoveList = Grid(false, I18n.T("일어난 일"), 96, I18n.T("파일"), 300, I18n.T("폴더"), 330, I18n.T("어디서"), 360, I18n.T("나간 곳"), 170, I18n.T("시각"), 130);
            Cards(piiMoveList, I18n.T("이동 기록이 없습니다"), I18n.T("실시간 감시를 켜 두면 개인정보가 든 파일이 복사되거나 옮겨질 때마다 여기에 남습니다."), 0, 1, new int[] { 2, 3 }, new int[] { 5, 4 }, -1);
            piiMoveList.Visible = false;
            piiMoveList.DoubleClick += delegate { ShowPiiMoveDetail(); };

            FlowLayoutPanel bar = Bar(DockStyle.Top);
            piiRun = BtnMain(I18n.T("개인정보 검사"), delegate { piiScanSource = "default"; RunPiiScan(PiiScanner.DefaultRoots()); });
            bar.Controls.Add(piiRun);
            piiPick = Btn(I18n.T("폴더 골라 검사"), delegate
            {
                using (FolderBrowserDialog d = new FolderBrowserDialog())
                {
                    d.Description = I18n.T("개인정보를 검사할 폴더를 고르세요.");
                    d.ShowNewFolderButton = false;
                    if (d.ShowDialog(this) != DialogResult.OK) return;
                    List<string> roots = new List<string>();
                    roots.Add(d.SelectedPath);
                    piiScanSource = "folder";
                    RunPiiScan(roots);
                }
            });
            bar.Controls.Add(piiPick);
            piiStop = Btn(I18n.T("중지"), delegate { piiCancel = true; });
            piiStop.Enabled = false;
            bar.Controls.Add(piiStop);
            piiNot = Btn(I18n.T("개인정보 아님으로 표시"), delegate { MarkNotPii(); });
            bar.Controls.Add(piiNot);
            piiViewToggle = Btn(I18n.T("이동 기록 보기"), delegate { SetPiiView(!piiMoveView); });
            bar.Controls.Add(piiViewToggle);
            bar.Controls.Add(Gap());
            piiOpen = BtnLink(I18n.T("파일 위치 열기"), delegate
            {
                if (piiMoveView) { if (piiMoveList.SelectedItems.Count > 0) OpenInExplorer(((PiiMove)piiMoveList.SelectedItems[0].Tag).Path); }
                else if (piiList.SelectedItems.Count > 0) OpenInExplorer(((PiiFile)piiList.SelectedItems[0].Tag).Path);
            });
            bar.Controls.Add(piiOpen);
            piiKinds = BtnLink(I18n.T("검사하는 것"), delegate { ShowPiiKinds(); });
            bar.Controls.Add(piiKinds);
            // 끝까지 확인하지 못한 문서가 있을 때만 나옵니다: 어떤 문서를 왜 못 읽었는지 까닭별로 보여 줍니다.
            piiIncomplete = BtnLink(I18n.T("다 확인하지 못한 문서"), delegate { ShowPiiIncomplete(); });
            piiIncomplete.Visible = false;
            bar.Controls.Add(piiIncomplete);
            piiExport = BtnLink(I18n.T("기록 내보내기"), delegate { ExportPiiMoves(); });
            piiExport.Visible = false;
            bar.Controls.Add(piiExport);
            piiClear = BtnLink(I18n.T("기록 지우기"), delegate
            {
                if (!Ask(I18n.T("개인정보 이동 기록을 모두 지울까요?\r\n\r\n어느 파일에 개인정보가 있는지 알아 둔 목록은 그대로 둡니다."))) return;
                piiTracker.Clear();
                ShowPiiMoves();
            });
            piiClear.Visible = false;
            bar.Controls.Add(piiClear);
            piiScanSummary = I18n.T("검사는 읽기만 합니다. 번호는 가려서 보여 주고 저장하지 않습니다.");
            piiSummary = Lbl(piiScanSummary);
            bar.Controls.Add(piiSummary);

            page.Controls.Add(piiList);
            page.Controls.Add(piiMoveList);
            page.Controls.Add(bar);
            return page;
        }

        void SetPiiView(bool moves)
        {
            piiMoveView = moves;
            piiList.Visible = !moves;
            piiMoveList.Visible = moves;
            piiViewToggle.Text = Lang.T(moves ? I18n.T("검사 결과 보기") : I18n.T("이동 기록 보기"));
            piiKinds.Visible = !moves;
            piiIncomplete.Visible = !moves && lastPii != null && lastPii.IncompleteCount > 0;
            piiNot.Visible = !moves;
            piiExport.Visible = moves;
            piiClear.Visible = moves;
            if (moves) ShowPiiMoves(); else piiSummary.Text = piiScanSummary;
        }

        void ShowPiiMoves()
        {
            if (piiTracker == null || piiMoveList == null) return;
            List<PiiMove> moves = piiTracker.Recent(1000);
            piiMoveList.BeginUpdate();
            piiMoveList.Items.Clear();
            int outside = 0;
            foreach (PiiMove m in moves)
            {
                // 파일 경로가 아닌 기록(드라이브 연결, 복사한 글자)은 폴더·원본 칸을 비웁니다.
                bool drive = m.Kind == "drive+" || m.Kind == "drive-" || m.Path.IndexOfAny(new char[] { '\\', '/' }) < 0;
                if (m.Outbound && !drive && m.Kind != "delete") outside++;
                // 나가는 길목으로 간 것은 '주의', PC 안에서 움직인 것과 드라이브 연결은 '참고'
                string label = Lang.T(PiiTracker.KindLabel(m.Kind));
                ListViewItem it = new ListViewItem((m.Outbound && !drive && m.Kind != "delete" ? I18n.T("주의") : I18n.T("참고")) + " (" + label + ")");
                // 긴 경로는 끝(파일 이름)이 잘리지 않게: 제목은 파일 이름, 아랫줄에 폴더와 원본을 뒤쪽 위주로 보여 줍니다. 전체 경로는 두 번 눌러 봅니다.
                it.SubItems.Add(drive ? ShownPath(m.Path) : NameOf(m.Path));
                it.SubItems.Add(drive ? "" : I18n.T("폴더: ") + Tail(FolderOf(m.Path), 44));
                it.SubItems.Add(m.From.Length > 0 ? (m.Kind == "copy" ? I18n.T("원본: ") : I18n.T("전 위치: ")) + Tail(m.From, 48) : drive ? "" : m.Kind == "new" ? I18n.T("원본을 알 수 없음(처음 본 내용)") : m.Summary);
                it.SubItems.Add(drive || m.Kind == "delete" ? "" : m.Outbound ? "→ " + m.Place : I18n.T("PC 안"));
                it.SubItems.Add(m.When.ToString("MM-dd HH:mm:ss"));
                it.Tag = m;
                piiMoveList.Items.Add(it);
            }
            piiMoveList.EndUpdate();
            bool watching = guard != null && guard.Running && guard.WatchPii;
            piiSummary.Text = I18n.T("이동 기록 ") + moves.Count + I18n.T("건 · PC 밖으로 나가는 곳으로 간 것 ") + outside + I18n.T("건 · 개인정보가 있다고 알아 둔 파일 ") + piiTracker.KnownCount + I18n.T("개")
                + (watching ? I18n.T(" · 지금 기록 중") : I18n.T(" · 실시간 감시가 꺼져 있어 지금은 기록하지 않습니다"));
        }

        void ShowPiiMoveDetail()
        {
            if (piiMoveList.SelectedItems.Count == 0) return;
            PiiMove m = piiMoveList.SelectedItems[0].Tag as PiiMove;
            if (m == null) return;
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("시각: ")).Append(m.When.ToString("yyyy-MM-dd HH:mm:ss")).Append("\r\n");
            sb.Append(I18n.T("일어난 일: ")).Append(Lang.T(PiiTracker.KindLabel(m.Kind))).Append("\r\n");
            sb.Append(I18n.T("파일: ")).Append(ShownPath(m.Path)).Append("\r\n");
            if (m.From.Length > 0) sb.Append(m.Kind == "copy" ? I18n.T("같은 내용의 원본: ") : I18n.T("전 위치: ")).Append(m.From).Append("\r\n");
            if (m.Outbound) sb.Append(I18n.T("나간 곳: ")).Append(m.Place).Append("\r\n");
            if (m.Kind == "pick") sb.Append(I18n.T("파일 선택 창에서 이 파일을 골랐다는 기록입니다. 고른 뒤 실제로 올리거나 보냈는지는 알 수 없습니다. 끌어다 놓아 올린 파일은 이 기록에 남지 않습니다.")).Append("\r\n");
            if (m.Kind == "read") sb.Append(I18n.T("Windows 보안 로그에 남은 기록입니다: 이 프로그램이 이 파일을 읽었습니다. 올리기·첨부·전송은 모두 파일을 읽는 것에서 시작하지만, 열어 보기만 한 것도 같은 기록으로 남습니다.")).Append("\r\n");
            if (m.Kind == "clip") sb.Append(I18n.T("개인정보가 클립보드에 복사됐다는 기록입니다. 복사한 내용은 저장하지 않습니다.")).Append("\r\n");
            if (m.Kind == "clipuse") sb.Append(I18n.T("개인정보를 복사한 뒤 10분 안에 이 프로그램의 창이 앞에 나왔다는 기록입니다. 붙여 넣었는지는 알 수 없습니다.")).Append("\r\n");
            if (m.Kind == "new" && m.Outbound) sb.Append(I18n.T("원본을 알 수 없습니다. '개인정보 검사'를 한 번 해 두면, 그 뒤에 생기는 복사본은 어느 파일에서 나왔는지 알려 줍니다.")).Append("\r\n");
            if (m.Summary.Length > 0) sb.Append(I18n.T("든 개인정보: ")).Append(m.Summary).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("알아보는 방법: 파일 내용의 지문(SHA-256)이 같으면 같은 파일로 봅니다. 그래서 이름을 바꿔 옮겨도 따라가지만, 내용을 고쳐서 옮기면 새 파일로 보입니다. 원본이 그대로 있으면 '복사됨', 없어졌으면 '옮겨짐'입니다."));
            sb.Append("\r\n\r\n").Append(I18n.T(" · 기록은 이 PC에만 있고 번호는 담지 않습니다. 브라우저 업로드·메신저·메일은 '선택 창에서 고름'과 '프로그램이 읽음'(파일 읽기 감사를 켰을 때)으로 남습니다. 받는 곳과 실제로 보냈는지는 남지 않습니다.").TrimStart(' ', '·'));
            ShowText(I18n.T("이동 기록 상세"), sb.ToString());
        }

        void ExportPiiMoves()
        {
            List<PiiMove> moves = piiTracker.Recent(PiiTracker.KeepMoves);
            if (moves.Count == 0) { Info(I18n.T("내보낼 이동 기록이 없습니다.")); return; }
            using (SaveFileDialog d = new SaveFileDialog())
            {
                d.Filter = "CSV (*.csv)|*.csv";
                d.FileName = "Shieldillo-pii-moves-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".csv";
                if (d.ShowDialog(this) != DialogResult.OK) return;
                StringBuilder sb = new StringBuilder();
                sb.Append(I18n.T("시각,일어난 일,파일,어디서,나간 곳,개인정보")).Append("\r\n");
                foreach (PiiMove m in moves)
                    sb.Append(m.When.ToString("yyyy-MM-dd HH:mm:ss")).Append(',').Append(Csv(Lang.T(PiiTracker.KindLabel(m.Kind)))).Append(',').Append(Csv(ShownPath(m.Path))).Append(',').Append(Csv(m.From)).Append(',')
                      .Append(Csv(m.Place)).Append(',').Append(Csv(m.Summary)).Append("\r\n");
                try { File.WriteAllText(d.FileName, sb.ToString(), new UTF8Encoding(true)); status.Text = I18n.T("이동 기록을 저장했습니다: ") + d.FileName; }
                catch (Exception e) { Warn(I18n.T("저장하지 못했습니다: ") + e.Message); }
            }
        }

        /// <summary>이동 기록의 '파일' 자리에 들어간 표시를 화면 글로 바꿉니다(복사한 글자는 경로가 없음).</summary>
        static string ShownPath(string path)
        {
            return path == SendWatch.TextMark ? I18n.T("복사한 글자") : path;
        }

        static string NameOf(string path)
        {
            int i = path.LastIndexOfAny(new char[] { '\\', '/' });
            return i >= 0 && i < path.Length - 1 ? path.Substring(i + 1) : path;
        }

        static string FolderOf(string path)
        {
            int i = path.LastIndexOfAny(new char[] { '\\', '/' });
            return i > 0 ? path.Substring(0, i) : path;
        }

        /// <summary>긴 경로의 뒤쪽을 남깁니다(폴더 경계에서 자름).</summary>
        static string Tail(string path, int max)
        {
            if (path == null || path.Length <= max) return path ?? "";
            int cut = path.Length - max, sep = path.IndexOfAny(new char[] { '\\', '/' }, cut);
            if (sep < 0 || sep > path.Length - 6) sep = cut;
            return "…" + path.Substring(sep);
        }

        static string Csv(string s)
        {
            s = s ?? "";
            // 표 계산 프로그램이 수식으로 읽지 않게 합니다.
            if (s.Length > 0 && "=+-@".IndexOf(s[0]) >= 0) s = "'" + s;
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }

        string piiScanSource = "default";      // 사용 기록에 적는 낱말: 기본 폴더 검사인지 고른 폴더 검사인지

        void RunPiiScan(List<string> roots)
        {
            if (busy) { Info(I18n.T("다른 점검이 진행 중입니다. 끝난 뒤에 다시 시도하세요.")); return; }
            if (roots == null || roots.Count == 0) { Info(I18n.T("검사할 폴더를 찾지 못했습니다.")); return; }
            busy = true;
            piiCancel = false;
            piiRun.Enabled = false;
            piiStop.Enabled = true;
            string what = I18n.T("개인정보 검사");
            status.Text = what + "…";
            DateTime lastShown = DateTime.MinValue;
            BackgroundWorker w = new BackgroundWorker();
            w.WorkerReportsProgress = true;
            w.DoWork += delegate(object s, DoWorkEventArgs e)
            {
                Warm.Run();     // 많이 읽기 전에 코드를 미리 준비(읽고 난 뒤 메모리가 돌아오게)
                PiiScanResult r = new PiiScanner().Run(roots, Program.DataDir, delegate { return piiCancel; }, delegate(string file, int scanned, int found)
                {
                    if ((DateTime.UtcNow - lastShown).TotalMilliseconds < 200) return;
                    lastShown = DateTime.UtcNow;
                    w.ReportProgress(0, new object[] { file, scanned, found });
                });
                // '개인정보 아님'으로 확인해 둔 파일은 결과에서 뺍니다(내용의 지문으로 알아봄).
                PiiScanner.DropConfirmed(r);
                // 찾은 파일의 지문을 알아 둡니다. 나중에 같은 내용이 다른 곳에 나타나면 "어디서 온 복사본인지" 알 수 있습니다.
                if (!r.Cancelled && piiTracker != null) piiTracker.Inventory(roots, PiiScanner.Known(r), delegate(string p) { return File.Exists(p); });
                e.Result = r;
            };
            w.ProgressChanged += delegate(object s, ProgressChangedEventArgs e)
            {
                object[] a = (object[])e.UserState;
                status.Text = what + I18n.T(" — 확인한 문서 ") + a[1] + I18n.T("개 · 개인정보 파일 ") + a[2] + I18n.T("개 · ") + a[0];
            };
            w.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
            {
                busy = false;
                if (IsDisposed) return;
                piiRun.Enabled = true;
                piiStop.Enabled = false;
                if (e.Error != null) { UsageLog.Add(UsageLog.ScanError, e.Error.GetType().Name, "mode=pii"); status.Text = what + I18n.T(" 실패: ") + e.Error.Message; Warn(what + I18n.T(" 중 오류가 났습니다.\r\n\r\n") + e.Error.GetType().Name + ": " + e.Error.Message); return; }
                lastPii = (PiiScanResult)e.Result;
                NotePii(lastPii);
                Guard.ReleaseMemoryNow();      // 문서를 많이 읽고 난 뒤라 쓴 메모리를 돌려줍니다
                status.Text = what + (lastPii.Cancelled ? I18n.T(" 중지됨 (") : I18n.T(" 완료 (")) + DateTime.Now.ToString("HH:mm:ss") + ")";
                ShowPii(lastPii);
            };
            w.RunWorkerAsync();
        }

        /// <summary>끝난 개인정보 검사를 사용 기록에 적습니다: 걸린 시간과 개수, 번호 종류별·확장자별 파일 수. 파일 이름과 번호는 적지 않습니다.</summary>
        void NotePii(PiiScanResult r)
        {
            if (r == null || !UsageLog.On) return;
            UsageLog.Add(UsageLog.Pii, piiScanSource,
                "sec=" + (long)Math.Round(r.Seconds) + ";docs=" + r.Scanned + ";found=" + r.Files.Count + ";sensitive=" + CountSensitive(r) + ";partial=" + r.Partial
                + ";unread=" + r.Unreadable + ";big=" + r.TooBig + ";cloud=" + r.CloudOnly + ";cancel=" + (r.Cancelled ? 1 : 0));
            SortedDictionary<string, int> kinds = new SortedDictionary<string, int>(StringComparer.Ordinal), exts = new SortedDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (PiiFile f in r.Files)
            {
                int have;
                string ext = UsageExt(f.Path);
                exts.TryGetValue(ext, out have); exts[ext] = have + 1;
                for (int i = 0; i < PiiRules.KindCount; i++)
                {
                    if (f.Found.Counts[i] == 0) continue;
                    string kind = PiiRules.Name((PiiKind)i);
                    kinds.TryGetValue(kind, out have); kinds[kind] = have + 1;
                }
            }
            foreach (KeyValuePair<string, int> kv in kinds) UsageLog.Add("pii-kind", UsageLog.Name(kv.Key) ?? UsageLog.Other, "files=" + kv.Value);
            foreach (KeyValuePair<string, int> kv in exts) UsageLog.Add("pii-ext", kv.Key, "files=" + kv.Value);
        }

        static int CountSensitive(PiiScanResult r)
        {
            int n = 0;
            foreach (PiiFile f in r.Files) if (f.Found.Sensitive > 0) n++;
            return n;
        }

        /// <summary>확장자만(".xlsx"). 글자·숫자가 아닌 것이 섞였거나 길면 "-"로 적습니다.</summary>
        internal static string UsageExt(string path)
        {
            string ext;
            try { ext = Path.GetExtension(path ?? "").ToLowerInvariant(); } catch (ArgumentException) { return "-"; }
            if (ext.Length < 2 || ext.Length > 8) return "-";
            for (int i = 1; i < ext.Length; i++) if (!(ext[i] < 128 && char.IsLetterOrDigit(ext[i]))) return "-";
            return ext;
        }

        void ShowPii(PiiScanResult r)
        {
            piiList.BeginUpdate();
            piiList.Items.Clear();
            int outside = 0, sensitive = 0;
            foreach (PiiFile f in r.Files)
            {
                bool heavy = f.Found.Sensitive > 0;
                if (heavy) sensitive++;
                if (f.Place != null) outside++;
                ListViewItem it = new ListViewItem(heavy ? I18n.T("주의") : I18n.T("참고"));
                it.SubItems.Add(f.Path);
                it.SubItems.Add(f.Found.Describe());
                it.SubItems.Add(f.Found.SampleText(4));
                it.SubItems.Add(Places.Label(f.Place));
                it.SubItems.Add(f.Modified.ToString("yyyy-MM-dd"));
                it.SubItems.Add(SizeText(f.Size));
                it.SubItems.Add(f.Note ?? "");
                it.Tag = f;
                piiList.Items.Add(it);
            }
            piiList.EndUpdate();
            Empty(piiList, I18n.T("개인정보가 든 문서를 찾지 못했습니다"), I18n.T("확인한 문서 ") + r.Scanned + I18n.T("개에서 신분·금융 번호나 연락처 목록이 나오지 않았습니다."));
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("확인한 문서 ")).Append(r.Scanned).Append(I18n.T("개 · 개인정보 파일 ")).Append(r.Files.Count).Append(I18n.T("개(신분·금융 번호 ")).Append(sensitive).Append(I18n.T("개)"));
            if (outside > 0) sb.Append(I18n.T(" · PC 밖으로 나가는 폴더에 ")).Append(outside).Append(I18n.T("개"));
            sb.Append(" · ").Append(r.Seconds.ToString("0.0")).Append(I18n.T("초"));
            // 끝까지 확인하지 못한 문서는 한 숫자로 먼저 말하고, 까닭별 개수를 괄호에 적습니다(문서 목록은 [다 확인하지 못한 문서]).
            if (r.IncompleteCount > 0)
                sb.Append(string.Format(I18n.T(" · 끝까지 확인하지 못한 문서 {0}개(일부만 읽음 {1}, 읽지 못함 {2}, 너무 큼 {3}, 클라우드에만 있음 {4})"), r.IncompleteCount, r.Partial, r.Unreadable, r.TooBig, r.CloudOnly));
            piiIncomplete.Text = I18n.T("다 확인하지 못한 문서") + (r.IncompleteCount > 0 ? " (" + r.IncompleteCount + ")" : "");
            piiIncomplete.Visible = !piiMoveView && r.IncompleteCount > 0;
            if (r.Confirmed > 0) sb.Append(I18n.T(" · '개인정보 아님'으로 확인해 둔 ")).Append(r.Confirmed).Append(I18n.T("개는 뺌"));
            if (r.Cancelled) sb.Append(I18n.T(" · 중간에 중지함"));
            piiScanSummary = sb.ToString();
            if (piiMoveView) SetPiiView(false); else piiSummary.Text = piiScanSummary;
        }

        /// <summary>끝까지 확인하지 못한 문서를 까닭별로 보여 줍니다(경로와 까닭만, 내용은 없음).</summary>
        void ShowPiiIncomplete()
        {
            if (lastPii == null || lastPii.IncompleteCount == 0) { Info(I18n.T("끝까지 확인하지 못한 문서가 없습니다.")); return; }
            using (Form f = BuildPiiIncomplete(lastPii)) f.ShowDialog(this);
        }

        /// <summary>다 확인하지 못한 문서 목록 창. 다시 읽을 만한 문서가 있으면 아래에 [다시 읽어 보기]가 붙습니다.</summary>
        Form BuildPiiIncomplete(PiiScanResult r)
        {
            List<string> retry = PiiScanner.RetryList(r);
            string text = IncompleteText(r);
            if (retry.Count == 0) return BuildText(I18n.T("다 확인하지 못한 문서"), text);
            text += "\r\n" + I18n.T("다른 프로그램에서 열어 둔 문서는 그 프로그램을 닫은 뒤 아래 [다시 읽어 보기]를 누르세요. 읽지 못했거나 일부만 읽은 문서만 다시 검사합니다(암호가 걸린 문서는 다시 읽어도 같습니다).") + "\r\n";
            return BuildText(I18n.T("다 확인하지 못한 문서"), text, string.Format(I18n.T("다시 읽어 보기 ({0})"), retry.Count), delegate { RetryPiiIncomplete(retry); });
        }

        /// <summary>다 확인하지 못한 문서만 다시 읽어 지난 결과에 합칩니다(전체를 다시 검사하지 않아도 되게).</summary>
        void RetryPiiIncomplete(List<string> files)
        {
            if (busy) { Info(I18n.T("다른 점검이 진행 중입니다. 끝난 뒤에 다시 시도하세요.")); return; }
            if (lastPii == null || files == null || files.Count == 0) return;
            busy = true;
            piiCancel = false;
            piiRun.Enabled = false;
            piiStop.Enabled = true;
            string what = I18n.T("다 확인하지 못한 문서 다시 읽기");
            status.Text = what + "…";
            PiiScanResult before = lastPii;
            int hadIncomplete = before.IncompleteCount;
            BackgroundWorker w = new BackgroundWorker();
            w.DoWork += delegate(object s, DoWorkEventArgs e)
            {
                PiiScanResult again = PiiScanner.Recheck(files, delegate { return piiCancel; }, null);
                PiiScanner.DropConfirmed(again);
                e.Result = again;
            };
            w.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
            {
                busy = false;
                if (IsDisposed) return;
                piiRun.Enabled = true;
                piiStop.Enabled = false;
                if (e.Error != null) { status.Text = what + I18n.T(" 실패: ") + e.Error.Message; return; }
                PiiScanResult again = (PiiScanResult)e.Result;
                if (again.Cancelled) { status.Text = what + I18n.T(" 중지됨 (") + DateTime.Now.ToString("HH:mm:ss") + ")"; return; }
                PiiScanner.MergeRetry(before, again, files);
                UsageLog.Add(UsageLog.PiiRetry, "-", "before=" + hadIncomplete + ";after=" + before.IncompleteCount + ";new=" + again.Files.Count);
                if (piiTracker != null && again.Files.Count > 0) piiTracker.Inventory(new string[0], PiiScanner.Known(again), null);
                lastPii = before;
                Guard.ReleaseMemoryNow();
                ShowPii(lastPii);
                status.Text = string.Format(I18n.T("다시 읽기 완료 — 다 확인하지 못한 문서 {0}개 → {1}개 · 새로 찾은 개인정보 파일 {2}개"), hadIncomplete, lastPii.IncompleteCount, again.Files.Count);
            };
            w.RunWorkerAsync();
        }

        internal static string IncompleteText(PiiScanResult r)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(string.Format(I18n.T("확인한 문서 {0}개 가운데 {1}개는 끝까지 확인하지 못했습니다. 아래 문서에는 이 검사가 보지 못한 부분이 있습니다."), r.Scanned + r.Unreadable + r.TooBig + r.CloudOnly, r.IncompleteCount)).Append("\r\n");
            string[] kinds = { PiiIncomplete.Unreadable, PiiIncomplete.Partial, PiiIncomplete.TooBig, PiiIncomplete.Cloud };
            string[] titles = {
                I18n.T("읽지 못함 — 문서 안을 확인하지 못했습니다(암호, 손상, 그림만 든 문서, 다른 프로그램이 열어 둠, 권한 없음)."),
                I18n.T("일부만 읽음 — 읽은 부분만 확인했습니다(암호가 걸린 압축 항목, 너무 긴 글의 뒷부분 등은 확인하지 못함)."),
                I18n.T("너무 큼 — 50MB를 넘는 문서는 읽지 않습니다."),
                I18n.T("클라우드에만 있음 — 내려받지 않은 파일은 읽지 않습니다(읽으면 내려받게 되므로).") };
            int[] counts = { r.Unreadable, r.Partial, r.TooBig, r.CloudOnly };
            for (int k = 0; k < kinds.Length; k++)
            {
                if (counts[k] == 0) continue;
                sb.Append("\r\n").Append(string.Format(I18n.T("[{0}개] {1}"), counts[k], titles[k])).Append("\r\n");
                int shown = 0;
                foreach (PiiIncomplete i in r.Incomplete)
                {
                    if (i.Kind != kinds[k]) continue;
                    if (shown++ >= 200) continue;
                    sb.Append("  · ").Append(i.Path);
                    if (!string.IsNullOrEmpty(i.Note)) sb.Append("  — ").Append(I18n.Show(i.Note));
                    sb.Append("\r\n");
                }
                if (shown > 200) sb.Append(I18n.T("  … 외 ")).Append(shown - 200).Append(I18n.T("개\r\n"));
                else if (shown < counts[k]) sb.Append(string.Format(I18n.T("  (목록에는 {0}개만 담았습니다)"), shown)).Append("\r\n");
            }
            return sb.ToString();
        }

        void ShowPiiDetail()
        {
            if (piiList.SelectedItems.Count == 0) return;
            PiiFile f = (PiiFile)piiList.SelectedItems[0].Tag;
            if (f == null) return;
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("파일: ")).Append(f.Path).Append("\r\n");
            sb.Append(I18n.T("크기: ")).Append(SizeText(f.Size)).Append(I18n.T(" · 수정한 날: ")).Append(f.Modified.ToString("yyyy-MM-dd HH:mm")).Append("\r\n");
            if (f.Place != null) sb.Append(I18n.T("있는 곳: ")).Append(Places.Label(f.Place)).Append(I18n.T(" — 이 폴더의 파일은 PC 밖으로 나갑니다(클라우드에 올라가거나, 드라이브와 함께 이동).")).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("찾은 개인정보")).Append("\r\n");
            for (int i = 0; i < PiiRules.KindCount; i++)
                if (f.Found.Counts[i] > 0) sb.Append("  · ").Append(PiiRules.Name((PiiKind)i)).Append(": ").Append(f.Found.Counts[i]).Append(I18n.T("개")).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("가린 예 (원래 값은 보여 주지도 저장하지도 않습니다)")).Append("\r\n");
            foreach (PiiHit h in f.Found.Samples) sb.Append("  · ").Append(PiiRules.Name(h.Kind)).Append("  ").Append(h.Masked).Append("  — ").Append(PiiRules.WhyText(h.Why)).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("번호 규칙에 맞으면 꾸며 낸 예시 번호나 프로그램 자료의 숫자도 잡힙니다. 열어 보고 개인정보가 아니면 목록에서 고른 뒤 [개인정보 아님으로 표시]를 누르세요. 다음 검사와 이동 알림에서 빠지고, '조치·복구' 화면에서 되돌릴 수 있습니다.")).Append("\r\n");
            if (f.Note != null) sb.Append("\r\n").Append(I18n.T("참고: ")).Append(f.Note).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("할 수 있는 일: 필요 없는 파일이면 지우고, 필요하면 암호를 걸거나 동기화되지 않는 폴더로 옮기세요. 이 프로그램은 파일을 바꾸지 않습니다."));
            ShowText(I18n.T("개인정보 파일 상세"), sb.ToString());
        }

        /// <summary>고른 파일을 '개인정보 아님'으로 표시합니다. 파일은 건드리지 않고, 내용의 지문만 기억합니다.</summary>
        void MarkNotPii()
        {
            if (piiMoveView) return;
            if (PiiOk.Shared == null) return;
            List<PiiFile> sel = new List<PiiFile>();
            foreach (ListViewItem it in piiList.SelectedItems) { PiiFile f = it.Tag as PiiFile; if (f != null) sel.Add(f); }
            if (sel.Count == 0) { Info(I18n.T("목록에서 파일을 고른 뒤에 눌러 주세요. Ctrl이나 Shift를 누른 채 누르면 여러 개를 고를 수 있습니다.")); return; }
            StringBuilder names = new StringBuilder();
            for (int i = 0; i < sel.Count && i < 10; i++) names.Append("  · ").Append(NameOf(sel[i].Path)).Append("\r\n");
            if (sel.Count > 10) names.Append(I18n.T("  … 외 ")).Append(sel.Count - 10).Append(I18n.T("개\r\n"));
            if (!Ask(I18n.T("아래 ") + sel.Count + I18n.T("개를 '개인정보 아님'으로 표시합니다.\r\n\r\n") + names
                + I18n.T("\r\n달라지는 것: 이 파일은 개인정보 검사 결과와 이동 알림에서 빠집니다. 파일은 바꾸지 않습니다.\r\n파일 내용이 바뀌면 다시 검사합니다. '조치·복구' 화면의 '허용'에서 되돌릴 수 있습니다.\r\n\r\n계속할까요?"))) return;
            int done = 0, failed = 0;
            Cursor = Cursors.WaitCursor;
            try
            {
                foreach (PiiFile f in sel)
                {
                    try
                    {
                        string sha = f.Sha ?? QuarantineStore.Sha256Of(f.Path);
                        PiiOk.Shared.Add(sha, NameOf(f.Path));
                        if (piiTracker != null) piiTracker.Forget(sha);
                        done++;
                        // 사용 기록: 잘못 잡았다고 본 파일의 확장자와 번호 종류(어느 규칙이 자주 틀리는지 보려는 것). 파일 이름과 번호는 적지 않습니다.
                        UsageLog.Add(UsageLog.NotPii, UsageExt(f.Path), "n=1;sensitive=" + (f.Found.Sensitive > 0 ? 1 : 0));
                        for (int k = 0; k < PiiRules.KindCount; k++)
                            if (f.Found.Counts[k] > 0) UsageLog.Add("not-pii-kind", UsageLog.Name(PiiRules.Name((PiiKind)k)) ?? UsageLog.Other, "count=" + Math.Min(999, f.Found.Counts[k]));
                    }
                    catch (IOException) { failed++; }
                    catch (UnauthorizedAccessException) { failed++; }
                }
                if (lastPii != null)
                {
                    // 같은 내용의 다른 사본도 함께 빠집니다.
                    PiiScanner.DropConfirmed(lastPii);
                    ShowPii(lastPii);
                }
            }
            finally { Cursor = Cursors.Default; }
            actionPrecheck = DateTime.MaxValue;
            RefreshActions();
            status.Text = I18n.T("'개인정보 아님'으로 표시 ") + done + I18n.T("개") + (failed > 0 ? I18n.T(" · 읽지 못해 표시하지 못함 ") + failed + I18n.T("개") : "") + " (" + DateTime.Now.ToString("HH:mm:ss") + ")";
        }

        void ShowPiiKinds()
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(I18n.T("찾는 번호와 확인 방법")).Append("\r\n");
            for (int i = 0; i < PiiRules.KindCount; i++)
                sb.Append("  · ").Append(PiiRules.Name((PiiKind)i)).Append(" — ").Append(PiiRules.Rule((PiiKind)i)).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("신분·금융 번호가 하나라도 있으면 '주의'로, 연락처·사업자 번호만 20개 이상이면 '참고'(목록)로 보여 줍니다.")).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("읽는 파일 형식")).Append("\r\n  ").Append(DocText.SupportedList()).Append("\r\n");
            sb.Append("\r\n").Append(I18n.T("못 읽는 것")).Append("\r\n");
            sb.Append(I18n.T("  · 그림·스캔 문서 속 글자(글자 인식 기능 없음)\r\n  · 암호가 걸린 문서와 압축 파일\r\n  · 7z·rar·egg·alz 압축, 압축 파일 안의 압축 파일\r\n  · 옛 형식(doc·xls·ppt)은 글자 조각만 읽어 숫자 칸을 놓칠 수 있음\r\n  · 50MB를 넘는 파일, 클라우드에만 있고 내려받지 않은 파일"));
            ShowText(I18n.T("개인정보 검사가 하는 일"), sb.ToString());
        }
    }
}
