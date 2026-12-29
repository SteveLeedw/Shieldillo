// 문서 파일에서 글자를 꺼냅니다(개인정보 검출용). 파일을 열어 읽기만 하고, 다른 프로그램을 부르지 않습니다.
//   글자 파일: UTF-8/UTF-16(BOM), UTF-8, 그 밖에는 한글 Windows 코드(CP949)
//   docx·xlsx·pptx·hwpx·odt 등: ZIP 안의 XML
//   hwp(한글 5.0): 복합 파일 안의 본문(압축 풀기) — 암호가 걸린 문서는 못 읽음
//   pdf: 압축된 내용 줄기의 글자 + 글꼴 대응표(ToUnicode). 그림으로 된 PDF·암호 PDF는 못 읽음
//   doc·xls·ppt(옛 형식): 파일 안의 글자 조각만 훑음(부분 지원)
//   zip: 한 단계만 풀어 안의 문서를 같은 방법으로 읽음
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace SecurityCheck.Core
{
    public class DocTextResult
    {
        public string Text = "";
        /// <summary>완전히 읽지 못한 까닭(없으면 null). 예: 암호 문서, 부분 지원 형식.</summary>
        public string Note;
        public bool Partial;
        /// <summary>읽은 글이 하나도 없음(암호 문서, 손상된 문서, 글자가 없는 문서). Partial과 함께 켜집니다.</summary>
        public bool Unread;
        /// <summary>같은 글을 여러 방법으로 풀어 담았으므로, 같은 번호는 한 번만 세어야 함(PDF).</summary>
        public bool Distinct;
    }

    public static class DocText
    {
        public const long MaxFileBytes = 50L * 1024 * 1024;
        const int MaxEntryBytes = 32 * 1024 * 1024;
        const int MaxTextChars = PiiRules.MaxTextChars;

        static readonly string[] TextExts = { ".txt", ".csv", ".tsv", ".log", ".json", ".xml", ".html", ".htm", ".md", ".rtf", ".eml", ".vcf", ".ini", ".sql", ".yaml", ".yml" };
        static readonly string[] ZipXmlExts = { ".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".pptx", ".pptm", ".ppsx", ".hwpx", ".odt", ".ods", ".odp" };
        static readonly string[] OldOfficeExts = { ".doc", ".xls", ".ppt" };

        /// <summary>검사하는 확장자인가.</summary>
        public static bool Supported(string ext)
        {
            ext = (ext ?? "").ToLowerInvariant();
            return Array.IndexOf(TextExts, ext) >= 0 || Array.IndexOf(ZipXmlExts, ext) >= 0 || Array.IndexOf(OldOfficeExts, ext) >= 0
                || ext == ".hwp" || ext == ".pdf" || ext == ".zip";
        }

        public static string SupportedList()
        {
            return "txt csv log json xml html md rtf eml vcf · docx xlsx pptx hwpx odt ods odp · hwp · pdf · doc xls ppt · zip";
        }

        public static DocTextResult FromFile(string path)
        {
            byte[] bytes;
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (fs.Length > MaxFileBytes) { DocTextResult big = new DocTextResult(); big.Note = I18n.T("파일이 너무 큼(50MB 초과)"); big.Partial = true; return big; }
                bytes = new byte[fs.Length];
                int off = 0;
                while (off < bytes.Length) { int n = fs.Read(bytes, off, bytes.Length - off); if (n <= 0) break; off += n; }
            }
            return FromBytes(Path.GetExtension(path), bytes, 0);
        }

        public static DocTextResult FromBytes(string ext, byte[] bytes, int depth)
        {
            DocTextResult r = new DocTextResult();
            ext = (ext ?? "").ToLowerInvariant();
            try
            {
                bool zip = bytes.Length > 4 && bytes[0] == 'P' && bytes[1] == 'K';
                bool cfb = bytes.Length > 8 && bytes[0] == 0xD0 && bytes[1] == 0xCF && bytes[2] == 0x11 && bytes[3] == 0xE0;
                if (Array.IndexOf(ZipXmlExts, ext) >= 0 && zip)
                {
                    int pictures;
                    r.Text = ZipXml(bytes, out pictures);
                    PicturesOnly(r, pictures);
                }
                else if (ext == ".zip" && zip)
                {
                    if (depth >= 1) { r.Note = I18n.T("압축 파일 안의 압축 파일은 풀지 않음"); r.Partial = true; }
                    else Archive(bytes, r);
                }
                else if (ext == ".hwp" && cfb) Hwp5(bytes, r);
                else if (ext == ".pdf") Pdf(bytes, r);
                else if (cfb || Array.IndexOf(OldOfficeExts, ext) >= 0)
                {
                    r.Text = Runs(bytes);
                    r.Note = I18n.T("옛 형식 문서라 글자 조각만 읽음");
                    r.Partial = true;
                }
                else r.Text = Plain(bytes);
            }
            catch (Exception e)
            {
                // 손상됐거나 형식이 다른 문서: 검사를 멈추지 않고 이 문서만 '읽지 못함'으로 남깁니다.
                r.Note = (e is InvalidDataException || e is ArgumentException || e is FormatException || e is IndexOutOfRangeException || e is EndOfStreamException || e is OverflowException)
                    ? I18n.T("손상됐거나 형식이 맞지 않는 문서")
                    : I18n.T("읽지 못함: ") + e.GetType().Name;
                r.Partial = true;
            }
            if (r.Partial && (r.Text == null || r.Text.Trim().Length == 0)) r.Unread = true;
            if (r.Text.Length > MaxTextChars) { r.Text = r.Text.Substring(0, MaxTextChars); r.Partial = true; if (r.Note == null) r.Note = I18n.T("글이 너무 길어 앞부분만 검사"); }
            return r;
        }

        // ---------- 글자 파일 ----------

        public static string Plain(byte[] b)
        {
            if (b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) return Encoding.UTF8.GetString(b, 3, b.Length - 3);
            if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE) return Encoding.Unicode.GetString(b, 2, b.Length - 2);
            if (b.Length >= 2 && b[0] == 0xFE && b[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(b, 2, b.Length - 2);
            int zeros = 0, look = Math.Min(b.Length, 4096);
            for (int i = 0; i < look; i++) if (b[i] == 0) zeros++;
            if (zeros > look / 8 && look > 16) return Runs(b);          // BOM 없는 UTF-16이나 이진 파일
            try { return new UTF8Encoding(false, true).GetString(b); }
            catch (ArgumentException) { }
            try { return Encoding.GetEncoding(949).GetString(b); }
            catch (Exception) { return Encoding.GetEncoding(28591).GetString(b); }
        }

        /// <summary>이진 파일에서 글자 조각을 훑습니다: ASCII 4자 이상, UTF-16LE(영문·숫자·한글) 4자 이상.</summary>
        public static string Runs(byte[] b)
        {
            StringBuilder sb = new StringBuilder();
            int start = -1;
            for (int i = 0; i <= b.Length; i++)
            {
                bool ok = i < b.Length && ((b[i] >= 0x20 && b[i] < 0x7F) || b[i] == 9);
                if (ok) { if (start < 0) start = i; }
                else
                {
                    if (start >= 0 && i - start >= 4) { sb.Append(Encoding.ASCII.GetString(b, start, i - start)).Append('\n'); }
                    start = -1;
                }
                if (sb.Length > MaxTextChars) return sb.ToString();
            }
            for (int phase = 0; phase < 2; phase++)
            {
                StringBuilder run = new StringBuilder();
                for (int i = phase; i + 1 < b.Length; i += 2)
                {
                    int u = b[i] | (b[i + 1] << 8);
                    bool ok = (u >= 0x20 && u < 0x7F) || (u >= 0xAC00 && u <= 0xD7A3) || (u >= 0x3131 && u <= 0x318E);
                    if (ok) run.Append((char)u);
                    else
                    {
                        if (run.Length >= 4) sb.Append(run).Append('\n');
                        run.Length = 0;
                    }
                    if (sb.Length > MaxTextChars) return sb.ToString();
                }
                if (run.Length >= 4) sb.Append(run).Append('\n');
            }
            return sb.ToString();
        }

        // ---------- ZIP 안의 XML(docx, xlsx, pptx, hwpx, odt …) ----------

        static readonly string[] ParagraphEnds = { "</w:p>", "</a:p>", "</hp:p>", "</text:p>", "</text:h>", "</row>", "</c>", "</si>", "</table:table-cell>", "<w:br/>", "<w:tab/>", "</hp:tc>" };

        static readonly string[] PictureExts = { ".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff", ".emf", ".wmf" };

        /// <summary>
        /// 글자는 거의 없는데 그림이 든 문서(신분증·통장 사본을 붙여 넣은 문서, 스캔본)는 "다 읽음"으로 치지 않습니다.
        /// 그림 속 글자는 이 검사가 읽지 못하므로, 그렇다고 알려야 '개인정보 없음'으로 잘못 넘어가지 않습니다.
        /// </summary>
        static void PicturesOnly(DocTextResult r, int pictures)
        {
            if (pictures <= 0 || r.Partial) return;
            int letters = 0;
            foreach (char c in r.Text) { if (char.IsLetterOrDigit(c) && ++letters >= 20) return; }
            r.Note = I18n.T("글자는 거의 없고 그림만 든 문서(스캔본·사진)라 그림 속 글자는 읽지 못함");
            r.Partial = true;
        }

        static string ZipXml(byte[] bytes, out int pictures)
        {
            pictures = 0;
            StringBuilder sb = new StringBuilder();
            using (ZipArchive z = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read))
            {
                foreach (ZipArchiveEntry e in z.Entries)
                {
                    string name = e.FullName.ToLowerInvariant();
                    if (e.Length > 2048 && Array.IndexOf(PictureExts, Path.GetExtension(name)) >= 0 && (name.Contains("media/") || name.Contains("bindata/") || name.Contains("pictures/"))) pictures++;
                    if (!name.EndsWith(".xml") || e.Length > MaxEntryBytes) continue;
                    if (name.Contains("theme") || name.Contains("styles") || name.Contains("_rels") || name.StartsWith("docprops") || name.Contains("settings")
                        || name.Contains("fonttable") || name == "[content_types].xml" || name.StartsWith("meta-inf") || name == "meta.xml" || name.Contains("header.xml") && name.StartsWith("contents")) continue;
                    sb.Append(XmlText(Encoding.UTF8.GetString(ReadEntry(e)))).Append('\n');
                    if (sb.Length > MaxTextChars) break;
                }
            }
            return sb.ToString();
        }

        static byte[] ReadEntry(ZipArchiveEntry e)
        {
            using (Stream s = e.Open())
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = s.Read(buf, 0, buf.Length)) > 0)
                {
                    ms.Write(buf, 0, n);
                    if (ms.Length > MaxEntryBytes) break;      // 압축 폭탄 방지
                }
                return ms.ToArray();
            }
        }

        /// <summary>XML에서 글자만 남깁니다. 한 문단 안에서 나뉜 조각은 붙이고, 문단·칸이 끝나면 줄을 바꿉니다.</summary>
        public static string XmlText(string xml)
        {
            foreach (string end in ParagraphEnds) xml = xml.Replace(end, "\n");
            StringBuilder sb = new StringBuilder(xml.Length / 2);
            bool tag = false;
            foreach (char c in xml)
            {
                if (c == '<') tag = true;
                else if (c == '>') tag = false;
                else if (!tag) sb.Append(c);
            }
            return sb.ToString().Replace("&amp;", "&").Replace("&lt;", "<").Replace("&gt;", ">").Replace("&quot;", "\"").Replace("&apos;", "'");
        }

        static void Archive(byte[] bytes, DocTextResult r)
        {
            StringBuilder sb = new StringBuilder();
            int skipped = 0;
            using (ZipArchive z = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read))
            {
                foreach (ZipArchiveEntry e in z.Entries)
                {
                    if (e.Length == 0 || e.FullName.EndsWith("/")) continue;
                    string ext = Path.GetExtension(e.FullName);
                    if (!Supported(ext) || e.Length > MaxEntryBytes) { skipped++; continue; }
                    byte[] data;
                    try { data = ReadEntry(e); }
                    catch (InvalidDataException) { skipped++; r.Note = I18n.T("암호가 걸렸거나 지원하지 않는 방식의 압축 항목은 읽지 못함"); r.Partial = true; continue; }
                    DocTextResult inner = FromBytes(ext, data, 1);
                    sb.Append(inner.Text).Append('\n');
                    if (inner.Distinct) r.Distinct = true;
                    if (inner.Partial)
                    {
                        r.Partial = true;
                        // 까닭도 함께 올립니다(없으면 목록에 '일부만 읽음'만 나오고 왜인지 알 수 없습니다).
                        if (r.Note == null && inner.Note != null)
                            r.Note = ext.Equals(".zip", StringComparison.OrdinalIgnoreCase) ? inner.Note : string.Format(I18n.T("압축 파일 안의 문서: {0}"), inner.Note);
                    }
                    if (sb.Length > MaxTextChars) break;
                }
            }
            r.Text = sb.ToString();
        }

        // ---------- 한글 5.0(hwp) ----------

        static void Hwp5(byte[] bytes, DocTextResult r)
        {
            CompoundFile cf = new CompoundFile(bytes);
            byte[] header = cf.Stream("FileHeader");
            bool compressed = true;
            if (header != null && header.Length >= 40)
            {
                compressed = (header[36] & 1) != 0;
                if ((header[36] & 2) != 0) { r.Note = I18n.T("암호가 걸린 한글 문서라 읽지 못함"); r.Partial = true; return; }
            }
            StringBuilder sb = new StringBuilder();
            int sections = 0;
            foreach (string name in cf.Names("BodyText/"))
            {
                byte[] raw = cf.Stream(name);
                if (raw == null) continue;
                byte[] data = compressed ? Inflate(raw, 0, raw.Length, false) : raw;
                if (data == null) continue;
                HwpRecords(data, sb);
                sections++;
                if (sb.Length > MaxTextChars) break;
            }
            if (sections == 0)
            {
                byte[] prv = cf.Stream("PrvText");
                if (prv != null) sb.Append(Encoding.Unicode.GetString(prv));
                r.Note = I18n.T("한글 문서의 본문을 찾지 못해 미리보기 글만 읽음");
                r.Partial = true;
            }
            r.Text = sb.ToString();
            if (sections > 0)
            {
                int pictures = 0;
                foreach (string name in cf.Names("BinData/")) pictures++;
                PicturesOnly(r, pictures);
            }
        }

        /// <summary>한글 본문 레코드에서 문단 글자(태그 67)를 꺼냅니다.</summary>
        public static void HwpRecords(byte[] d, StringBuilder sb)
        {
            int p = 0;
            while (p + 4 <= d.Length)
            {
                uint h = BitConverter.ToUInt32(d, p);
                p += 4;
                int tag = (int)(h & 0x3FF);
                long size = h >> 20;
                if (size == 0xFFF)
                {
                    if (p + 4 > d.Length) break;
                    size = BitConverter.ToUInt32(d, p);
                    p += 4;
                }
                if (size < 0 || p + size > d.Length) break;
                if (tag == 67)
                {
                    int end = p + (int)size;
                    for (int i = p; i + 1 < end; i += 2)
                    {
                        int c = d[i] | (d[i + 1] << 8);
                        if (c >= 32) sb.Append((char)c);
                        else if (c == 0 || c == 10 || c == 13 || c >= 24) sb.Append(c == 10 || c == 13 ? '\n' : ' ');
                        else { sb.Append(' '); i += 14; }        // 표·그림·탭 같은 제어 문자는 8글자 자리를 차지함
                    }
                    sb.Append('\n');
                }
                p += (int)size;
            }
        }

        /// <summary>압축 풀기. zlib=true면 앞의 2바이트 머리를 건너뜁니다. 실패하면 null.</summary>
        public static byte[] Inflate(byte[] b, int offset, int count, bool zlib)
        {
            try
            {
                if (zlib) { if (count < 3) return null; offset += 2; count -= 2; }
                using (DeflateStream ds = new DeflateStream(new MemoryStream(b, offset, count), CompressionMode.Decompress))
                using (MemoryStream ms = new MemoryStream())
                {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = ds.Read(buf, 0, buf.Length)) > 0)
                    {
                        ms.Write(buf, 0, n);
                        if (ms.Length > MaxEntryBytes) break;
                    }
                    return ms.ToArray();
                }
            }
            catch (InvalidDataException) { return null; }
            catch (IOException) { return null; }
        }

        // ---------- PDF ----------

        static void Pdf(byte[] b, DocTextResult r)
        {
            if (IndexOf(b, Ascii("/Encrypt"), 0) >= 0) { r.Note = I18n.T("암호가 걸린 PDF라 읽지 못함"); r.Partial = true; return; }
            List<byte[]> contents = new List<byte[]>();
            List<Dictionary<int, string>> maps = new List<Dictionary<int, string>>();
            byte[] kwStream = Ascii("stream"), kwEnd = Ascii("endstream");
            int pos = 0, total = 0;
            while (true)
            {
                int s = IndexOf(b, kwStream, pos);
                if (s < 0) break;
                int start = s + 6;
                if (start < b.Length && b[start] == '\r') start++;
                if (start < b.Length && b[start] == '\n') start++;
                int e = IndexOf(b, kwEnd, start);
                if (e < 0) break;
                pos = e + 9;
                byte[] data = Inflate(b, start, e - start, true);
                if (data == null || data.Length == 0)
                {
                    // 글자로 한 번 더 감싼 줄기(ASCII85)면 풀고 나서 압축을 풉니다.
                    byte[] a85 = Ascii85(b, start, e - start);
                    if (a85 != null) data = Inflate(a85, 0, a85.Length, true);
                }
                if (data == null || data.Length == 0)
                {
                    // 압축하지 않은 내용 줄기일 수 있음(그림 같은 이진 줄기는 건너뜀)
                    int len = e - start;
                    if (len <= 0 || len > 4 * 1024 * 1024) continue;
                    data = new byte[len];
                    Buffer.BlockCopy(b, start, data, 0, len);
                    if (IndexOf(data, Ascii("BT"), 0) < 0 && IndexOf(data, Ascii("beginbf"), 0) < 0) continue;
                }
                if (IndexOf(data, Ascii("beginbfchar"), 0) >= 0 || IndexOf(data, Ascii("beginbfrange"), 0) >= 0)
                {
                    if (maps.Count < 24) maps.Add(PdfCMap(Encoding.GetEncoding(28591).GetString(data)));
                }
                else if (IndexOf(data, Ascii("BT"), 0) >= 0 || IndexOf(data, Ascii("Tj"), 0) >= 0 || IndexOf(data, Ascii("TJ"), 0) >= 0)
                {
                    total += data.Length;
                    if (total <= 48 * 1024 * 1024) contents.Add(data);
                }
            }
            StringBuilder sb = new StringBuilder();
            // 글꼴마다 대응표가 달라 어느 글자가 어느 표를 쓰는지 따라가지 않고, 표마다 한 번씩 풀어 모두 검사에 넘깁니다.
            // 같은 줄이 여러 번 풀려 나오면 한 번만 넘깁니다(같은 번호를 두 번 세지 않도록).
            HashSet<string> seen = new HashSet<string>();
            foreach (byte[] c in contents) AddLines(sb, seen, PdfContent(c, null));
            foreach (Dictionary<int, string> map in maps)
            {
                if (map.Count <= 1) continue;
                foreach (byte[] c in contents) AddLines(sb, seen, PdfContent(c, map));
                if (sb.Length > MaxTextChars) break;
            }
            r.Text = sb.ToString();
            r.Distinct = true;
            if (contents.Count == 0) { r.Note = I18n.T("글자가 없는 PDF(스캔한 그림 등)는 읽지 못함"); r.Partial = true; }
        }

        static void AddLines(StringBuilder sb, HashSet<string> seen, string text)
        {
            foreach (string line in text.Split('\n'))
            {
                string t = line.Trim();
                if (t.Length == 0 || !seen.Add(t)) continue;
                sb.Append(t).Append('\n');
            }
        }

        /// <summary>ToUnicode 대응표: 글자 코드 → 유니코드. 코드 길이(1 또는 2바이트)는 -1 키에 둡니다.</summary>
        public static Dictionary<int, string> PdfCMap(string s)
        {
            Dictionary<int, string> map = new Dictionary<int, string>();
            int codeBytes = 0, p = 0;
            while ((p = s.IndexOf("beginbfchar", p, StringComparison.Ordinal)) >= 0)
            {
                int end = s.IndexOf("endbfchar", p, StringComparison.Ordinal);
                if (end < 0) break;
                List<string> hex = HexTokens(s.Substring(p + 11, end - p - 11));
                for (int i = 0; i + 1 < hex.Count; i += 2)
                {
                    codeBytes = Math.Max(codeBytes, hex[i].Length / 2);
                    map[Convert.ToInt32(hex[i], 16)] = HexToText(hex[i + 1]);
                }
                p = end;
            }
            p = 0;
            while ((p = s.IndexOf("beginbfrange", p, StringComparison.Ordinal)) >= 0)
            {
                int end = s.IndexOf("endbfrange", p, StringComparison.Ordinal);
                if (end < 0) break;
                string body = s.Substring(p + 12, end - p - 12);
                foreach (string line in body.Split('\n'))
                {
                    List<string> hex = HexTokens(line);
                    if (hex.Count < 3 || hex[0].Length > 8) continue;
                    int lo = Convert.ToInt32(hex[0], 16), hi = Convert.ToInt32(hex[1], 16);
                    codeBytes = Math.Max(codeBytes, hex[0].Length / 2);
                    if (hi < lo || hi - lo > 65535) continue;
                    if (line.IndexOf('[') >= 0)
                    {
                        for (int i = 0; lo + i <= hi && 2 + i < hex.Count; i++) map[lo + i] = HexToText(hex[2 + i]);
                    }
                    else
                    {
                        string first = HexToText(hex[2]);
                        if (first.Length == 0) continue;
                        for (int i = 0; lo + i <= hi; i++)
                            map[lo + i] = first.Substring(0, first.Length - 1) + (char)(first[first.Length - 1] + i);
                    }
                }
                p = end;
            }
            map[-1] = (codeBytes <= 1 ? 1 : 2).ToString();
            return map;
        }

        static List<string> HexTokens(string s)
        {
            List<string> list = new List<string>();
            int p = 0;
            while ((p = s.IndexOf('<', p)) >= 0)
            {
                int e = s.IndexOf('>', p);
                if (e < 0) break;
                string h = s.Substring(p + 1, e - p - 1).Replace(" ", "").Replace("\r", "").Replace("\n", "");
                bool ok = h.Length > 0 && h.Length % 2 == 0 && h.Length <= 64;
                foreach (char c in h) if (!Uri.IsHexDigit(c)) ok = false;
                if (ok) list.Add(h);
                p = e + 1;
            }
            return list;
        }

        static string HexToText(string hex)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i + 3 < hex.Length; i += 4) sb.Append((char)Convert.ToInt32(hex.Substring(i, 4), 16));
            return sb.ToString();
        }

        /// <summary>내용 줄기에서 글자 그리기 명령의 글자를 꺼냅니다. map이 없으면 바이트를 그대로 글자로 봅니다.</summary>
        public static string PdfContent(byte[] d, Dictionary<int, string> map)
        {
            int codeBytes = map != null && map.ContainsKey(-1) && map[-1] == "2" ? 2 : 1;
            StringBuilder sb = new StringBuilder();
            List<byte> raw = new List<byte>();
            int i = 0;
            while (i < d.Length)
            {
                byte c = d[i];
                if (c == '(')
                {
                    raw.Clear();
                    int depth = 1;
                    i++;
                    while (i < d.Length && depth > 0)
                    {
                        byte x = d[i];
                        if (x == '\\' && i + 1 < d.Length)
                        {
                            byte n = d[i + 1];
                            if (n >= '0' && n <= '7')
                            {
                                int v = 0, k = 0;
                                while (k < 3 && i + 1 < d.Length && d[i + 1] >= '0' && d[i + 1] <= '7') { v = v * 8 + (d[i + 1] - '0'); i++; k++; }
                                raw.Add((byte)v);
                            }
                            else
                            {
                                raw.Add(n == 'n' ? (byte)10 : n == 'r' ? (byte)13 : n == 't' ? (byte)9 : n);
                                i++;
                            }
                        }
                        else if (x == '(') { depth++; raw.Add(x); }
                        else if (x == ')') { depth--; if (depth > 0) raw.Add(x); }
                        else raw.Add(x);
                        i++;
                    }
                    PdfDecode(raw, map, codeBytes, sb);
                }
                else if (c == '<' && i + 1 < d.Length && d[i + 1] != '<')
                {
                    raw.Clear();
                    i++;
                    int hi = -1;
                    while (i < d.Length && d[i] != '>')
                    {
                        int v = HexVal(d[i]);
                        if (v >= 0) { if (hi < 0) hi = v; else { raw.Add((byte)(hi * 16 + v)); hi = -1; } }
                        i++;
                    }
                    i++;
                    PdfDecode(raw, map, codeBytes, sb);
                }
                else if (c == 'T' && i + 1 < d.Length && (d[i + 1] == '*' || d[i + 1] == 'd' || d[i + 1] == 'D' || d[i + 1] == 'm'))
                {
                    sb.Append(d[i + 1] == '*' ? '\n' : ' ');
                    i += 2;
                }
                else if (c == 'E' && i + 1 < d.Length && d[i + 1] == 'T') { sb.Append('\n'); i += 2; }
                else if ((c == '\'' || c == '"')) { sb.Append('\n'); i++; }
                else i++;
                if (sb.Length > MaxTextChars) break;
            }
            return sb.ToString();
        }

        static void PdfDecode(List<byte> raw, Dictionary<int, string> map, int codeBytes, StringBuilder sb)
        {
            if (map == null)
            {
                bool wide = raw.Count >= 2 && raw.Count % 2 == 0;
                if (wide) for (int i = 0; i < raw.Count; i += 2) if (raw[i] != 0) { wide = false; break; }
                if (wide) { for (int i = 1; i < raw.Count; i += 2) sb.Append((char)raw[i]); }
                else foreach (byte x in raw) sb.Append(x >= 0x20 && x < 0x7F ? (char)x : ' ');
                return;
            }
            for (int i = 0; i + codeBytes <= raw.Count; i += codeBytes)
            {
                int code = codeBytes == 2 ? raw[i] * 256 + raw[i + 1] : raw[i];
                string t;
                sb.Append(map.TryGetValue(code, out t) ? t : " ");
            }
        }

        /// <summary>ASCII85로 적힌 줄기를 바이트로 되돌립니다. 그 형식이 아니면 null.</summary>
        public static byte[] Ascii85(byte[] b, int offset, int count)
        {
            if (count < 4 || count > 64 * 1024 * 1024) return null;
            using (MemoryStream ms = new MemoryStream(count))
            {
                uint acc = 0;
                int n = 0, end = offset + count;
                for (int i = offset; i < end; i++)
                {
                    byte c = b[i];
                    if (c == '~') break;
                    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
                    if (c == 'z' && n == 0) { ms.Write(new byte[4], 0, 4); continue; }
                    if (c < '!' || c > 'u') return null;
                    acc = unchecked(acc * 85 + (uint)(c - '!'));
                    if (++n == 5)
                    {
                        ms.WriteByte((byte)(acc >> 24)); ms.WriteByte((byte)(acc >> 16)); ms.WriteByte((byte)(acc >> 8)); ms.WriteByte((byte)acc);
                        acc = 0; n = 0;
                    }
                }
                if (n > 1)
                {
                    for (int k = n; k < 5; k++) acc = unchecked(acc * 85 + 84);
                    for (int k = 0; k < n - 1; k++) ms.WriteByte((byte)(acc >> (24 - 8 * k)));
                }
                return ms.Length == 0 ? null : ms.ToArray();
            }
        }

        static int HexVal(byte c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        static byte[] Ascii(string s) { return Encoding.ASCII.GetBytes(s); }

        static int IndexOf(byte[] hay, byte[] needle, int from)
        {
            int last = hay.Length - needle.Length;
            for (int i = from; i <= last; i++)
            {
                if (hay[i] != needle[0]) continue;
                int k = 1;
                while (k < needle.Length && hay[i + k] == needle[k]) k++;
                if (k == needle.Length) return i;
            }
            return -1;
        }
    }

    /// <summary>복합 파일(OLE, hwp·doc·xls가 쓰는 그릇)에서 줄기를 꺼내는 읽기 전용 해석기.</summary>
    public class CompoundFile
    {
        readonly byte[] b;
        readonly int sector, mini, miniCutoff;
        readonly List<int> fat = new List<int>();
        readonly List<int> miniFat = new List<int>();
        byte[] miniStream;

        class Entry { public string Path; public int Type, Start; public long Size; public int Left, Right, Child; public string Name; }
        readonly List<Entry> entries = new List<Entry>();

        public CompoundFile(byte[] bytes)
        {
            b = bytes;
            if (b.Length < 512 || b[0] != 0xD0 || b[1] != 0xCF) throw new InvalidDataException("not a compound file");
            sector = 1 << BitConverter.ToUInt16(b, 30);
            mini = 1 << BitConverter.ToUInt16(b, 32);
            if (sector != 512 && sector != 4096) throw new InvalidDataException("sector size");
            int dirStart = BitConverter.ToInt32(b, 48);
            miniCutoff = BitConverter.ToInt32(b, 56);
            int miniFatStart = BitConverter.ToInt32(b, 60), miniFatCount = BitConverter.ToInt32(b, 64);
            int difatStart = BitConverter.ToInt32(b, 68), difatCount = BitConverter.ToInt32(b, 72);

            List<int> fatSectors = new List<int>();
            for (int i = 0; i < 109; i++)
            {
                int s = BitConverter.ToInt32(b, 76 + i * 4);
                if (s >= 0) fatSectors.Add(s);
            }
            int guard = 0;
            for (int s = difatStart; s >= 0 && guard < difatCount + 8 && guard < 4096; guard++)
            {
                int off = Offset(s);
                if (off < 0) break;
                for (int i = 0; i < sector / 4 - 1; i++)
                {
                    int v = BitConverter.ToInt32(b, off + i * 4);
                    if (v >= 0) fatSectors.Add(v);
                }
                s = BitConverter.ToInt32(b, off + sector - 4);
            }
            foreach (int s in fatSectors)
            {
                int off = Offset(s);
                if (off < 0) continue;
                for (int i = 0; i < sector / 4; i++) fat.Add(BitConverter.ToInt32(b, off + i * 4));
            }
            byte[] mf = Chain(miniFatStart, (long)miniFatCount * sector);
            for (int i = 0; i + 3 < mf.Length; i += 4) miniFat.Add(BitConverter.ToInt32(mf, i));

            byte[] dir = Chain(dirStart, -1);
            for (int i = 0; i + 128 <= dir.Length; i += 128)
            {
                Entry e = new Entry();
                int nameLen = BitConverter.ToUInt16(dir, i + 64);
                e.Name = nameLen >= 2 && nameLen <= 64 ? Encoding.Unicode.GetString(dir, i, nameLen - 2) : "";
                e.Type = dir[i + 66];
                e.Left = BitConverter.ToInt32(dir, i + 68);
                e.Right = BitConverter.ToInt32(dir, i + 72);
                e.Child = BitConverter.ToInt32(dir, i + 76);
                e.Start = BitConverter.ToInt32(dir, i + 116);
                e.Size = sector == 512 ? BitConverter.ToUInt32(dir, i + 120) : BitConverter.ToInt64(dir, i + 120);
                entries.Add(e);
            }
            if (entries.Count > 0)
            {
                entries[0].Path = "";
                miniStream = Chain(entries[0].Start, entries[0].Size);
                Walk(entries[0].Child, "", 0);
            }
        }

        void Walk(int id, string prefix, int depth)
        {
            if (id < 0 || id >= entries.Count || depth > 64) return;
            Entry e = entries[id];
            if (e.Path != null) return;                 // 고리 방지
            e.Path = prefix + e.Name;
            Walk(e.Left, prefix, depth + 1);
            Walk(e.Right, prefix, depth + 1);
            if (e.Type == 1) Walk(e.Child, e.Path + "/", depth + 1);
        }

        int Offset(int s)
        {
            long off = (long)(s + 1) * sector;
            return s < 0 || off + sector > b.Length ? -1 : (int)off;
        }

        byte[] Chain(int start, long size)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                int s = start, guard = 0;
                while (s >= 0 && s < fat.Count && guard++ < fat.Count + 1)
                {
                    int off = Offset(s);
                    if (off < 0) break;
                    ms.Write(b, off, sector);
                    if (size >= 0 && ms.Length >= size) break;
                    s = fat[s];
                }
                byte[] all = ms.ToArray();
                if (size >= 0 && all.Length > size) Array.Resize(ref all, (int)size);
                return all;
            }
        }

        /// <summary>이름이 prefix로 시작하는 줄기의 전체 경로(예: "BodyText/Section0"). 번호 순.</summary>
        public List<string> Names(string prefix)
        {
            List<string> list = new List<string>();
            foreach (Entry e in entries)
                if (e.Type == 2 && e.Path != null && e.Path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) list.Add(e.Path);
            list.Sort(delegate(string x, string y) { return x.Length != y.Length ? x.Length.CompareTo(y.Length) : string.CompareOrdinal(x, y); });
            return list;
        }

        public byte[] Stream(string path)
        {
            foreach (Entry e in entries)
            {
                if (e.Type != 2 || e.Path == null || !string.Equals(e.Path, path, StringComparison.OrdinalIgnoreCase)) continue;
                if (e.Size > 64L * 1024 * 1024) return null;
                if (e.Size >= miniCutoff) return Chain(e.Start, e.Size);
                using (MemoryStream ms = new MemoryStream())
                {
                    int s = e.Start, guard = 0;
                    while (s >= 0 && s < miniFat.Count && guard++ < miniFat.Count + 1)
                    {
                        long off = (long)s * mini;
                        if (off + mini > miniStream.Length) break;
                        ms.Write(miniStream, (int)off, mini);
                        if (ms.Length >= e.Size) break;
                        s = miniFat[s];
                    }
                    byte[] all = ms.ToArray();
                    if (all.Length > e.Size) Array.Resize(ref all, (int)e.Size);
                    return all;
                }
            }
            return null;
        }
    }
}
