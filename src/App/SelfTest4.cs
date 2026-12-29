// 자가 진단(0.10.0): 개인정보 검출 규칙, 문서 글자 추출.
// 여기 나오는 번호는 모두 꾸며 낸 값입니다(검증 숫자만 규칙에 맞춤).
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using SecurityCheck.Core;
using SecurityCheck.Engine;

namespace SecurityCheck.App
{
    public partial class SelfTest
    {
        static string FakeRrn(string ymd, int g, string serial)
        {
            string d = ymd + g + serial;
            int[] w = { 2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5 };
            int sum = 0;
            for (int i = 0; i < 12; i++) sum += (d[i] - '0') * w[i];
            int c = (11 - sum % 11) % 10;
            if (g >= 5) c = (c + 2) % 10;
            return ymd + "-" + g + serial + c;
        }

        static string FakeCard(string first15)
        {
            int sum = 0;
            for (int i = 0; i < 15; i++)
            {
                int v = first15[14 - i] - '0';
                if (i % 2 == 0) { v *= 2; if (v > 9) v -= 9; }
                sum += v;
            }
            return first15 + ((10 - sum % 10) % 10);
        }

        void TestPiiRules()
        {
            string rrn = FakeRrn("900101", 1, "23456"), frn = FakeRrn("880707", 5, "11223"), card = FakeCard("453201511283036");
            string cardFmt = card.Substring(0, 4) + "-" + card.Substring(4, 4) + "-" + card.Substring(8, 4) + "-" + card.Substring(12);

            PiiSummary s = PiiRules.Scan("홍길동 " + rrn + " / 외국인 " + frn + " / 카드 " + cardFmt + " / 010-2345-6789 / hong@example.com");
            Check("개인정보: 주민·외국인·카드·휴대폰·이메일을 각각 하나씩 찾음", s.Count(PiiKind.Rrn) == 1 && s.Count(PiiKind.Foreigner) == 1 && s.Count(PiiKind.Card) == 1 && s.Count(PiiKind.Mobile) == 1 && s.Count(PiiKind.Email) == 1 && s.Total == 5, s.Describe());
            Check("개인정보: 신분·금융 번호가 있으면 알릴 파일", s.Notable && s.Sensitive == 3, "민감 " + s.Sensitive);
            string shown = s.SampleText(10);
            Check("개인정보: 화면에는 가린 값만 나감", !shown.Contains(rrn.Substring(8)) && !shown.Contains(card.Substring(4, 8)) && shown.Contains("900101-1******") && shown.Contains("4532-****-****-" + card.Substring(12)), shown);

            string bad = rrn.Substring(0, 13) + ((rrn[13] - '0' + 1) % 10);
            Check("개인정보: 검증 숫자가 틀린 주민번호는 세지 않음", PiiRules.Scan("번호 " + bad).Total == 0, bad);
            Check("개인정보: 없는 날짜(13월, 2월 30일)는 세지 않음", PiiRules.Scan("901301-1234567 900230-1234567").Total == 0, null);
            Check("개인정보: 이음표 없이 붙여 쓴 주민번호도 찾음", PiiRules.Scan("값 " + rrn.Replace("-", "")).Count(PiiKind.Rrn) == 1, null);
            Check("개인정보: 13자리 바코드·주문번호는 세지 않음", PiiRules.Scan("바코드 8801234567893 주문 2024011500123").Total == 0, PiiRules.Scan("바코드 8801234567893 주문 2024011500123").Describe());

            Check("개인정보: SSN 모양은 발급 규칙으로 거름", PiiRules.ValidSsn("536-22-8471") && !PiiRules.ValidSsn("000-22-8471") && !PiiRules.ValidSsn("666-22-8471") && !PiiRules.ValidSsn("912-22-8471") && !PiiRules.ValidSsn("536-00-8471") && !PiiRules.ValidSsn("536-22-0000") && !PiiRules.ValidSsn("123-45-6789"), null);
            Check("개인정보: 이음표 있는 SSN을 찾음", PiiRules.Scan("Employee 536-22-8471").Count(PiiKind.Ssn) == 1, null);
            Check("개인정보: 붙여 쓴 9자리는 'SSN' 낱말이 곁에 있을 때만", PiiRules.Scan("SSN: 536228471").Count(PiiKind.Ssn) == 1 && PiiRules.Scan("order 536228471").Total == 0, null);
            Check("개인정보: 라우팅 번호는 검증 숫자와 낱말을 함께 확인", PiiRules.ValidRouting("021000021") && !PiiRules.ValidRouting("021000022") && PiiRules.Scan("Routing number 021000021").Count(PiiKind.Routing) == 1 && PiiRules.Scan("ref 021000021").Total == 0, null);
            Check("개인정보: 계좌번호는 '계좌·은행' 낱말이 곁에 있을 때만", PiiRules.Scan("입금 계좌 110-234-567890").Count(PiiKind.Account) == 1 && PiiRules.Scan("부품 110-234-567890").Total == 0, null);
            Check("개인정보: 여권번호는 '여권' 낱말이 곁에 있을 때만", PiiRules.Scan("여권번호 M12345678").Count(PiiKind.Passport) == 1 && PiiRules.Scan("일련번호 S12345678").Total == 0, null);
            Check("개인정보: 카드 번호는 검증 숫자로 거름", PiiRules.ValidCard(card) && !PiiRules.ValidCard("4111 1111 1111 1112") && !PiiRules.ValidCard("1111 1111 1111 1111") && PiiRules.Scan("4111 1111 1111 1112").Total == 0, null);
            Check("개인정보: 사업자등록번호 검증", PiiRules.ValidBusiness("220-81-62517") && !PiiRules.ValidBusiness("123-45-67890") && PiiRules.Scan("송장 123-45-67890").Total == 0, null);
            Check("개인정보: 운전면허번호는 지역 번호를 확인", PiiRules.Scan("면허 11-22-123456-78").Count(PiiKind.Driver) == 1 && PiiRules.Scan("코드 99-22-123456-78").Total == 0, null);
            Check("개인정보: 날짜·버전·금액은 세지 않음", PiiRules.Scan("회의 2024-01-15, 버전 1.2.3.4, 매출 1,234,567,890원, 전화 02-345-6789").Total == 0, PiiRules.Scan("회의 2024-01-15, 버전 1.2.3.4, 매출 1,234,567,890원, 전화 02-345-6789").Describe());

            PiiSummary twice = PiiRules.Scan("a " + rrn + "\nb " + rrn + "\nc " + frn, true);
            Check("개인정보: '같은 번호는 한 번만' 방식(PDF용)", twice.Count(PiiKind.Rrn) == 1 && twice.Count(PiiKind.Foreigner) == 1 && PiiRules.Scan("a " + rrn + "\nb " + rrn).Count(PiiKind.Rrn) == 2, twice.Describe());
            PiiSummary mails = PiiRules.Scan("문의 a@example.com b@example.com c@example.com");
            Check("개인정보: 이메일 몇 개만 있는 파일은 알리지 않음", mails.Total == 3 && !mails.Notable, null);
            StringBuilder list = new StringBuilder();
            for (int i = 0; i < 25; i++) list.Append("고객" + i + ",010-" + (1000 + i * 37) + "-" + (2000 + i * 53) + "\n");
            PiiSummary many = PiiRules.Scan(list.ToString());
            Check("개인정보: 연락처가 목록 수준(20개 이상)이면 알림", many.Count(PiiKind.Mobile) == 25 && many.Notable && many.Sensitive == 0, many.Describe());
            Check("개인정보: 가린 SSN·이메일·계좌", PiiRules.Mask(PiiKind.Ssn, "536-22-8471") == "***-**-8471" && PiiRules.Mask(PiiKind.Email, "hong@example.com") == "h***@example.com" && PiiRules.Mask(PiiKind.Account, "110-234-567890") == "110-***-****90", PiiRules.Mask(PiiKind.Account, "110-234-567890"));
        }

        static byte[] MakeZip(params string[] nameAndText)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive z = new ZipArchive(ms, ZipArchiveMode.Create, true))
                    for (int i = 0; i + 1 < nameAndText.Length; i += 2)
                        using (Stream s = z.CreateEntry(nameAndText[i]).Open())
                        {
                            byte[] b = Encoding.UTF8.GetBytes(nameAndText[i + 1]);
                            s.Write(b, 0, b.Length);
                        }
                return ms.ToArray();
            }
        }

        const string SmallHwp = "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";

        void TestDocText()
        {
            string rrn = FakeRrn("850315", 2, "34567");
            // Word: 번호가 조각(run) 셋으로 나뉘어 저장된 경우
            byte[] docx = MakeZip("word/document.xml", "<w:document><w:body><w:p><w:r><w:t>주민등록번호 </w:t></w:r><w:r><w:t>" + rrn.Substring(0, 6) + "</w:t></w:r><w:r><w:t>-</w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>" + rrn.Substring(7) + "</w:t></w:r></w:p><w:p><w:r><w:t>다음 문단 1234567</w:t></w:r></w:p></w:body></w:document>",
                "word/styles.xml", "<w:styles>900101-1234568</w:styles>", "docProps/core.xml", "<cp>a@example.com</cp>");
            DocTextResult r = DocText.FromBytes(".docx", docx, 0);
            PiiSummary s = PiiRules.Scan(r.Text);
            Check("문서: Word에서 조각난 번호를 이어서 찾고, 서식·속성 파일은 읽지 않음", s.Count(PiiKind.Rrn) == 1 && s.Total == 1 && !r.Partial, s.Describe());

            byte[] xlsx = MakeZip("xl/sharedStrings.xml", "<sst><si><t>홍길동</t></si><si><t>" + rrn + "</t></si></sst>", "xl/worksheets/sheet1.xml", "<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c><v>4532015112830366</v></c></row></sheetData></worksheet>");
            s = PiiRules.Scan(DocText.FromBytes(".xlsx", xlsx, 0).Text);
            Check("문서: Excel의 글자 칸과 숫자 칸을 읽음", s.Count(PiiKind.Rrn) == 1 && s.Count(PiiKind.Card) == 1, s.Describe());

            byte[] hwpx = MakeZip("Contents/section0.xml", "<hs:sec><hp:p><hp:run><hp:t>연락처 010-1111-2222, 번호 " + rrn.Substring(0, 6) + "</hp:t></hp:run><hp:run><hp:t>-" + rrn.Substring(7) + "</hp:t></hp:run></hp:p></hs:sec>");
            s = PiiRules.Scan(DocText.FromBytes(".hwpx", hwpx, 0).Text);
            Check("문서: 한글(hwpx)을 읽음", s.Count(PiiKind.Rrn) == 1 && s.Count(PiiKind.Mobile) == 1, s.Describe());

            // 한글 5.0(hwp): 복합 파일 → 본문 압축 풀기 → 문단 글자. 작은 줄기(미니 스트림)와 큰 줄기를 모두 지나감
            byte[] packed = Convert.FromBase64String(SmallHwp);
            byte[] hwp = DocText.Inflate(packed, 0, packed.Length, true);
            Check("문서: 시험용 hwp를 풂", hwp != null && hwp.Length == 8704, hwp == null ? "null" : hwp.Length.ToString());
            if (hwp != null)
            {
                CompoundFile cf = new CompoundFile(hwp);
                List<string> sections = cf.Names("BodyText/");
                Check("문서: hwp 복합 파일의 줄기 목록", sections.Count == 2 && sections[0] == "BodyText/Section0" && cf.Stream("FileHeader") != null && cf.Stream("FileHeader").Length == 256, string.Join(",", sections.ToArray()));
                r = DocText.FromBytes(".hwp", hwp, 0);
                s = PiiRules.Scan(r.Text);
                Check("문서: hwp 본문에서 주민·외국인·카드·휴대폰을 찾음(표 제어 문자 뒤의 글자 포함)", s.Count(PiiKind.Rrn) == 1 && s.Count(PiiKind.Foreigner) == 1 && s.Count(PiiKind.Card) == 1 && s.Count(PiiKind.Mobile) == 1 && !r.Partial, s.Describe() + " / " + r.Note);
                byte[] locked = (byte[])hwp.Clone();
                // FileHeader는 미니 스트림 첫머리에 있음: 속성의 암호 비트를 켠 사본으로 시험
                int at = IndexOfBytes(locked, Encoding.ASCII.GetBytes("HWP Document File"));
                locked[at + 36] |= 2;
                r = DocText.FromBytes(".hwp", locked, 0);
                Check("문서: 암호가 걸린 hwp는 못 읽는다고 알림", r.Partial && r.Text.Length == 0 && r.Note != null, r.Note);
            }

            // PDF: 압축된 내용 줄기 + 글꼴 대응표(코드 → 글자)
            Dictionary<int, string> map = DocText.PdfCMap("/CIDInit begincmap 1 begincodespacerange <0000> <FFFF> endcodespacerange 2 beginbfchar <0003> <0020> <0010> <002D> endbfchar 1 beginbfrange <0011> <001A> <0030> endbfrange endcmap");
            Check("문서: PDF 글꼴 대응표 해석", map.ContainsKey(0x11) && map[0x11] == "0" && map[0x1A] == "9" && map[0x10] == "-" && map[-1] == "2", map.Count.ToString());
            StringBuilder hex = new StringBuilder();
            foreach (char c in rrn) hex.Append(c == '-' ? "0010" : (0x11 + (c - '0')).ToString("X4"));
            string content = "BT /F1 12 Tf 72 740 Td <" + hex + "> Tj ET";
            Check("문서: PDF 내용에서 대응표로 번호를 되살림", PiiRules.Scan(DocText.PdfContent(Encoding.ASCII.GetBytes(content), map)).Count(PiiKind.Rrn) == 1, DocText.PdfContent(Encoding.ASCII.GetBytes(content), map).Trim().Length.ToString());
            string plainPdf = "%PDF-1.4\n1 0 obj\n<< /Length 60 >>\nstream\nBT /F1 12 Tf 72 740 Td [(SSN: 536) -20 (-22-8471)] TJ ET\nendstream\nendobj\n";
            r = DocText.FromBytes(".pdf", Encoding.ASCII.GetBytes(plainPdf), 0);
            Check("문서: PDF의 나뉜 글자열(TJ)을 이어서 읽음", PiiRules.Scan(r.Text).Count(PiiKind.Ssn) == 1, PiiRules.Scan(r.Text).Describe());
            r = DocText.FromBytes(".pdf", Encoding.ASCII.GetBytes("%PDF-1.4\ntrailer << /Encrypt 5 0 R >>\n"), 0);
            Check("문서: 암호 PDF는 못 읽는다고 알림", r.Partial && r.Note != null, r.Note);
            byte[] a85 = DocText.Ascii85(Encoding.ASCII.GetBytes("87cURD]i,\"Ebo80~>"), 0, 17);
            Check("문서: ASCII85 풀기", a85 != null && Encoding.ASCII.GetString(a85) == "Hello World!", a85 == null ? "null" : Encoding.ASCII.GetString(a85));

            // 글자 파일의 인코딩
            Check("문서: UTF-16 글자 파일", PiiRules.Scan(DocText.Plain(Concat(new byte[] { 0xFF, 0xFE }, Encoding.Unicode.GetBytes("SSN 536-22-8471")))).Count(PiiKind.Ssn) == 1, null);
            Encoding kr = null;
            try { kr = Encoding.GetEncoding(949); } catch (Exception) { }
            if (kr == null || kr.GetBytes("계좌").Length != 4) Skip("문서: 한글 Windows 코드(CP949) 글자 파일", "이 실행 환경에 CP949가 없음");
            else Check("문서: 한글 Windows 코드(CP949) 글자 파일", PiiRules.Scan(DocText.Plain(kr.GetBytes("입금 계좌 110-234-567890 (은행)"))).Count(PiiKind.Account) == 1, null);

            // 묶음(zip): 한 단계만
            byte[] inner = MakeZip("deep.txt", rrn);
            byte[] zip = MakeZip("명단.txt", "주민 " + rrn, "sub/계약.docx", "x", "inner.zip", "y");
            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive z = new ZipArchive(ms, ZipArchiveMode.Create, true))
                {
                    using (Stream e = z.CreateEntry("명단.txt").Open()) { byte[] b = Encoding.UTF8.GetBytes("주민 " + rrn); e.Write(b, 0, b.Length); }
                    using (Stream e = z.CreateEntry("sub/계약.docx").Open()) e.Write(docx, 0, docx.Length);
                    using (Stream e = z.CreateEntry("inner.zip").Open()) e.Write(inner, 0, inner.Length);
                    using (Stream e = z.CreateEntry("photo.jpg").Open()) e.Write(new byte[10], 0, 10);
                }
                zip = ms.ToArray();
            }
            r = DocText.FromBytes(".zip", zip, 0);
            s = PiiRules.Scan(r.Text);
            Check("문서: 묶음(zip) 안의 글자 파일과 Word를 읽고, 묶음 안의 묶음은 풀지 않음(까닭도 적음)", s.Count(PiiKind.Rrn) == 2 && r.Partial && r.Note == I18n.T("압축 파일 안의 압축 파일은 풀지 않음"), s.Describe() + " / " + r.Note);
            {
                // 묶음 안의 옛 형식 문서: 일부만 읽은 까닭이 묶음의 까닭으로 올라옴
                byte[] old = new byte[600];
                old[0] = 0xD0; old[1] = 0xCF; old[2] = 0x11; old[3] = 0xE0; old[4] = 0xA1; old[5] = 0xB1; old[6] = 0x1A; old[7] = 0xE1;
                byte[] txt = Encoding.ASCII.GetBytes("memo " + rrn + " end");
                Array.Copy(txt, 0, old, 100, txt.Length);
                byte[] z2;
                using (MemoryStream ms = new MemoryStream())
                {
                    using (ZipArchive z = new ZipArchive(ms, ZipArchiveMode.Create, true))
                        using (Stream e = z.CreateEntry("old.doc").Open()) e.Write(old, 0, old.Length);
                    z2 = ms.ToArray();
                }
                DocTextResult r2 = DocText.FromBytes(".zip", z2, 0);
                Check("문서: 묶음(zip) 안의 문서를 일부만 읽었으면 그 까닭이 묶음에 적힘", r2.Partial && r2.Note == string.Format(I18n.T("압축 파일 안의 문서: {0}"), I18n.T("옛 형식 문서라 글자 조각만 읽음")), r2.Note);
            }
            Check("문서: 검사하는 확장자", DocText.Supported(".HWP") && DocText.Supported(".pdf") && DocText.Supported(".docx") && !DocText.Supported(".exe") && !DocText.Supported(".7z") && !DocText.Supported(".jpg"), null);

            // 파일로 검사
            string dir = Path.Combine(Path.GetTempPath(), "shieldillo-pii-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(Path.Combine(dir, "node_modules"));
            try
            {
                File.WriteAllText(Path.Combine(dir, "명단.txt"), "홍길동 " + rrn, new UTF8Encoding(false));
                File.WriteAllBytes(Path.Combine(dir, "계약.docx"), docx);
                File.WriteAllText(Path.Combine(dir, "메모.txt"), "회의 2024-01-15 문의 a@example.com", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, "node_modules", "x.txt"), rrn, new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, "그림.jpg"), rrn, new UTF8Encoding(false));
                List<string> roots = new List<string>();
                roots.Add(dir);
                PiiScanResult res = new PiiScanner().Run(roots, null, null, null);
                Check("개인정보 검사: 폴더에서 개인정보 파일 2개만 찾음(메모·개발 폴더·그림 제외)", res.Files.Count == 2 && res.Scanned == 3 && !res.Cancelled, "파일 " + res.Files.Count + ", 검사 " + res.Scanned);
                Check("개인정보 검사: 읽기만 함(파일이 그대로)", File.ReadAllText(Path.Combine(dir, "명단.txt")) == "홍길동 " + rrn && File.Exists(Path.Combine(dir, "계약.docx")), null);
            }
            finally { try { Directory.Delete(dir, true); } catch (Exception) { } }
            Check("개인정보 검사: 클라우드에만 있는 파일 표시를 알아봄", PiiScanner.IsCloudOnly(FileAttributes.Offline) && PiiScanner.IsCloudOnly((FileAttributes)0x00400000) && !PiiScanner.IsCloudOnly(FileAttributes.Archive | FileAttributes.ReadOnly), null);
        }

        static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] r = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length);
            Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            return r;
        }

        static int IndexOfBytes(byte[] hay, byte[] needle)
        {
            for (int i = 0; i + needle.Length <= hay.Length; i++)
            {
                int k = 0;
                while (k < needle.Length && hay[i + k] == needle[k]) k++;
                if (k == needle.Length) return i;
            }
            return -1;
        }
    }
}
