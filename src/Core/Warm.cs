// 문서를 많이 읽기 전에, 그때 쓰일 코드를 미리 한 번 준비해 둡니다.
// 까닭: .NET은 코드가 처음 쓰일 때(그 코드에 든 글자 상수·정적 값을 처음 만들 때) 옮길 수 없는 표를 큰 객체 영역에 만듭니다.
// 문서 수천 개를 읽는 도중에 그 표가 만들어지면, 메모리가 잔뜩 불어난 자리 꼭대기에 놓여 그 아래가 통째로 반환되지 않습니다
// 실측(같은 PC, 같은 문서, 2분 시험): 미리 준비하지 않으면 알아 두기가 끝난 뒤 전용 메모리 87~135MB(5번 모두, 정리를 강제해도 그대로),
// 미리 준비하면 42MB. 원인을 표의 위치까지 직접 들여다본 것은 아니고, 이 견주기로 확인한 것입니다.
using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;

namespace SecurityCheck.Core
{
    public static class Warm
    {
        static bool done;
        static readonly object gate = new object();
        public static int Prepared;
        public static long Milliseconds;

        /// <summary>한 번만 합니다(다른 스레드가 하는 중이면 끝날 때까지 기다림). 준비한 메서드 수를 돌려줍니다(이미 했으면 0).</summary>
        public static int Run()
        {
            lock (gate)
            {
                if (done) return 0;
                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                int n = Work();
                Prepared = n;
                Milliseconds = sw.ElapsedMilliseconds;
                done = true;
                return n;
            }
        }

        static int Work()
        {
            int n = 0;
            try
            {
                foreach (Type t in typeof(Warm).Assembly.GetTypes())
                {
                    string ns = t.Namespace ?? "";
                    if (ns != "SecurityCheck.Core" && ns != "SecurityCheck.Engine" && ns != "SecurityCheck.Windows") continue;
                    if (t.IsInterface || t.ContainsGenericParameters) continue;
                    const BindingFlags all = BindingFlags.DeclaredOnly | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static;
                    foreach (MethodInfo m in t.GetMethods(all)) if (Prepare(m)) n++;
                    foreach (ConstructorInfo c in t.GetConstructors(all)) if (Prepare(c)) n++;
                }
            }
            catch (Exception) { }
            // 프레임워크 쪽(압축 풀기, 글자 변환, 지문 계산)도 작은 본보기로 한 번씩 써 둡니다.
            try
            {
                DocText.FromBytes(".txt", Encoding.UTF8.GetBytes("warm \uD64D\uAE38\uB3D9 010-0000-0000"), 0);
                DocText.FromBytes(".txt", Encoding.Unicode.GetPreamble().Length > 0 ? Join(Encoding.Unicode.GetPreamble(), Encoding.Unicode.GetBytes("warm \uAC00\uB098\uB2E4")) : new byte[0], 0);
                try { DocText.FromBytes(".txt", Encoding.GetEncoding(949).GetBytes("warm \uAC00\uB098\uB2E4 \uB77C\uB9C8\uBC14"), 0); } catch (Exception) { }
                byte[] docx = Zip("word/document.xml", "<w:document><w:body><w:p><w:r><w:t>warm text</w:t></w:r></w:p></w:body></w:document>");
                DocText.FromBytes(".docx", docx, 0);
                DocText.FromBytes(".zip", Zip("a.txt", "warm text in a zip"), 0);
                byte[] packed;
                using (MemoryStream ms = new MemoryStream())
                {
                    using (DeflateStream ds = new DeflateStream(ms, CompressionMode.Compress, true)) { byte[] raw = Encoding.ASCII.GetBytes("BT (warm) Tj ET"); ds.Write(raw, 0, raw.Length); }
                    packed = ms.ToArray();
                }
                DocText.Inflate(packed, 0, packed.Length, false);
                DocText.FromBytes(".pdf", Encoding.ASCII.GetBytes("%PDF-1.4\n1 0 obj << /Length 15 >> stream\nBT (warm) Tj ET\nendstream endobj\n%%EOF"), 0);
                PiiRules.Scan("warm \uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638 000000-0000000 card 0000-0000-0000-0000 a@example.com 010-0000-0000", false);
                using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create()) sha.ComputeHash(new byte[16]);
            }
            catch (Exception) { }
            return n;
        }

        static bool Prepare(MethodBase m)
        {
            try
            {
                if (m.IsAbstract || m.ContainsGenericParameters) return false;
                if ((m.Attributes & MethodAttributes.PinvokeImpl) != 0) return false;
                if ((m.GetMethodImplementationFlags() & (MethodImplAttributes.InternalCall | MethodImplAttributes.Runtime)) != 0) return false;
                RuntimeHelpers.PrepareMethod(m.MethodHandle);
                return true;
            }
            catch (Exception) { return false; }
        }

        static byte[] Join(byte[] a, byte[] b)
        {
            byte[] r = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length);
            Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            return r;
        }

        static byte[] Zip(string name, string text)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive z = new ZipArchive(ms, ZipArchiveMode.Create, true))
                using (Stream s = z.CreateEntry(name).Open()) { byte[] b = Encoding.UTF8.GetBytes(text); s.Write(b, 0, b.Length); }
                return ms.ToArray();
            }
        }
    }
}
