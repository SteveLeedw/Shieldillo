// 격리함: 파일을 실행할 수 없는 형태로 바꿔 보관하고, 원래 자리로 되돌릴 수 있게 기록합니다.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SecurityCheck.Core
{
    public class QuarantineItem
    {
        public string Id;
        public string OriginalPath;
        public string Sha256;
        public long Size;
        public DateTime When;
        public string Reason;
    }

    public static class QuarantineReason
    {
        /// <summary>격리 사유 한 줄. 기록 파일에는 늘 한글로 남기고, 보여 줄 때 I18n.Show로 지금 언어에 맞춥니다.</summary>
        public static string Of(FileCheckResult r, bool fromWatch)
        {
            using (I18n.Korean())
                return (fromWatch ? I18n.T("실시간 감시: ") : "") + r.VerdictText + I18n.T(" (점수 ") + r.Score + ")";
        }
    }

    public class QuarantineStore
    {
        const byte Key = 0xA7;          // 보관본이 실행되거나 백신에 다시 걸리지 않게 하는 단순 변환
        readonly string dir;
        readonly string indexPath;

        public QuarantineStore(string directory)
        {
            dir = directory;
            indexPath = System.IO.Path.Combine(dir, "index.tsv");
        }

        public string Directory { get { return dir; } }

        public static string Sha256Of(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
            using (SHA256 sha = SHA256.Create())
                return ToHex(sha.ComputeHash(fs));
        }

        static bool IsSha256(string s)
        {
            if (s == null || s.Length != 64) return false;
            foreach (char c in s) if (!Uri.IsHexDigit(c)) return false;
            return true;
        }

        public static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }

        static void Transform(string from, string to)
        {
            using (FileStream i = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16))
            using (FileStream o = new FileStream(to, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
            {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = i.Read(buf, 0, buf.Length)) > 0)
                {
                    for (int k = 0; k < n; k++) buf[k] ^= Key;
                    o.Write(buf, 0, n);
                }
            }
        }

        static string Sha256OfDecoded(string storedPath)
        {
            using (FileStream i = new FileStream(storedPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = i.Read(buf, 0, buf.Length)) > 0)
                {
                    for (int k = 0; k < n; k++) buf[k] ^= Key;
                    sha.TransformBlock(buf, 0, n, null, 0);
                }
                sha.TransformFinalBlock(new byte[0], 0, 0);
                return ToHex(sha.Hash);
            }
        }

        string StoredPath(string id) { return System.IO.Path.Combine(dir, id + ".quar"); }

        /// <summary>
        /// 파일을 격리합니다. 보관본을 만들고, 되돌렸을 때 원본과 같은지 해시로 확인한 뒤에만 원본을 지웁니다.
        /// 실패하면 예외를 던지고 원본은 그대로 둡니다.
        /// </summary>
        public QuarantineItem Add(string path, string reason) { return Add(path, reason, null); }

        /// <summary>
        /// expectedSha: 검사했을 때의 지문(SHA-256). 주면, 지금 파일이 그때와 같은 내용일 때만 격리합니다.
        /// 검사한 뒤에 다른 내용으로 바뀐 파일을(같은 이름의 새 문서 등) 예전 판정으로 치우는 일을 막습니다.
        /// </summary>
        public QuarantineItem Add(string path, string reason, string expectedSha)
        {
            System.IO.Directory.CreateDirectory(dir);
            QuarantineItem it = new QuarantineItem();
            it.Id = Guid.NewGuid().ToString("N");
            it.OriginalPath = System.IO.Path.GetFullPath(path);
            it.Size = new FileInfo(path).Length;
            it.Sha256 = Sha256Of(path);
            if (IsSha256(expectedSha) && !string.Equals(it.Sha256, expectedSha, StringComparison.OrdinalIgnoreCase))
                throw new IOException(I18n.T("검사한 뒤에 파일 내용이 바뀌었습니다. 다시 검사한 뒤에 조치하세요."));
            it.When = DateTime.Now;
            it.Reason = (reason ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');

            string stored = StoredPath(it.Id);
            Transform(path, stored);
            try
            {
                if (Sha256OfDecoded(stored) != it.Sha256)
                    throw new IOException(I18n.T("보관본 검증 실패: 해시가 원본과 다릅니다."));
                List<QuarantineItem> all = List();
                all.Add(it);
                Save(all);
                try { File.Delete(path); }
                catch
                {
                    all.RemoveAll(delegate(QuarantineItem x) { return x.Id == it.Id; });
                    Save(all);
                    throw;
                }
            }
            catch
            {
                try { File.Delete(stored); } catch { }
                throw;
            }
            return it;
        }

        /// <summary>격리한 파일을 원래 경로로 되돌립니다. 그 자리에 이미 파일이 있으면 덮어쓰지 않고 예외를 던집니다.</summary>
        public void Restore(string id)
        {
            List<QuarantineItem> all = List();
            QuarantineItem it = all.Find(delegate(QuarantineItem x) { return x.Id == id; });
            if (it == null) throw new FileNotFoundException(I18n.T("격리 기록을 찾을 수 없습니다: ") + id);
            string stored = StoredPath(id);
            if (!File.Exists(stored)) throw new FileNotFoundException(I18n.T("격리 보관본이 없습니다."), stored);
            if (File.Exists(it.OriginalPath)) throw new IOException(I18n.T("원래 위치에 이미 파일이 있어 복원하지 않았습니다: ") + it.OriginalPath);
            string parent = System.IO.Path.GetDirectoryName(it.OriginalPath);
            if (!string.IsNullOrEmpty(parent)) System.IO.Directory.CreateDirectory(parent);
            Transform(stored, it.OriginalPath);
            if (Sha256Of(it.OriginalPath) != it.Sha256)
            {
                File.Delete(it.OriginalPath);
                throw new IOException(I18n.T("복원 검증 실패: 해시가 기록과 다릅니다. 보관본은 그대로 두었습니다."));
            }
            File.Delete(stored);
            all.Remove(it);
            Save(all);
        }

        public List<QuarantineItem> List()
        {
            List<QuarantineItem> items = new List<QuarantineItem>();
            if (!File.Exists(indexPath)) return items;
            foreach (string line in File.ReadAllLines(indexPath, Encoding.UTF8))
            {
                string[] f = line.Split('\t');
                if (f.Length < 6) continue;
                QuarantineItem it = new QuarantineItem();
                it.Id = f[0];
                it.OriginalPath = f[1];
                it.Sha256 = f[2];
                long size; long.TryParse(f[3], out size); it.Size = size;
                long ticks; long.TryParse(f[4], out ticks); it.When = new DateTime(ticks);
                it.Reason = f[5];
                items.Add(it);
            }
            return items;
        }

        void Save(List<QuarantineItem> items)
        {
            StringBuilder sb = new StringBuilder();
            foreach (QuarantineItem it in items)
                sb.Append(it.Id).Append('\t').Append(it.OriginalPath).Append('\t').Append(it.Sha256).Append('\t')
                  .Append(it.Size).Append('\t').Append(it.When.Ticks).Append('\t').Append(it.Reason).Append("\r\n");
            string tmp = indexPath + ".tmp";
            File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
            if (File.Exists(indexPath)) File.Delete(indexPath);
            File.Move(tmp, indexPath);
        }
    }
}
