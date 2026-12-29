// 디지털 서명(Authenticode) 확인. 파일에 들어 있는 서명과 Windows 카탈로그 서명을 모두 봅니다.
// 네트워크를 쓰지 않도록 인증서 폐기 여부는 온라인으로 조회하지 않습니다.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using SecurityCheck.Core;

namespace SecurityCheck.Windows
{
    public class SignatureResult
    {
        public SignatureStatus Status;
        public string Signer;
        public string Detail;
    }

    public static class Authenticode
    {
        const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
        const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
        const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
        const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);

        const uint WTD_UI_NONE = 2;
        const uint WTD_REVOKE_NONE = 0;
        const uint WTD_CHOICE_FILE = 1;
        const uint WTD_STATEACTION_VERIFY = 1;
        const uint WTD_STATEACTION_CLOSE = 2;
        const uint WTD_REVOCATION_CHECK_NONE = 0x10;
        const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

        static readonly Guid ActionGenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[] pbHash, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

        [DllImport("wintrust.dll")]
        static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        [DllImport("wintrust.dll")]
        static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        public static SignatureResult Check(string path)
        {
            SignatureResult r = new SignatureResult();
            try
            {
                int hr = VerifyEmbedded(path);
                if (hr == 0)
                {
                    r.Status = SignatureStatus.Valid;
                    r.Signer = SignerOf(path);
                    return r;
                }
                if (hr == TRUST_E_BAD_DIGEST)
                {
                    r.Status = SignatureStatus.Tampered;
                    r.Signer = SignerOf(path);
                    r.Detail = Hex(hr);
                    return r;
                }
                if (hr == TRUST_E_NOSIGNATURE || hr == TRUST_E_SUBJECT_FORM_UNKNOWN || hr == TRUST_E_PROVIDER_UNKNOWN)
                {
                    string catalog = FindCatalog(path);
                    if (catalog == null)
                    {
                        r.Status = SignatureStatus.Unsigned;
                        return r;
                    }
                    int chr = VerifyEmbedded(catalog);
                    r.Signer = SignerOf(catalog);
                    if (chr == 0) r.Status = SignatureStatus.ValidCatalog;
                    else
                    {
                        r.Status = SignatureStatus.Untrusted;
                        r.Detail = I18n.T("카탈로그 ") + Hex(chr);
                    }
                    return r;
                }
                r.Status = SignatureStatus.Untrusted;
                r.Signer = SignerOf(path);
                r.Detail = Hex(hr);
                return r;
            }
            catch (Exception e)
            {
                r.Status = SignatureStatus.Error;
                r.Detail = e.GetType().Name + ": " + e.Message;
                return r;
            }
        }

        static string Hex(int hr) { return "0x" + hr.ToString("X8"); }

        static int VerifyEmbedded(string path)
        {
            WINTRUST_FILE_INFO file = new WINTRUST_FILE_INFO();
            file.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            file.pcwszFilePath = path;
            IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            IntPtr pData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
            bool fileMarshaled = false;
            try
            {
                Marshal.StructureToPtr(file, pFile, false);
                fileMarshaled = true;
                WINTRUST_DATA data = new WINTRUST_DATA();
                data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                data.dwUIChoice = WTD_UI_NONE;
                data.fdwRevocationChecks = WTD_REVOKE_NONE;
                data.dwUnionChoice = WTD_CHOICE_FILE;
                data.pFile = pFile;
                data.dwStateAction = WTD_STATEACTION_VERIFY;
                data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
                Marshal.StructureToPtr(data, pData, false);

                Guid action = ActionGenericVerifyV2;
                int hr = WinVerifyTrust(IntPtr.Zero, ref action, pData);

                // 검증에 쓴 상태를 닫습니다.
                data = (WINTRUST_DATA)Marshal.PtrToStructure(pData, typeof(WINTRUST_DATA));
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                Marshal.StructureToPtr(data, pData, false);
                WinVerifyTrust(IntPtr.Zero, ref action, pData);
                return hr;
            }
            finally
            {
                if (fileMarshaled) Marshal.DestroyStructure(pFile, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(pFile);
                Marshal.FreeHGlobal(pData);
            }
        }

        /// <summary>이 파일의 해시가 들어 있는 Windows 카탈로그 파일(.cat)의 경로. 없으면 null.</summary>
        static string FindCatalog(string path)
        {
            string[] algorithms = { "SHA256", null };   // null은 SHA1(오래된 카탈로그)
            foreach (string alg in algorithms)
            {
                IntPtr admin;
                if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
                try
                {
                    byte[] hash = new byte[64];
                    uint cb = (uint)hash.Length;
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        if (!CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle.DangerousGetHandle(), ref cb, hash, 0)) continue;
                    }
                    IntPtr info = CryptCATAdminEnumCatalogFromHash(admin, hash, cb, 0, IntPtr.Zero);
                    if (info == IntPtr.Zero) continue;
                    try
                    {
                        CATALOG_INFO ci = new CATALOG_INFO();
                        ci.cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO));
                        if (CryptCATCatalogInfoFromContext(info, ref ci, 0) && !string.IsNullOrEmpty(ci.wszCatalogFile))
                            return ci.wszCatalogFile;
                    }
                    finally { CryptCATAdminReleaseCatalogContext(admin, info, 0); }
                }
                finally { CryptCATAdminReleaseContext(admin, 0); }
            }
            return null;
        }

        static string SignerOf(string signedFile)
        {
            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(signedFile);
                X509Certificate2 c2 = new X509Certificate2(cert);
                string name = c2.GetNameInfo(X509NameType.SimpleName, false);
                return string.IsNullOrEmpty(name) ? null : name;
            }
            catch { return null; }
        }
    }
}
