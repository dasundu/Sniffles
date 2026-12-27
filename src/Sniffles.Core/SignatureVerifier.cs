using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace Sniffles.Core;

public enum SignatureState { Valid, NotSigned, Untrusted, Tampered, Unreadable }

public sealed record SignatureInfo(SignatureState State, string Signer = "");

/// <summary>
/// Asks Windows whether a file's signature is good. Checks the signature inside the file first, then the
/// Windows catalogs, because most files that ship with Windows are only signed through a catalog.
/// Works offline, so a certificate that was revoked later is not noticed.
/// </summary>
public sealed class SignatureVerifier
{
    private readonly ConcurrentDictionary<string, SignatureInfo> _cache = new(StringComparer.OrdinalIgnoreCase);

    public SignatureInfo Verify(string path) => _cache.GetOrAdd(path, VerifyCore);

    private static SignatureInfo VerifyCore(string path)
    {
        try
        {
            using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var embedded = VerifyEmbedded(path);
            if (embedded.State != SignatureState.NotSigned) return embedded;
            var handle = file.SafeFileHandle.DangerousGetHandle();
            return VerifyCatalog(path, handle, "SHA256") ?? VerifyCatalog(path, handle, "SHA1") ?? embedded;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new SignatureInfo(SignatureState.Unreadable);
        }
    }

    private static SignatureInfo VerifyEmbedded(string path)
    {
        var info = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        return Trust(info, WTD_CHOICE_FILE);
    }

    private static SignatureInfo? VerifyCatalog(string path, IntPtr file, string algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) return null;
        try
        {
            uint size = 0;
            CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, null, 0);
            if (size == 0) return null;
            var hash = new byte[size];
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, hash, 0)) return null;

            var catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
            if (catalog == IntPtr.Zero) return null;
            var hashPointer = Marshal.AllocHGlobal(hash.Length);
            try
            {
                var catalogInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(catalog, ref catalogInfo, 0)) return null;
                Marshal.Copy(hash, 0, hashPointer, hash.Length);
                return Trust(new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    pcwszCatalogFilePath = catalogInfo.wszCatalogFile,
                    pcwszMemberTag = Convert.ToHexString(hash),
                    pcwszMemberFilePath = path,
                    hMemberFile = file,
                    pbCalculatedFileHash = hashPointer,
                    cbCalculatedFileHash = size,
                    hCatAdmin = admin,
                }, WTD_CHOICE_CATALOG);
            }
            finally
            {
                Marshal.FreeHGlobal(hashPointer);
                CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            }
        }
        finally { CryptCATAdminReleaseContext(admin, 0); }
    }

    private static SignatureInfo Trust<T>(T subject, uint choice) where T : struct
    {
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(subject, pointer, false);
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = 2, // no UI
            fdwRevocationChecks = 0,
            dwUnionChoice = choice,
            pUnion = pointer,
            dwStateAction = 1, // verify, keep state so the signer can be read
            dwProvFlags = 0x1000 | 0x10, // cached URLs only, no revocation lookups
        };
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        try
        {
            var result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            return result switch
            {
                0 => new SignatureInfo(SignatureState.Valid, Signer(data.hWVTStateData)),
                0x800B0100 or 0x800B0003 or 0x800B0001 => new SignatureInfo(SignatureState.NotSigned),
                0x80096010 => new SignatureInfo(SignatureState.Tampered),
                _ => new SignatureInfo(SignatureState.Untrusted, Signer(data.hWVTStateData)),
            };
        }
        finally
        {
            data.dwStateAction = 2; // release state
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            Marshal.DestroyStructure<T>(pointer);
            Marshal.FreeHGlobal(pointer);
        }
    }

    private static string Signer(IntPtr state)
    {
        if (state == IntPtr.Zero) return "";
        var provider = WTHelperProvDataFromStateData(state);
        if (provider == IntPtr.Zero) return "";
        var signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if (signer == IntPtr.Zero) return "";
        var certificate = WTHelperGetProvCertFromChain(signer, 0);
        if (certificate == IntPtr.Zero) return "";
        var context = Marshal.ReadIntPtr(certificate, IntPtr.Size); // cbStruct, padding, then pCert
        if (context == IntPtr.Zero) return "";
        using var x509 = new X509Certificate2(context);
        return x509.GetNameInfo(X509NameType.SimpleName, false);
    }

    private const uint WTD_CHOICE_FILE = 1, WTD_CHOICE_CATALOG = 2;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile, pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct, dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile, pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext, hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData, pSIPClientData;
        public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice;
        public IntPtr pUnion;
        public uint dwStateAction;
        public IntPtr hWVTStateData, pwszURLReference;
        public uint dwProvFlags, dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    [DllImport("wintrust.dll")] private static extern uint WinVerifyTrust(IntPtr window, ref Guid action, ref WINTRUST_DATA data);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint signer, [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, uint flags);
    [DllImport("wintrust.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, IntPtr file, ref uint size, byte[]? hash, uint flags);
    [DllImport("wintrust.dll")] private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint size, uint flags, IntPtr previous);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CryptCATCatalogInfoFromContext(IntPtr catalog, ref CATALOG_INFO info, uint flags);
    [DllImport("wintrust.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);
    [DllImport("wintrust.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
}
