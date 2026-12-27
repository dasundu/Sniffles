using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Sniffles.Core;

/// <summary>
/// Someone with a standard Windows account needs another person's password to start Sniffles as administrator. Windows
/// then runs it as that other person, with their startup programs, browsers and files instead of the user's.
/// </summary>
public static class Accounts
{
    private static readonly Lazy<bool> Other = new(() =>
    {
        using var me = WindowsIdentity.GetCurrent();
        return Differ(me.User, SignedIn());
    });

    /// <summary>Whether Sniffles runs as somebody else than the one who is signed in here. Only true when that is certain.</summary>
    public static bool IsSomeoneElse => Other.Value;

    internal static bool Differ(SecurityIdentifier? me, SecurityIdentifier? signedIn) => me is not null && signedIn is not null && me != signedIn;

    /// <summary>Whether starting as administrator would need another account.</summary>
    public static bool IsStandard
    {
        get
        {
            if (Scanner.IsAdministrator) return false;
            using var me = WindowsIdentity.GetCurrent();
            // 18: the kind of account. 1: it has no administrator half that Windows holds back.
            return GetTokenInformation(me.Token, 18, out var kind, sizeof(int), out _) && kind == 1;
        }
    }

    private static SecurityIdentifier? SignedIn()
    {
        const int here = -1, user = 5, domain = 7;
        if (Ask(here, user) is not { Length: > 0 } name) return null;
        try { return (SecurityIdentifier)new NTAccount(Ask(here, domain) ?? "", name).Translate(typeof(SecurityIdentifier)); }
        catch (SystemException) { return null; } // then nobody can say
    }

    private static string? Ask(int session, int what)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, session, what, out var text, out _)) return null;
        try { return Marshal.PtrToStringUni(text); }
        finally { WTSFreeMemory(text); }
    }

    private const DllImportSearchPath System32 = DllImportSearchPath.System32;
    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", CharSet = CharSet.Unicode, SetLastError = true), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int what, out IntPtr text, out int size);
    [DllImport("wtsapi32.dll"), DefaultDllImportSearchPaths(System32)] private static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("advapi32.dll", SetLastError = true), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetTokenInformation(IntPtr token, int what, out int value, int size, out int needed);
}
