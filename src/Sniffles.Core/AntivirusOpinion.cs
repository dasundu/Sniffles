using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Sniffles.Core;

/// <summary>
/// Asks the antivirus that is already on this PC about a file, through AMSI, the door Windows has for that.
/// Everything stays on the PC as far as Sniffles is concerned; the antivirus follows its own settings.
///
/// Only "this is harmful" means anything. An antivirus that is paused gives the same answer as one that found
/// nothing, so a quiet reply must never be shown as "safe".
/// </summary>
public sealed class AntivirusOpinion : IDisposable
{
    private const int Harmful = 32768; // from AmsiResultIsMalware
    private IntPtr _context;

    private AntivirusOpinion(IntPtr context) => _context = context;

    /// <summary>Null when no antivirus on this PC answers this kind of question.</summary>
    public static AntivirusOpinion? Open()
    {
        using (var providers = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\AMSI\Providers"))
            if (providers is null || providers.SubKeyCount == 0) return null;
        return AmsiInitialize("Sniffles", out var context) == 0 ? new AntivirusOpinion(context) : null;
    }

    /// <summary>Null when it gave no answer.</summary>
    public bool? IsHarmful(byte[] content, string name) =>
        content.Length == 0 || AmsiScanBuffer(_context, content, (uint)content.Length, name, IntPtr.Zero, out var result) != 0
            ? null : result >= Harmful;

    public void Dispose()
    {
        if (_context != IntPtr.Zero) AmsiUninitialize(_context);
        _context = IntPtr.Zero;
    }

    [DllImport("amsi.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] private static extern int AmsiInitialize(string app, out IntPtr context);
    [DllImport("amsi.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] private static extern int AmsiScanBuffer(IntPtr context, byte[] buffer, uint length, string name, IntPtr session, out int result);
    [DllImport("amsi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] private static extern void AmsiUninitialize(IntPtr context);
}
