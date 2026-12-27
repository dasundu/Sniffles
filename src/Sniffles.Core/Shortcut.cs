using System.Runtime.InteropServices;

namespace Sniffles.Core;

/// <summary>What a .lnk file starts.</summary>
public sealed record Shortcut(string Target, string Arguments)
{
    public static Shortcut Read(string file) => With(file, link => new Shortcut((string)link.TargetPath, (string)link.Arguments));

    public static void SetArguments(string file, string arguments) => With(file, link =>
    {
        link.Arguments = arguments;
        link.Save();
        return true;
    });

    private static T With<T>(string file, Func<dynamic, T> use)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
        try { return use(shell.CreateShortcut(file)); } // despite the name, nothing is written without Save()
        finally { Marshal.FinalReleaseComObject(shell); }
    }
}
