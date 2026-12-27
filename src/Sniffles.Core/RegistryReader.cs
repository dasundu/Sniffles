using System.Security;
using Microsoft.Win32;

namespace Sniffles.Core;

/// <summary>Read-only registry access. Keys are only ever opened for reading.</summary>
internal static class RegistryReader
{
    public static readonly (RegistryHive Hive, RegistryView View, string Label)[] Places =
    [
        (RegistryHive.CurrentUser, RegistryView.Registry64, "HKCU"),
        (RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM"),
        (RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM (32-bit)"),
    ];

    /// <summary>Null when the key is missing. A key that exists but is locked is noted as a limitation.</summary>
    public static RegistryKey? Open(CheckContext context, RegistryHive hive, RegistryView view, string path)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            return root.OpenSubKey(path, false);
        }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException)
        {
            context.Limit($@"I need administrator rights to read {path[(path.LastIndexOf('\\') + 1)..]}.");
            return null;
        }
    }

    public static RegistryKey? OpenMachine(CheckContext context, string path) =>
        Open(context, RegistryHive.LocalMachine, RegistryView.Registry64, path);

    /// <summary>One locked key must not end the whole check.</summary>
    public static RegistryKey? TryOpen(this RegistryKey parent, CheckContext context, string name)
    {
        try { return parent.OpenSubKey(name, false); }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException)
        {
            context.Limit("Some registry settings were locked, so I couldn't read them.");
            return null;
        }
    }

    public static string Text(this RegistryKey key, string name) => key.GetValue(name) switch
    {
        string s => s,
        string[] list => string.Join(" ", list),
        null => "",
        var other => other.ToString() ?? "",
    };
}
