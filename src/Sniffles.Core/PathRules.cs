using System.Text.RegularExpressions;

namespace Sniffles.Core;

/// <summary>What a file's location says about it. Pure string rules, so they can be tested with any path.</summary>
public static partial class PathRules
{
    private static bool Has(string path, string part) => path.Contains(part, StringComparison.OrdinalIgnoreCase);

    public static bool IsTemp(string path) =>
        Has(path, @"\AppData\Local\Temp\") || Has(path, @":\Windows\Temp\") || Has(path, @":\Temp\");

    /// <summary>
    /// Folders Windows keeps for its own data. Programs do not live here, which is why the
    /// PavinLoader family hides in them (INetCache, Caches, Notifications and so on).
    /// </summary>
    public static bool IsDisguised(string path) => Has(path, @"\AppData\Local\Microsoft\Windows\");

    public static bool IsStorePackage(string path) =>
        Has(path, @":\Program Files\WindowsApps\") || Has(path, @":\Windows\SystemApps\");

    public static bool IsWindows(string path) => Has(path, @":\Windows\") && !IsTemp(path);

    public static bool IsProgramFiles(string path) =>
        Has(path, @":\Program Files\") || Has(path, @":\Program Files (x86)\");

    /// <summary>A whole drive, a whole user folder, or another folder so big that skipping it leaves nothing guarded.</summary>
    public static bool IsWholeArea(string path)
    {
        path = Environment.ExpandEnvironmentVariables(path).TrimEnd('\\', '*');
        return WholeArea().IsMatch(path);
    }

    [GeneratedRegex(@"^[a-z]:(\\(Windows|Windows\\Temp|Windows\\System32|Program Files( \(x86\))?|ProgramData|Users(\\[^\\]+(\\(Downloads|Desktop|Documents|AppData(\\(Local|Roaming|LocalLow)(\\Temp)?)?))?)?))?$", RegexOptions.IgnoreCase)]
    private static partial Regex WholeArea();

    /// <summary>
    /// Only Windows and Program Files are locked to administrators by default. Everything else, including
    /// folders made at the top of a drive, has to be treated as open to any program.
    /// </summary>
    public static bool IsUserWritable(string path) => !IsWindows(path) && !IsProgramFiles(path);
}
