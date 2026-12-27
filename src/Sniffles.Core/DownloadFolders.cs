using System.Text.Json;
using System.Text.RegularExpressions;
using Sniffles.Core.Checks;

namespace Sniffles.Core;

/// <summary>Where downloads really land. Browsers can each use a folder of their own.</summary>
public static partial class DownloadFolders
{
    /// <summary>Folders to keep an eye on: only this PC's own drives, because watching a USB stick would stop it from being ejected.</summary>
    public static IReadOnlyList<string> ToWatch() =>
        Existing([SecondOpinionCheck.Downloads(), Path.Combine(SecondOpinionCheck.Downloads(), "Telegram Desktop"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), .. FromBrowsers(andLastUsed: true)]);

    /// <summary>Whether to follow the folders inside it too. In a whole drive or user folder, that would never be quiet.</summary>
    public static bool MayLookInside(string folder) => !PathRules.IsWholeArea(folder)
        || new[] { SecondOpinionCheck.Downloads(), Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory) }.Contains(folder, StringComparer.OrdinalIgnoreCase);

    /// <summary>Folders the user picked for downloads, except whole drives and the like: searching those would take forever.</summary>
    public static IReadOnlyList<string> Chosen() =>
        Existing(FromBrowsers(andLastUsed: false)).Where(f => !PathRules.IsWholeArea(f)).ToList();

    private static List<string> Existing(IEnumerable<string> folders) =>
        folders.Where(IsOnThisPc).Select(f => Path.GetPathRoot(f) == f ? f : f.TrimEnd('\\')).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static bool IsOnThisPc(string folder)
    {
        if (!Path.IsPathFullyQualified(folder) || folder.StartsWith(@"\\")) return false;
        try { return new DriveInfo(folder).DriveType == DriveType.Fixed && Directory.Exists(folder); }
        catch (ArgumentException) { return false; }
    }

    private static IEnumerable<string> FromBrowsers(bool andLastUsed)
    {
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string[] opera = [Path.Combine(roaming, @"Opera Software\Opera Stable"), Path.Combine(roaming, @"Opera Software\Opera GX Stable")];
        foreach (var profile in BrowserCheck.ChromiumProfiles().Select(p => p.Profile).Concat(opera).Concat(opera.Select(o => Path.Combine(o, "Default"))))
            foreach (var folder in Read(Path.Combine(profile, "Preferences"), text => Chromium(text, andLastUsed))) yield return folder;
        foreach (var profile in BrowserCheck.FirefoxProfiles())
            foreach (var folder in Read(Path.Combine(profile, "prefs.js"), Firefox)) yield return folder;
    }

    private static IEnumerable<string> Read(string file, Func<string, IEnumerable<string>> parse)
    {
        if (!File.Exists(file)) return [];
        try
        {
            using var reader = new StreamReader(File.Open(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            return parse(reader.ReadToEnd()).ToList();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return []; } // the usual folders are still covered
    }

    /// <param name="andLastUsed">Also the folder last picked in "Save as".</param>
    public static IEnumerable<string> Chromium(string preferences, bool andLastUsed)
    {
        using var json = JsonDocument.Parse(preferences);
        foreach (var part in andLastUsed ? new[] { "download", "savefile" } : ["download"])
            if (json.RootElement.ValueKind == JsonValueKind.Object && json.RootElement.TryGetProperty(part, out var settings) && settings.ValueKind == JsonValueKind.Object
                && settings.TryGetProperty("default_directory", out var folder) && folder.ValueKind == JsonValueKind.String && folder.GetString() is { Length: > 0 } path)
                yield return path;
    }

    public static IEnumerable<string> Firefox(string preferences)
    {
        // 2 means "the folder I picked"; the picked folder stays in the file when it is no longer used.
        if (!FirefoxOwnFolder().IsMatch(preferences) || FirefoxFolder().Match(preferences) is not { Success: true } match) yield break;
        yield return JsonSerializer.Deserialize<string>(match.Groups[1].Value)!;
    }

    [GeneratedRegex(@"^user_pref\(""browser\.download\.folderList"", 2\);", RegexOptions.Multiline)] private static partial Regex FirefoxOwnFolder();
    [GeneratedRegex(@"^user_pref\(""browser\.download\.dir"", (""(?:[^""\\]|\\.)*"")\);", RegexOptions.Multiline)] private static partial Regex FirefoxFolder();
}
