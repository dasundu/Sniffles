using System.Text.RegularExpressions;

namespace Sniffles.Core;

/// <summary>A command split into the program it starts and the rest.</summary>
public sealed partial record CommandLine(string Raw, string? Executable, string Arguments)
{
    /// <summary>
    /// Windows accepts unquoted paths with spaces, so "C:\Program Files\App\a.exe -x" is ambiguous.
    /// Like Windows, try each longer prefix until one is a real file.
    /// </summary>
    public static CommandLine Parse(string raw, Func<string, string?>? locate = null)
    {
        locate ??= Locate;
        var text = Normalize(raw);
        if (text.Length == 0) return new CommandLine(raw, null, "");

        if (text[0] == '"')
        {
            var end = text.IndexOf('"', 1);
            if (end < 0) end = text.Length;
            return new CommandLine(raw, locate(text[1..end]), end < text.Length ? text[(end + 1)..].Trim() : "");
        }

        for (var i = text.IndexOf(' '); ; i = text.IndexOf(' ', i + 1))
        {
            var candidate = i < 0 ? text : text[..i];
            if (locate(candidate) is { } found) return new CommandLine(raw, found, i < 0 ? "" : text[i..].Trim());
            if (i < 0) return new CommandLine(raw, null, text);
        }
    }

    /// <summary>The path to show when the program could not be found.</summary>
    public string BestGuess
    {
        get
        {
            var text = Normalize(Raw);
            var match = ProgramPath().Match(text);
            return match.Success ? match.Groups[1].Value : text;
        }
    }

    private static string Normalize(string raw)
    {
        var text = Environment.ExpandEnvironmentVariables(raw.Trim());
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (text.StartsWith(@"\??\")) text = text[4..];
        if (text.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) text = windows + text[11..];
        else if (text.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) text = windows + @"\" + text;
        return text;
    }

    public static string? Locate(string candidate)
    {
        if (candidate.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return null;
        try
        {
            if (Path.IsPathFullyQualified(candidate)) return ExistingFile(candidate);
            if (candidate.Contains('\\') || candidate.Contains('/')) return null;
            var folders = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries);
            return folders.Prepend(Environment.SystemDirectory)
                .Select(f => ExistingFile(Path.Combine(f.Trim('"'), candidate)))
                .FirstOrDefault(f => f is not null);
        }
        catch (ArgumentException) { return null; }
    }

    private static string? ExistingFile(string path) =>
        File.Exists(path) ? Path.GetFullPath(path) : File.Exists(path + ".exe") ? Path.GetFullPath(path + ".exe") : null;

    [GeneratedRegex(@"^""?(.+?\.(?:exe|com|scr|cmd|bat|dll|sys|vbs|js|ps1))(?=""|\s|,|$)", RegexOptions.IgnoreCase)]
    private static partial Regex ProgramPath();
}
