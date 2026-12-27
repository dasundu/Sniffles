using System.Text.RegularExpressions;
using Microsoft.Win32;
using Sniffles.Core.Fixes;

namespace Sniffles.Core;

public sealed record PastedCommand(string Place, string Command, Change? Forget = null);

/// <summary>
/// Fake "I'm not a robot" and "fix this error" pages ask people to press Windows+R (or to click File Explorer's
/// address bar), paste, and press Enter. What they paste fetches malware. Windows remembers what was run there.
/// </summary>
public static partial class PastedCommands
{
    public const string RunBox = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU";
    private const string AddressBar = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths";

    /// <summary>What was typed or pasted, as Windows remembers it.</summary>
    public static IReadOnlyList<PastedCommand> Recent(CheckContext context)
    {
        var found = new List<PastedCommand>();
        foreach (var (path, place) in new[] { (RunBox, "Windows+R"), (AddressBar, "File Explorer's address bar") })
        {
            using var key = RegistryReader.Open(context, RegistryHive.CurrentUser, RegistryView.Registry64, path);
            foreach (var name in key?.GetValueNames() ?? [])
                if (name != "MRUList" && Clean(key!.Text(name)) is { Length: > 0 } command)
                    found.Add(new(place, command, RegistryValueChange.For(RegistryHive.CurrentUser, RegistryView.Registry64, path, key!, name) is { } line ? line with { IsHistory = true } : null));
        }
        return found;
    }

    /// <summary>Windows adds "\1" to the end of what was typed.</summary>
    public static string Clean(string stored) => (stored.EndsWith(@"\1") ? stored[..^2] : stored).Trim();

    /// <summary>
    /// Stricter than for programs that start by themselves: nobody types a hidden window or a "not a robot" remark.
    /// </summary>
    public static Finding? Evaluate(PastedCommand pasted)
    {
        var (place, command, forget) = pasted;
        var text = command.Replace("^", "").Replace("`", ""); // both are ignored by Windows, and used to break up words
        if (!Tool().IsMatch(text)) return null;
        var remote = Remote().IsMatch(text);
        var danger = CommandRules.Check(text) is { Severity: Severity.Danger } || Bait().IsMatch(text) || Hidden().IsMatch(text) || remote && Chained().IsMatch(text);
        if (!danger && !remote) return null;
        // The command is part of the location, so knowing one command doesn't hide the next one.
        return (danger
            ? new Finding(Severity.Danger, "A risky command was run on this PC",
                "Did a website tell you to press Windows+R and paste something, to prove you're not a robot or to fix an error? That's a trick, and this is what you pasted. Open \"I opened something bad\" and follow the steps. If you typed this yourself and know what it does, you're fine.",
                $"{place}: {command}")
            : new Finding(Severity.Review, "A command that uses the internet was run on this PC",
                "If you typed it yourself, fine. If a website or a stranger told you to paste it, open \"I opened something bad\" and follow the steps.",
                $"{place}: {command}")).WithFix(forget);
    }

    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    [GeneratedRegex(@"\b(powershell|pwsh|cmd|mshta|msiexec|curl|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|conhost|forfiles|pcalua|finger|ssh|wt|msbuild)(\.exe)?\b", Options)] private static partial Regex Tool();
    // The second half is a web server dressed up as a network folder.
    [GeneratedRegex(@"\b(https?|ftp):|\\\\[^\\\s]+@(ssl|\d+)", Options)] private static partial Regex Remote();
    [GeneratedRegex(@"not\s+a\s+robot|captcha|\bcloudflare\b|\bverification\b|\bverify\s+(you|that|your|human|id)|\bhuman\b", Options)] private static partial Regex Bait();
    [GeneratedRegex(@"\s[-/]w\w*\s+(h\w*|1)\b", Options)] private static partial Regex Hidden();
    [GeneratedRegex(@"[|&;]", Options)] private static partial Regex Chained();
}
