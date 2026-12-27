using System.Text.RegularExpressions;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

/// <summary>
/// Discord starts a small text file of its own every time. Stealers add their code there, because it then runs inside
/// Discord and gets the new sign-in even after the password was changed. No program shows up anywhere else.
/// </summary>
public sealed partial class DiscordCheck : ICheck
{
    private static readonly string[] Versions = ["Discord", "DiscordPTB", "DiscordCanary"];

    public string Name => "Discord";
    public string Description => "Has anyone been tinkering with your Discord app?";
    public bool LooksAtUser => true;

    public void Run(CheckContext context)
    {
        var (local, roaming) = (Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        foreach (var version in Versions) Look(context, Path.Combine(local, version), Path.Combine(roaming, version.ToLowerInvariant()));
    }

    /// <param name="program">Where Discord is installed.</param>
    /// <param name="data">Where versions of some years ago kept the same file.</param>
    public static void Look(CheckContext context, string program, string data)
    {
        foreach (var app in Folders(program, "app-*"))
        {
            foreach (var module in Folders(Path.Combine(app, "modules"), "discord_desktop_core*")) Starter(context, Path.Combine(module, "discord_desktop_core", "index.js"), program);
            context.Count();
            var resources = Path.Combine(app, "resources");
            // What add-ons such as Vencord leave: the real one renamed, or a folder that goes before it.
            if (File.Exists(Path.Combine(resources, "_app.asar")) || Directory.Exists(Path.Combine(resources, "app")) || Directory.Exists(Path.Combine(resources, "app.asar")))
                context.Add(new Finding(Severity.Review, "Your Discord app has an add-on built in",
                    "Something else runs together with Discord and can see everything in it. Did you install an add-on such as Vencord? Then that's it. If not, remove Discord in Settings > Apps and install it again from discord.com.",
                    resources) { SettingsPage = "ms-settings:appsfeatures" });
        }
        foreach (var old in Folders(data, "*.*.*")) Starter(context, Path.Combine(old, "modules", "discord_desktop_core", "index.js"), program);
    }

    private static IEnumerable<string> Folders(string folder, string pattern) => Directory.Exists(folder) ? Directory.GetDirectories(folder, pattern) : [];

    private static void Starter(CheckContext context, string file, string program)
    {
        if (!File.Exists(file)) return;
        context.Count();
        try
        {
            var text = File.ReadAllText(file);
            if (Evaluate(text) is { } severity)
                context.Add((severity == Severity.Danger
                    ? new Finding(severity, "Discord was changed to run extra code",
                        "Every time you open Discord, this code runs inside it. That's how stealers take over an account again and again, even after you change your password. Repair it here first. Then change your Discord password, because that also signs out whoever got in.", file)
                    : new Finding(severity, "Something was added to your Discord app",
                        "Discord starts something else along with itself. Did you install an add-on such as BetterDiscord? Then that's it. If not, repair it and change your Discord password.", file))
                    .WithFix(new DiscordChange(file, program, DiscordChange.Fingerprint(text))));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { context.Limit("I couldn't read one of Discord's files."); }
    }

    /// <summary>Null when it is as Discord made it: one line that starts the real app.</summary>
    public static Severity? Evaluate(string text) =>
        Original().IsMatch(text) ? null : text.Length > 4000 || Suspicious().IsMatch(text) ? Severity.Danger : Severity.Review;

    [GeneratedRegex(@"^\uFEFF?\s*(['""]use strict['""];?\s*)?module\.exports\s*=\s*require\(\s*['""]\./core\.asar['""]\s*\);?\s*$")] private static partial Regex Original();
    // Going online, starting programs, hiding what it says, or reading where sign-ins are kept.
    [GeneratedRegex(@"https?:|webhook|child_process|\beval\s*\(|\bFunction\s*\(|\bfetch\s*\(|XMLHttpRequest|fromCharCode|Buffer\.from|\batob\s*\(|\\x[0-9a-f]{2}|\\u00[0-9a-f]{2}|leveldb|process\.env|\btoken", RegexOptions.IgnoreCase)] private static partial Regex Suspicious();
}
