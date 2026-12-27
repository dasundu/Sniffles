using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

/// <summary>Adware in browsers: extensions from outside the store, a swapped search engine, and doctored shortcuts.</summary>
public sealed partial class BrowserCheck : ICheck
{
    public string Name => "Browsers";
    public string Description => "Is something sitting in your browser that you didn't invite?";
    public bool LooksAtUser => true;

    private static readonly (string Browser, Environment.SpecialFolder Root, string Path)[] Chromium =
    [
        ("Chrome", Environment.SpecialFolder.LocalApplicationData, @"Google\Chrome\User Data"),
        ("Edge", Environment.SpecialFolder.LocalApplicationData, @"Microsoft\Edge\User Data"),
        ("Brave", Environment.SpecialFolder.LocalApplicationData, @"BraveSoftware\Brave-Browser\User Data"),
        ("Vivaldi", Environment.SpecialFolder.LocalApplicationData, @"Vivaldi\User Data"),
    ];

    internal static IEnumerable<(string Browser, string Profile)> ChromiumProfiles() =>
        from b in Chromium
        let data = Path.Combine(Environment.GetFolderPath(b.Root), b.Path)
        where Directory.Exists(data)
        from profile in Directory.EnumerateDirectories(data)
        select (b.Browser, profile);

    internal static IEnumerable<string> FirefoxProfiles()
    {
        var firefox = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Mozilla\Firefox\Profiles");
        return Directory.Exists(firefox) ? Directory.EnumerateDirectories(firefox) : [];
    }

    public void Run(CheckContext context)
    {
        foreach (var (browser, profile) in ChromiumProfiles())
            // The same settings are split over two files, and which one has what differs per browser version.
            foreach (var file in new[] { "Preferences", "Secure Preferences" })
                Read(context, Path.Combine(profile, file), json => ChromiumProfile(browser, profile, json));

        foreach (var profile in FirefoxProfiles())
            Read(context, Path.Combine(profile, "extensions.json"), json => FirefoxProfile(profile, json));

        foreach (var folder in ShortcutFolders().Where(Directory.Exists))
            foreach (var file in Directory.EnumerateFiles(folder, "*.lnk", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true }))
            {
                context.Count();
                try { context.Add(EvaluateShortcut(file, Shortcut.Read(file))); }
                catch (Exception e) when (e is COMException or IOException or UnauthorizedAccessException) { } // broken shortcut
            }
    }

    private static void Read(CheckContext context, string file, Func<JsonElement, IEnumerable<Finding>> evaluate)
    {
        if (!File.Exists(file)) return;
        context.Count();
        try
        {
            using var stream = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var json = JsonDocument.Parse(stream);
            foreach (var finding in evaluate(json.RootElement).ToList()) context.Add(finding);
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            context.Limit("Some browser settings couldn't be read. Close your browsers and check again.");
        }
    }

    // How Chromium numbers the ways an extension can arrive. 5 and 10 are parts of the browser itself, and 7 and 9
    // come from a policy, which has its own check.
    private const int Unpacked = 4, CommandLineFlag = 8;
    private static readonly int[] Ordinary = [1, 2, 3, 6];

    public static IEnumerable<Finding> ChromiumProfile(string browser, string profile, JsonElement root)
    {
        if (Get(root, "extensions", "settings") is { ValueKind: JsonValueKind.Object } settings)
            foreach (var extension in settings.EnumerateObject())
            {
                var entry = extension.Value;
                if (Number(Get(entry, "location")) is not { } location || IsDisabled(entry)) continue;
                var folder = Text(Get(entry, "path"));
                if (!Path.IsPathFullyQualified(folder)) folder = Path.Combine(profile, "Extensions", folder.Length > 0 ? folder : extension.Name);
                var name = Text(Get(entry, "manifest", "name"));
                if (name.Length == 0 || name.StartsWith("__MSG_")) name = extension.Name;

                if (location is Unpacked or CommandLineFlag)
                    yield return new Finding(Severity.Review, $"{browser} extension from a folder: {name}",
                        $"It was loaded straight from a folder, so no store ever checked it. Developers do this with their own extensions. If that's not you, remove it: {browser} menu > Extensions.",
                        folder, extension.Name);
                else if (Ordinary.Contains(location) && Get(entry, "from_webstore")?.ValueKind != JsonValueKind.True && !IsStore(Text(Get(entry, "manifest", "update_url"))))
                    yield return new Finding(Severity.Review, $"{browser} extension from outside the store: {name}",
                        $"Another program put it there, or it came from a website. If you don't remember adding it, remove it: {browser} menu > Extensions.",
                        folder, extension.Name);
            }

        var search = Get(root, "default_search_provider_data", "template_url_data");
        if (search is { } engine && Uri.TryCreate(Text(Get(engine, "url")).Replace("{google:baseURL}", "https://www.google.com/"), UriKind.Absolute, out var url)
            && url.Scheme.StartsWith("http") && !KnownSearch().IsMatch(url.Host))
            yield return new Finding(Severity.Review, $"{browser} searches with {url.Host}",
                $"I don't know this search engine. Adware likes to swap yours for its own. If you didn't pick it, change it: {browser} menu > Settings > Search engine.",
                profile, Text(Get(engine, "short_name")));

        // 4 means "open these pages". Only the site is shown: the rest of an address can be private.
        if (Number(Get(root, "session", "restore_on_startup")) == 4 && Get(root, "session", "startup_urls") is { ValueKind: JsonValueKind.Array } pages)
            foreach (var page in pages.EnumerateArray())
                if (Uri.TryCreate(Text(page), UriKind.Absolute, out var start) && start.Scheme.StartsWith("http"))
                    yield return new Finding(Severity.Info, $"{browser} opens {start.Host} when it starts",
                        $"Fine if you chose it. If not, change it: {browser} menu > Settings > On startup.", profile);
    }

    private static bool IsDisabled(JsonElement entry) =>
        Number(Get(entry, "state")) == 0
        || Get(entry, "disable_reasons") is { } reasons && (Number(reasons) > 0 || reasons.ValueKind == JsonValueKind.Array && reasons.GetArrayLength() > 0);

    private static bool IsStore(string updateUrl) => Uri.TryCreate(updateUrl, UriKind.Absolute, out var url)
        && url.Host is "clients2.google.com" or "edge.microsoft.com" or "extensionupdater.api.cdp.microsoft.com";

    public static IEnumerable<Finding> FirefoxProfile(string profile, JsonElement root)
    {
        if (Get(root, "addons") is not { ValueKind: JsonValueKind.Array } addons) yield break;
        foreach (var addon in addons.EnumerateArray())
        {
            if (Text(Get(addon, "type")) != "extension" || Text(Get(addon, "location")) != "app-profile" && Get(addon, "foreignInstall")?.ValueKind != JsonValueKind.True) continue;
            if (Get(addon, "active")?.ValueKind != JsonValueKind.True) continue;
            var name = Text(Get(addon, "defaultLocale", "name")) is { Length: > 0 } n ? n : Text(Get(addon, "id"));
            var unsigned = Number(Get(addon, "signedState")) is <= 0;
            if (!unsigned && Get(addon, "foreignInstall")?.ValueKind != JsonValueKind.True) continue;
            yield return new Finding(Severity.Review, $"Firefox extension from outside the store: {name}",
                (unsigned ? "Mozilla never checked it. " : "Another program put it there. ") + "If you don't remember adding it, remove it: Firefox menu > Add-ons and themes.",
                profile, Text(Get(addon, "id")));
        }
    }

    public static Finding? EvaluateShortcut(string file, Shortcut shortcut)
    {
        if (!Browser().IsMatch(Path.GetFileName(shortcut.Target)) || shortcut.Arguments.Trim().Length == 0) return null;
        var risky = RiskyFlag().Match(shortcut.Arguments);
        var why = risky.Success
                ? $"It starts your browser with \"{risky.Value}\". That can load an extension, reroute your traffic or switch off protection. Developers do it on purpose; adware does it to you."
            : !AppMode().IsMatch(shortcut.Arguments) && WebAddress().IsMatch(shortcut.Arguments)
                ? "It opens a web page of its own every time you start your browser. If you didn't make it do that, something else did."
            : null;
        return why is null ? null : new Finding(Severity.Review, $"Doctored browser shortcut: {Path.GetFileNameWithoutExtension(file)}", why, file, $"{shortcut.Target} {shortcut.Arguments}")
            .WithFix(new ShortcutChange(file, shortcut.Target, shortcut.Arguments));
    }

    private static IEnumerable<string> ShortcutFolders() =>
        new[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.CommonDesktopDirectory, Environment.SpecialFolder.StartMenu, Environment.SpecialFolder.CommonStartMenu }
            .Select(f => Environment.GetFolderPath(f))
            .Append(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Internet Explorer\Quick Launch")); // taskbar pins live here

    private static JsonElement? Get(JsonElement element, params string[] path)
    {
        foreach (var part in path)
            if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(part, out element)) return null;
        return element;
    }
    private static string Text(JsonElement? element) => element is { ValueKind: JsonValueKind.String } text ? text.GetString()! : "";
    private static int? Number(JsonElement? element) => element is { ValueKind: JsonValueKind.Number } n && n.TryGetInt32(out var value) ? value : null;

    [GeneratedRegex(@"(^|\.)(google(\.[a-z]{2,3}){1,2}|bing\.com|duckduckgo\.com|ecosia\.org|yahoo\.(com|co\.jp)|brave\.com|startpage\.com|qwant\.com|baidu\.com|yandex\.(com|ru)|naver\.com|kagi\.com|perplexity\.ai|chatgpt\.com|wikipedia\.org|you\.com|mojeek\.com|seznam\.cz)$", RegexOptions.IgnoreCase)]
    private static partial Regex KnownSearch();
    [GeneratedRegex(@"^(chrome|msedge|brave|firefox|opera|vivaldi|iexplore)\.exe$", RegexOptions.IgnoreCase)] private static partial Regex Browser();
    [GeneratedRegex(@"--(load-extension|proxy-server|proxy-pac-url|disable-web-security|host-resolver-rules|ignore-certificate-errors|remote-debugging-port)\b", RegexOptions.IgnoreCase)] private static partial Regex RiskyFlag();
    [GeneratedRegex(@"--app(-id)?=", RegexOptions.IgnoreCase)] private static partial Regex AppMode();
    [GeneratedRegex(@"https?://|(^|[\s""])(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|info|biz|xyz|site|online|top|click|ru|cn)\b", RegexOptions.IgnoreCase)] private static partial Regex WebAddress();
}
