using System.Text.Json;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.Tests;

public sealed class BrowserTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-browser").FullName;
    public void Dispose() => Directory.Delete(_root, true);

    private static List<Finding> Chrome(string json) => BrowserCheck.ChromiumProfile("Chrome", @"C:\p", JsonDocument.Parse(json).RootElement).ToList();
    private static List<Finding> Extension(string entry) => Chrome("""{"extensions":{"settings":{"abcd":ENTRY}}}""".Replace("ENTRY", entry));

    [Theory]
    [InlineData("""{"location":1,"from_webstore":true,"manifest":{"name":"Store"}}""")]
    [InlineData("""{"location":6,"from_webstore":true}""")]
    [InlineData("""{"location":1,"from_webstore":false,"manifest":{"update_url":"https://edge.microsoft.com/extensionwebstorebase/v1/crx"}}""")]
    [InlineData("""{"location":5,"from_webstore":false,"path":"C:\\Program Files\\Google\\x"}""")] // part of the browser
    [InlineData("""{"location":4,"disable_reasons":1}""")]
    [InlineData("""{"location":4,"disable_reasons":[1]}""")]
    [InlineData("""{"active_bit":true}""")] // leftover without details
    public void Ordinary_extensions_are_not_mentioned(string entry) => Assert.Empty(Extension(entry));

    [Theory]
    [InlineData("""{"location":4,"path":"C:\\Users\\me\\ext","manifest":{"name":"Helper"}}""", "from a folder: Helper")]
    [InlineData("""{"location":3,"from_webstore":false,"path":"abcd\\1.0","manifest":{"name":"__MSG_name__"}}""", "outside the store: abcd")]
    [InlineData("""{"location":1,"manifest":{"name":"Deals","update_url":"https://clients2.google.com.evil.example/crx"}}""", "outside the store: Deals")]
    public void Extensions_that_skipped_the_store_are_shown(string entry, string title)
    {
        var finding = Assert.Single(Extension(entry));
        Assert.Contains(title, finding.Title);
        Assert.Equal(Severity.Review, finding.Severity);
    }

    [Theory]
    [InlineData("{google:baseURL}search?q={searchTerms}", false)]
    [InlineData("https://www.google.co.uk/search?q={searchTerms}", false)]
    [InlineData("https://duckduckgo.com/?q={searchTerms}", false)]
    [InlineData("https://search.great-deals.example/?q={searchTerms}", true)]
    [InlineData("https://google.com.great-deals.example/?q={searchTerms}", true)]
    [InlineData("https://notbing.com/?q={searchTerms}", true)]
    public void Unknown_search_engines_are_shown(string url, bool shown) =>
        Assert.Equal(shown, Chrome("""{"default_search_provider_data":{"template_url_data":{"url":"ADDRESS"}}}""".Replace("ADDRESS", url)).Count == 1);

    [Fact]
    public void Start_page_shows_the_site_but_never_the_private_rest()
    {
        var finding = Assert.Single(Chrome("""{"session":{"restore_on_startup":4,"startup_urls":["https://me.example/inbox?key=hunter2"]}}"""));
        Assert.Contains("me.example", finding.Title);
        Assert.DoesNotContain("hunter2", finding.ToString());
        Assert.Empty(Chrome("""{"session":{"restore_on_startup":1,"startup_urls":["https://me.example/"]}}"""));
    }

    [Fact]
    public void Odd_settings_files_do_no_harm()
    {
        foreach (var json in new[] { "{}", "[]", "1", """{"extensions":{"settings":[]}}""", """{"extensions":{"settings":{"a":7,"b":{"location":"x"}}}}""", """{"session":{"restore_on_startup":4,"startup_urls":[1,null,"::"]}}""" })
            Assert.Empty(Chrome(json));
    }

    [Theory]
    [InlineData("""{"type":"extension","location":"app-profile","active":true,"signedState":2,"id":"a"}""", 0)]
    [InlineData("""{"type":"extension","location":"app-profile","active":true,"signedState":0,"id":"a"}""", 1)]
    [InlineData("""{"type":"extension","location":"app-profile","active":true,"signedState":2,"foreignInstall":true,"id":"a"}""", 1)]
    [InlineData("""{"type":"extension","location":"app-profile","active":false,"signedState":0,"id":"a"}""", 0)]
    [InlineData("""{"type":"theme","location":"app-profile","active":true,"signedState":0,"id":"a"}""", 0)]
    public void Firefox_extensions(string addon, int expected) =>
        Assert.Equal(expected, BrowserCheck.FirefoxProfile(@"C:\p", JsonDocument.Parse($$"""{"addons":[{{addon}}]}""").RootElement).Count());

    [Theory]
    [InlineData("chrome.exe", "", false)]
    [InlineData("chrome.exe", "--profile-directory=\"Profile 2\"", false)]
    [InlineData("msedge.exe", "--app=https://mail.example.com", false)]
    [InlineData("chrome.exe", "--profile-directory=Default --app-id=abcdef", false)]
    [InlineData("notepad.exe", "https://a.example.com", false)]
    [InlineData("chrome.exe", "http://search-deals.example.com/?x=1", true)]
    [InlineData("firefox.exe", "www.search-deals.xyz", true)]
    [InlineData("chrome.exe", @"--load-extension=C:\x", true)]
    [InlineData("chrome.exe", "--proxy-server=127.0.0.1:8080", true)]
    public void Doctored_shortcuts(string program, string arguments, bool shown) =>
        Assert.Equal(shown, BrowserCheck.EvaluateShortcut(@"C:\d\Chrome.lnk", new Shortcut(@"C:\b\" + program, arguments)) is not null);

    private string NewShortcut(string arguments)
    {
        var file = Path.Combine(_root, "Chrome.lnk");
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
        dynamic link = shell.CreateShortcut(file);
        link.TargetPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        link.Arguments = arguments;
        link.Description = "keep me";
        link.Save();
        return file;
    }

    [Fact]
    public void Shortcut_is_cleaned_and_comes_back_byte_for_byte()
    {
        var file = NewShortcut("http://ads.example");
        var before = File.ReadAllBytes(file);
        var vault = new Vault(Path.Combine(_root, "vault"));
        var read = Shortcut.Read(file);
        vault.Apply("x", new ShortcutChange(file, read.Target, read.Arguments));
        Assert.Equal(read with { Arguments = "" }, Shortcut.Read(file));
        vault.Undo(Assert.Single(new Vault(Path.Combine(_root, "vault")).List()));
        Assert.Equal(before, File.ReadAllBytes(file));
    }

    [Fact]
    public void Shortcut_that_changed_is_left_alone()
    {
        var file = NewShortcut("http://ads.example");
        var vault = new Vault(Path.Combine(_root, "vault"));
        var read = Shortcut.Read(file);
        Assert.Throws<FixException>(() => vault.Apply("x", new ShortcutChange(file, read.Target, "something else")));
        var record = vault.Apply("x", new ShortcutChange(file, read.Target, read.Arguments));
        Shortcut.SetArguments(file, "--incognito");
        Assert.Throws<FixException>(() => vault.Undo(record));
        Assert.Equal("--incognito", Shortcut.Read(file).Arguments);
    }

    private CheckContext Ask(Func<byte[], string, bool?> answer, TimeSpan? budget = null, AnswerMemory? memory = null)
    {
        var context = new CheckContext(new SignatureVerifier(), default);
        SecondOpinionCheck.Ask(context, [_root, _root, Path.Combine(_root, "missing"), ""], answer, budget ?? TimeSpan.FromSeconds(20), memory ?? AnswerMemory.None);
        return context;
    }

    [Fact]
    public void Second_opinion_only_speaks_up_for_what_the_antivirus_knows()
    {
        File.WriteAllText(Path.Combine(_root, "bad.js"), "bad");
        File.WriteAllText(Path.Combine(_root, "fine.js"), "fine");
        File.WriteAllText(Path.Combine(_root, "photo.jpg"), "bad");
        File.Copy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), Path.Combine(_root, "signed.exe"));
        var asked = new List<string>();
        var context = Ask((content, name) => { asked.Add(Path.GetFileName(name)); return content.Length == 3; });
        Assert.Equal(["bad.js", "fine.js"], asked.Order());
        var finding = Assert.Single(context.Findings);
        Assert.Equal((Severity.Danger, Path.Combine(_root, "bad.js")), (finding.Severity, finding.Location));
        Assert.IsType<QuarantineChange>(Assert.Single(finding.Fixes));
        Assert.Empty(context.Limitations);
    }

    [Fact]
    public void Second_opinion_that_never_came_is_not_a_pass()
    {
        File.WriteAllText(Path.Combine(_root, "a.js"), "a");
        Assert.Single(Ask((_, _) => null).Limitations);
        Assert.Single(Ask((_, _) => false, TimeSpan.FromSeconds(-1)).Limitations); // out of time
    }

    [Theory]
    [InlineData(@"C:\", true)]
    [InlineData(@"C:\Users\Someone", true)]
    [InlineData(@"C:\Users\Someone\*", true)]
    [InlineData(@"c:\users\someone\appdata\local\temp\", true)]
    [InlineData(@"%USERPROFILE%\Downloads", true)]
    [InlineData(@"C:\ProgramData", true)]
    [InlineData(@"C:\Users\Someone\source\repos", false)]
    [InlineData(@"C:\Users\Someone\AppData\Local\JetBrains\IntelliJIdea2024.3", false)]
    [InlineData(@"C:\Games\Some Game", false)]
    public void Exclusions_that_leave_nothing_guarded(string path, bool whole) => Assert.Equal(whole, PathRules.IsWholeArea(path));

    [Fact]
    public void Switched_off_antivirus_is_named()
    {
        Assert.Contains("Avast Antivirus is installed, but it's switched off", ProtectionCheck.WhyUnguarded(["Windows Defender", "Avast Antivirus"]));
        Assert.Contains("Turn on Microsoft Defender", ProtectionCheck.WhyUnguarded(["Windows Defender"]));
    }
}
