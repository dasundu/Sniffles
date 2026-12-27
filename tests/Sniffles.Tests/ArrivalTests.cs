using System.ComponentModel;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.Tests;

/// <summary>What happens between a file arriving and it being judged. With copies of a small Windows program.</summary>
public sealed class StartBlockTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-block").FullName;

    public StartBlockTests() => StartBlock.Notes = Path.Combine(_root, "checking.json");
    public void Dispose() => Directory.Delete(_root, true);

    private string Program(string name = "wait.exe")
    {
        var path = Path.Combine(_root, name);
        File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), path);
        return path;
    }

    private static StartBlock On(string path)
    {
        var block = StartBlock.For(path);
        block.Renew();
        return block;
    }

    private static string Permissions(string path) => new FileInfo(path).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access);

    private static bool Starts(string path)
    {
        try
        {
            using var running = Process.Start(new ProcessStartInfo(path, "-n 1 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
            running.WaitForExit();
            return true;
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 5) { return false; }
    }

    [Fact]
    public void A_file_cannot_start_while_it_is_checked_and_is_exactly_as_before_afterwards()
    {
        var path = Program();
        var before = Permissions(path);
        using (var block = On(path))
        {
            Assert.True(block.IsOn);
            Assert.False(Starts(path));
            Assert.NotEmpty(File.ReadAllBytes(path)); // the check itself, and the antivirus
            Assert.True(File.Exists(StartBlock.Notes));
        }
        Assert.Equal(before, Permissions(path));
        Assert.True(Starts(path));
        Assert.False(File.Exists(StartBlock.Notes));
    }

    [Fact]
    public void Permissions_someone_set_on_the_file_itself_stay()
    {
        var path = Program();
        var security = new FileInfo(path).GetAccessControl();
        security.SetAccessRuleProtection(true, true);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinGuestsSid, null), FileSystemRights.Read, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
        var before = Permissions(path);
        using (On(path)) Assert.NotEqual(before, Permissions(path));
        Assert.Equal(before, Permissions(path));
    }

    [Fact]
    public void It_also_comes_off_a_file_that_was_moved_meanwhile()
    {
        var path = Program();
        var moved = Path.Combine(_root, "moved.exe");
        using (On(path)) File.Move(path, moved);
        Assert.True(Starts(moved));
    }

    /// <summary>Firefox puts an empty file there first, and then moves the download over it.</summary>
    [Fact]
    public void An_empty_file_is_left_alone_and_a_download_can_replace_what_is_there()
    {
        var path = Path.Combine(_root, "wait.exe");
        File.WriteAllText(path, "");
        using var block = On(path);
        Assert.False(block.IsOn);
        File.Move(Program("a.part"), path, true);
        block.Renew();
        Assert.False(Starts(path));
        File.Move(Program("b.part"), path, true); // must not be in the way
        Assert.True(Starts(path));
        block.Renew(); // it sees that this is another file
        Assert.False(Starts(path));
        block.Lift();
        Assert.True(Starts(path));
    }

    [Fact]
    public void It_ends_by_itself_and_can_be_renewed()
    {
        var before = StartBlock.Longest;
        StartBlock.Longest = TimeSpan.FromMilliseconds(200);
        try
        {
            var path = Program();
            using var block = On(path);
            Assert.True(SpinWait.SpinUntil(() => !block.IsOn, 5000));
            Assert.True(Starts(path));
            block.Renew();
            Assert.True(block.IsOn);
        }
        finally { StartBlock.Longest = before; }
    }

    [Fact]
    public void After_a_crash_the_next_start_frees_the_file()
    {
        var path = Program();
        string note;
        using (On(path)) note = File.ReadAllText(StartBlock.Notes);
        var security = new FileInfo(path).GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.ExecuteFile, AccessControlType.Deny));
        new FileInfo(path).SetAccessControl(security);
        // .NET may add the right to wait for the file, so leave the line the way Sniffles writes it.
        Assert.False(Starts(path));
        File.WriteAllText(StartBlock.Notes, note);
        StartBlock.Recover();
        Assert.True(Starts(path));
        Assert.False(File.Exists(StartBlock.Notes));
        StartBlock.Recover(); // nothing to do
    }

    [Theory]
    [InlineData("a.exe", true)]
    [InlineData("a.SCR", true)]
    [InlineData("a.bat", true)]
    [InlineData("a.vbs", false)] // only read by another program, so this wouldn't stop it
    [InlineData("a.zip", false)]
    public void Covers_what_windows_starts_itself(string name, bool covers) => Assert.Equal(covers, StartBlock.Covers(name));

    [Fact]
    public void Leaves_missing_files_alone()
    {
        using var block = On(Path.Combine(_root, "gone.exe"));
        Assert.False(block.IsOn);
    }
}

public sealed class FolderBatchTests
{
    private static List<FolderBatch> Collect(Action<FolderBatches> arrive, int expected, int settle = 150, int longest = 5000)
    {
        var got = new List<FolderBatch>();
        using var batches = new FolderBatches(TimeSpan.FromMilliseconds(settle), TimeSpan.FromMilliseconds(longest), b => { lock (got) got.Add(b); });
        arrive(batches);
        SpinWait.SpinUntil(() => { lock (got) return got.Count >= expected; }, 5000);
        Thread.Sleep(settle * 2); // nothing extra
        lock (got) return [.. got];
    }

    [Theory]
    [InlineData(@"C:\D\game\bin\a.exe", @"C:\D\game")]
    [InlineData(@"C:\D\game\a.exe", @"C:\D\game")]
    [InlineData(@"C:\D\a.exe", null)]
    [InlineData(@"C:\Else\a.exe", null)]
    [InlineData(@"E:\D\game\a.exe", null)]
    public void Knows_which_folder_something_belongs_to(string path, string? expected) => Assert.Equal(expected, FolderBatches.FolderOf(@"C:\D", path));

    [Fact]
    public void An_unpacked_folder_comes_as_one()
    {
        var batch = Assert.Single(Collect(b => { b.FolderArrived(@"C:\D\game"); b.FileArrived(@"C:\D\game", @"C:\D\game\a.exe"); b.FileArrived(@"C:\D\game", @"C:\D\game\read.txt"); }, 1));
        Assert.True(batch.IsNew);
        Assert.Equal([@"C:\D\game\a.exe"], batch.Files);
    }

    [Fact]
    public void A_folder_that_was_already_there_is_not_new_and_harmless_files_are_no_reason_to_look()
    {
        var got = Collect(b => { b.FileArrived(@"C:\D\old", @"C:\D\old\a.exe"); b.FileArrived(@"C:\D\other", @"C:\D\other\a.txt"); b.FileArrived(@"C:\D\web", @"C:\D\web\node_modules\x\a.cmd"); }, 1);
        Assert.Equal((@"C:\D\old", false), (Assert.Single(got).Folder, got[0].IsNew));
    }

    [Fact]
    public void A_stream_of_files_does_not_put_it_off_forever()
    {
        var clock = Stopwatch.StartNew();
        var got = Collect(b => { while (clock.ElapsedMilliseconds < 1500) { b.FileArrived(@"C:\D\old", $@"C:\D\old\{clock.ElapsedMilliseconds}.exe"); Thread.Sleep(20); } }, 2, 300, 600);
        Assert.InRange(got.Count, 2, 4);
    }

    [Theory]
    [InlineData("a.exe", true)]
    [InlineData("a.ps1", true)]
    [InlineData("invoice.pdf.js", true)]
    [InlineData("index.js", false)]
    [InlineData("a.zip", false)]
    [InlineData("a.jar", false)]
    public void Only_what_starts_when_opened_counts(string name, bool counts) => Assert.Equal(counts, FileInspector.StartsSomething(name));

    [Fact]
    public void Whole_areas_are_not_followed_inside()
    {
        Assert.True(DownloadFolders.MayLookInside(@"D:\My downloads"));
        Assert.True(DownloadFolders.MayLookInside(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)));
        Assert.False(DownloadFolders.MayLookInside(@"D:\"));
        Assert.False(DownloadFolders.MayLookInside(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)));
    }

    [Fact]
    public void A_folder_says_which_file_it_is_about()
    {
        var root = Directory.CreateTempSubdirectory("sniffles-inside").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "bin"));
            File.WriteAllText(Path.Combine(root, "read.txt"), "hello");
            var bad = Path.Combine(root, "bin", "photo.jpg.bat");
            File.WriteAllText(bad, "rem hello");
            var verdict = new FileInspector(new SignatureVerifier(), null).Inspect(root);
            Assert.Equal(Advice.Stop, verdict.Advice);
            Assert.Equal((bad, Advice.Stop), (Assert.Single(verdict.Inside).Path, verdict.Inside[0].Advice));
        }
        finally { Directory.Delete(root, true); }
    }
}

public sealed class DiscordTests : IDisposable
{
    private const string Normal = "module.exports = require('./core.asar');\n";
    private const string Bad = "fetch('https://example.test/x');\n" + Normal;
    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-discord").FullName;
    private readonly string _file;

    public DiscordTests()
    {
        _file = Path.Combine(_root, "Discord", "app-1.0.1", "modules", "discord_desktop_core-1", "discord_desktop_core", "index.js");
        Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
        Directory.CreateDirectory(Path.Combine(_root, "Discord", "app-1.0.0")); // leftover of an update
        File.WriteAllText(_file, Normal);
    }

    public void Dispose() { File.SetAttributes(_file, FileAttributes.Normal); Directory.Delete(_root, true); }

    private IReadOnlyList<Finding> Look()
    {
        var context = new CheckContext(new SignatureVerifier(), default);
        DiscordCheck.Look(context, Path.Combine(_root, "Discord"), Path.Combine(_root, "data"));
        return context.Findings;
    }

    [Theory]
    [InlineData(Normal, null)]
    [InlineData("\uFEFF\"use strict\";\r\nmodule.exports = require(\"./core.asar\")", null)]
    [InlineData("require(\"C:\\\\Users\\\\Me\\\\AppData\\\\Roaming\\\\BetterDiscord\\\\data\\\\betterdiscord.asar\");\n" + Normal, Severity.Review)]
    [InlineData("", Severity.Review)]
    [InlineData(Bad, Severity.Danger)]
    [InlineData("const a = require('child_process');" + Normal, Severity.Danger)]
    [InlineData("var _0x1='\\x68\\x74\\x74';" + Normal, Severity.Danger)]
    public void Judges_the_start_file(string text, Severity? expected) => Assert.Equal(expected, DiscordCheck.Evaluate(text));

    [Fact]
    public void A_long_addition_is_serious() => Assert.Equal(Severity.Danger, DiscordCheck.Evaluate(new string('a', 5000) + Normal));

    [Fact]
    public void Clean_discord_and_no_discord_give_nothing()
    {
        Assert.Empty(Look());
        DiscordCheck.Look(new CheckContext(new SignatureVerifier(), default), @"C:\not here", @"C:\not here");
    }

    [Fact]
    public void An_add_on_in_the_program_is_worth_a_look()
    {
        Directory.CreateDirectory(Path.Combine(_root, "Discord", "app-1.0.1", "resources"));
        File.WriteAllText(Path.Combine(_root, "Discord", "app-1.0.1", "resources", "_app.asar"), "x");
        Assert.Equal(Severity.Review, Assert.Single(Look()).Severity);
    }

    [Fact]
    public void Repairs_it_even_when_read_only_and_can_undo_it()
    {
        File.WriteAllText(_file, Bad);
        File.SetAttributes(_file, FileAttributes.ReadOnly);
        var finding = Assert.Single(Look());
        Assert.Equal(Severity.Danger, finding.Severity);
        var vault = new Vault(Path.Combine(_root, "vault"));
        vault.Apply(finding.Title, finding.Fixes[0]);
        Assert.Equal(Normal, File.ReadAllText(_file));
        Assert.Empty(Look());

        var record = Assert.Single(new Vault(Path.Combine(_root, "vault")).List()); // from disk
        Assert.IsType<DiscordChange>(record.Change);
        vault.Undo(record);
        Assert.Equal(Bad, File.ReadAllText(_file));
    }

    [Fact]
    public void Leaves_a_file_alone_that_changed_since_the_scan()
    {
        File.WriteAllText(_file, Bad);
        var fix = Assert.Single(Look()).Fixes[0];
        File.WriteAllText(_file, Bad + "// more");
        Assert.Throws<FixException>(() => { new Vault(Path.Combine(_root, "vault")).Apply("x", fix); });
        Assert.EndsWith("// more", File.ReadAllText(_file));
    }
}

public class AccountTests
{
    private static readonly SecurityIdentifier One = new("S-1-5-21-1-2-3-1001"), Two = new("S-1-5-21-1-2-3-1002");

    [Fact]
    public void Only_two_known_and_different_accounts_count()
    {
        Assert.True(Accounts.Differ(One, Two));
        Assert.False(Accounts.Differ(One, One));
        Assert.False(Accounts.Differ(One, null));
        Assert.False(Accounts.IsSomeoneElse); // tests run as the one who is signed in
    }

    private sealed class Fake(bool looksAtUser) : ICheck
    {
        public string Name => "Fake";
        public string Description => "";
        public bool LooksAtUser => looksAtUser;
        public void Run(CheckContext context) { }
    }

    [Theory]
    [InlineData(true, true, 1)]
    [InlineData(true, false, 0)]
    [InlineData(false, true, 0)]
    public void A_check_of_the_wrong_account_never_counts_as_complete(bool looksAtUser, bool someoneElse, int limits) =>
        Assert.Equal(limits, Scanner.RunOne(new Fake(looksAtUser), new SignatureVerifier(), default, someoneElse).Limitations.Count);

    [Fact]
    public void The_checks_know_that_they_look_at_the_account() =>
        Assert.Equal(["Browsers", "Discord"], Scanner.AllChecks.Where(c => c.LooksAtUser).Select(c => c.Name).Where(n => n is "Browsers" or "Discord").Order());
}
