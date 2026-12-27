using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.Tests;

public sealed class SecondDriveFactAttribute : FactAttribute
{
    public SecondDriveFactAttribute()
    {
        if (Path.GetPathRoot(AppContext.BaseDirectory) == Path.GetPathRoot(Path.GetTempPath())) Skip = "Needs the tests and the Temp folder on different drives.";
    }
}

/// <summary>Real changes, but only to things each test made itself.</summary>
public sealed class CleanUpTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-clean").FullName;
    // On the drive of the project, which on a developer's PC is often another one than Temp.
    private readonly string _other = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, $"other-{Guid.NewGuid():N}")).FullName;
    private readonly string _keyPath = $@"Software\SnifflesTests\{Guid.NewGuid():N}";
    private readonly Vault _vault;

    public CleanUpTests() => _vault = new Vault(Path.Combine(_root, "vault"));

    public void Dispose()
    {
        Directory.Delete(_root, true);
        Directory.Delete(_other, true);
        Registry.CurrentUser.DeleteSubKeyTree(_keyPath, false);
    }

    private static string NewFile(string path, string text = "hello")
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    private HijackChange Hijack(RegistryKey key, string name, string value, string? normal)
    {
        key.SetValue(name, value, RegistryValueKind.ExpandString);
        return HijackChange.For(RegistryHive.CurrentUser, RegistryView.Registry64, _keyPath, key, name, normal, "Test.")!;
    }

    private static CheckResult Result(params Finding[] findings) => new("x", "", 1, findings, [], default);

    [Theory]
    [InlineData("explorer.exe")]
    [InlineData("")]
    [InlineData(null)]
    public void Hijacked_setting_goes_back_to_normal_and_can_be_undone(string? normal)
    {
        using var key = Registry.CurrentUser.CreateSubKey(_keyPath);
        var change = Hijack(key, "Shell", @"%TEMP%\evil.exe", normal);
        Assert.False(change.IsSettled());
        _vault.Apply("Shell", change);
        Assert.Equal(normal, key.GetValue("Shell"));
        Assert.True(change.IsSettled());

        _vault.Undo(Assert.Single(new Vault(Path.Combine(_root, "vault")).List()));
        Assert.Equal(@"%TEMP%\evil.exe", key.GetValue("Shell", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
        Assert.Equal(RegistryValueKind.ExpandString, key.GetValueKind("Shell"));
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void A_setting_that_changed_in_between_is_left_alone()
    {
        using var key = Registry.CurrentUser.CreateSubKey(_keyPath);
        var change = Hijack(key, "Shell", "a.exe", "explorer.exe");
        key.SetValue("Shell", "b.exe");
        Assert.Throws<FixException>(() => _vault.Apply("Shell", change));
        Assert.Equal("b.exe", key.GetValue("Shell"));

        var record = _vault.Apply("Shell", Hijack(key, "Shell", "a.exe", "explorer.exe"));
        key.SetValue("Shell", "company.exe");
        Assert.Throws<FixException>(() => _vault.Undo(record));
        Assert.Equal("company.exe", key.GetValue("Shell"));
    }

    [Fact]
    public void Only_signed_debuggers_from_their_own_folder_get_the_benefit_of_the_doubt()
    {
        var signatures = new SignatureVerifier();
        var signed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe");
        Assert.True(LogonHijackCheck.IsDebugger("taskmgr.exe", $"\"{signed}\"", signatures));
        Assert.False(LogonHijackCheck.IsDebugger("sethc.exe", $"\"{signed}\"", signatures)); // can be started from the locked screen
        Assert.False(LogonHijackCheck.IsDebugger("avastui.exe", "svchost.exe", signatures)); // blocks a program
        Assert.False(LogonHijackCheck.IsDebugger("a.exe", @"C:\nowhere\missing.exe", signatures));
        Assert.False(LogonHijackCheck.IsDebugger("a.exe", NewFile(Path.Combine(_other, "unsigned.exe")), signatures));
    }

    [Fact]
    public void Trigger_settings_survive_the_vault_with_their_types()
    {
        // Made in memory only; it is never given to Windows.
        using var definition = new ManagementClass(WmiTriggerChange.Scope, "CommandLineEventConsumer", null);
        using var before = definition.CreateInstance();
        before["Name"] = "Sniffles \"test\"";
        before["CommandLineTemplate"] = "cmd.exe /c ver";
        before["KillTimeout"] = 45u;
        before["RunInteractively"] = true;
        var link = new Dictionary<string, string> { ["Filter"] = "__EventFilter.Name=\"x\"" };
        Change change = new WmiTriggerChange("CommandLineEventConsumer", "Sniffles \"test\"", WmiTriggerChange.Read(before), [link]);

        var read = Assert.IsType<WmiTriggerChange>(JsonSerializer.Deserialize<Change>(JsonSerializer.Serialize(change)));
        Assert.Equal(link, Assert.Single(read.Links));
        using var after = definition.CreateInstance();
        WmiTriggerChange.Fill(after, read.Values);
        Assert.Equal(WmiTriggerChange.Read(before), WmiTriggerChange.Read(after));
        Assert.Equal(45u, after["KillTimeout"]);
        Assert.Equal(true, after["RunInteractively"]);
    }

    [Theory]
    [InlineData("CommandLineEventConsumer.Name=\"a\"", true)]
    [InlineData(@"\\.\root\subscription:CommandLineEventConsumer.Name=""a""", true)]
    [InlineData(@"\\PC\ROOT\subscription:commandlineeventconsumer.Name=""a""", true)]
    [InlineData("CommandLineEventConsumer.Name=\"ab\"", false)]
    [InlineData("LogFileEventConsumer.Name=\"a\"", false)]
    public void Links_belong_to_exactly_one_trigger(string reference, bool expected) =>
        Assert.Equal(expected, WmiTriggerChange.IsLinkTo(reference, "CommandLineEventConsumer", "a"));

    [SecondDriveFact]
    public void Folder_on_another_drive_is_locked_away_and_comes_back_exactly()
    {
        var kit = Path.Combine(_other, "kit");
        NewFile(Path.Combine(kit, @"inner\a.txt"));
        Directory.CreateDirectory(Path.Combine(kit, "empty"));
        File.WriteAllText(Path.Combine(kit, @"inner\a.txt:note"), "came from the internet");
        File.SetAttributes(Path.Combine(kit, @"inner\a.txt"), FileAttributes.ReadOnly | FileAttributes.Hidden);
        var precious = NewFile(Path.Combine(_other, @"precious\keep.txt"));
        using (var make = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(kit, "link")}\" \"{Path.GetDirectoryName(precious)}\"") { CreateNoWindow = true })!) make.WaitForExit();
        File.SetAttributes(kit, FileAttributes.Hidden | FileAttributes.Directory);

        var record = _vault.Apply("kit", new QuarantineChange(kit, true));
        Assert.Equal(ChangeState.Done, _vault.StateOf(record));
        Assert.Equal(precious, Assert.Single(Directory.EnumerateFileSystemEntries(_other, "*", SearchOption.AllDirectories), File.Exists));
        Assert.Equal("hello", File.ReadAllText(precious));

        _vault.Undo(record);
        Assert.Equal("hello", File.ReadAllText(Path.Combine(kit, @"inner\a.txt")));
        Assert.Equal("came from the internet", File.ReadAllText(Path.Combine(kit, @"inner\a.txt:note")));
        Assert.True(File.GetAttributes(Path.Combine(kit, @"inner\a.txt")).HasFlag(FileAttributes.ReadOnly | FileAttributes.Hidden));
        Assert.True(File.GetAttributes(kit).HasFlag(FileAttributes.Hidden));
        Assert.True(Directory.Exists(Path.Combine(kit, "empty")));
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(_root, "vault")));
        Assert.DoesNotContain(Directory.EnumerateFileSystemEntries(_other), e => e.Contains(".sniffles-"));
        File.SetAttributes(Path.Combine(kit, @"inner\a.txt"), FileAttributes.Normal);
        Assert.False(Path.Exists(Path.Combine(kit, "link"))); // links hold nothing and are left out between drives
    }

    [SecondDriveFact]
    public void A_file_on_another_drive_that_cannot_be_deleted_stays_exactly_where_it_was()
    {
        // A library that is in use may get another name, but can't be deleted. Windows' own move then leaves it and says all is well.
        var file = Path.Combine(_other, "loaded.dll");
        File.Copy(Path.Combine(Environment.SystemDirectory, "version.dll"), file);
        var library = NativeLibrary.Load(file);
        try
        {
            Assert.Throws<FixException>(() => _vault.Apply("loaded", new QuarantineChange(file, false)));
            Assert.Equal(file, Assert.Single(Directory.EnumerateFileSystemEntries(_other)));
            Assert.Empty(_vault.List());
            Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(_root, "vault")));
        }
        finally { NativeLibrary.Free(library); }
        _vault.Undo(_vault.Apply("loaded", new QuarantineChange(file, false)));
        Assert.True(File.Exists(file));
    }

    [SecondDriveFact]
    public void A_power_cut_halfway_loses_nothing()
    {
        var file = Path.Combine(_other, "bad.exe");
        var record = _vault.Apply("bad", new QuarantineChange(NewFile(file), false));
        var storage = Path.Combine(_root, "vault", record.Id.ToString("N"));
        // As if it stopped while copying: renamed, half a copy, nothing in the vault yet.
        File.Move(Path.Combine(storage, "item"), $"{file}.sniffles-{record.Id:N}");
        File.WriteAllText(Path.Combine(storage, "part"), "he");
        Assert.Equal(ChangeState.Done, _vault.StateOf(record));
        _vault.Undo(record);
        Assert.Equal("hello", File.ReadAllText(file));
        Assert.Equal(file, Assert.Single(Directory.EnumerateFileSystemEntries(_other)));
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void An_item_that_vanished_from_the_vault_is_noticed()
    {
        var record = _vault.Apply("bad", new QuarantineChange(NewFile(Path.Combine(_root, "bad.exe")), false));
        Assert.Equal(ChangeState.Done, _vault.StateOf(record));
        File.Delete(Path.Combine(_root, "vault", record.Id.ToString("N"), "item"));
        Assert.Equal(ChangeState.Missing, _vault.StateOf(record));
        _vault.Undo(record);
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void Clean_up_does_everything_serious_and_nothing_else()
    {
        using var key = Registry.CurrentUser.CreateSubKey(_keyPath);
        var kit = Path.Combine(_root, "kit");
        var inside = NewFile(Path.Combine(kit, "inside.exe"));
        var locked = NewFile(Path.Combine(_root, "locked.exe"));
        var odd = NewFile(Path.Combine(_root, "odd.exe"));
        Finding Serious(string title, params Change[] fixes) => new(Severity.Danger, title, "", title) { Fixes = fixes };
        var file = Serious("file", new QuarantineChange(inside, false));
        var results = new[]
        {
            Result(file, Serious("locked", new QuarantineChange(locked, false)), Serious("same", new QuarantineChange(inside.ToUpperInvariant(), false))),
            Result(new Finding(Severity.Review, "odd", "", "") { Fixes = [new QuarantineChange(odd, false)] }, Serious("no antivirus")),
            Result(Serious("folder", new QuarantineChange(kit, true)), Serious("shell", Hijack(key, "Shell", "bad", "explorer.exe")),
                Serious("pasted", new RegistryValueChange(RegistryHive.CurrentUser, RegistryView.Registry64, _keyPath, "a", "x", RegistryValueKind.String) { IsHistory = true })),
        };

        var steps = CleanUp.Plan(results);
        Assert.Equal(["shell", "folder", "file", "locked"], steps.Select(s => s.Finding.Title));

        IReadOnlyList<CleanUpOutcome> outcomes;
        using (File.Open(locked, FileMode.Open, FileAccess.Read, FileShare.None)) outcomes = CleanUp.Run(_vault, steps);
        Assert.Equal("locked", Assert.Single(outcomes, o => o.Problem is not null).Step.Finding.Title);
        Assert.Equal("explorer.exe", key.GetValue("Shell"));
        Assert.False(Directory.Exists(kit));
        Assert.True(File.Exists(locked));
        Assert.True(File.Exists(odd));
        Assert.Equal(2, _vault.List().Count); // the file went along with its folder

        foreach (var record in _vault.List()) _vault.Undo(record);
        Assert.True(File.Exists(inside));
        Assert.Equal("bad", key.GetValue("Shell"));
    }

    [Fact]
    public void Clean_up_closes_what_runs_before_it_removes_what_starts_it()
    {
        using var key = Registry.CurrentUser.CreateSubKey(_keyPath);
        var file = Path.Combine(_root, "running.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), file);
        using var process = Process.Start(new ProcessStartInfo(file, "-n 60 127.0.0.1") { CreateNoWindow = true })!;
        try
        {
            var finding = new Finding(Severity.Danger, "x", "", "x") { Fixes = [Hijack(key, "Shell", file, null), new QuarantineChange(file, false)] };
            var wasClosed = false;
            var outcomes = CleanUp.Run(_vault, CleanUp.Plan([Result(finding)]), step => wasClosed |= step.Change is HijackChange && process.WaitForExit(0));
            Assert.True(wasClosed);
            Assert.All(outcomes, o => Assert.Null(o.Problem));
        }
        finally { if (!process.HasExited) process.Kill(); }
    }

    [Fact]
    public void What_comes_back_is_recognised()
    {
        var bad = new Finding(Severity.Danger, "a", "why", "here");
        var keys = new[] { CleanUp.Key(bad) };
        Assert.Equal("a", Assert.Single(CleanUp.CameBack(keys, [Result(bad with { Why = "other words" }, bad with { Location = "there" })])).Title);
        Assert.Empty(CleanUp.CameBack(keys, [Result(bad with { Severity = Severity.Review })]));

        var now = new DateTime(2026, 12, 27, 12, 0, 0);
        Assert.False(new CleanedUp(now.AddMinutes(-5), false, []).IsDue(now, now.AddDays(-1)));
        Assert.True(new CleanedUp(now.AddMinutes(-10), false, []).IsDue(now, now.AddDays(-1)));
        Assert.False(new CleanedUp(now.AddMinutes(-10), true, []).IsDue(now, now.AddDays(-1)));
        Assert.True(new CleanedUp(now.AddMinutes(-10), true, []).IsDue(now, now.AddMinutes(-2)));

        var file = Path.Combine(_root, "state.json");
        new AppState(file).CleanedUp = new CleanedUp(now, true, ["a\nhere"]);
        new AppState(file).LastCheckup = now;
        Assert.Equal("a\nhere", Assert.Single(new AppState(file).CleanedUp!.Keys));
        new AppState(file).CleanedUp = null;
        Assert.Null(new AppState(file).CleanedUp);
    }

    [Fact]
    public void A_short_antivirus_pause_goes_unmentioned()
    {
        var notice = new GuardNotice();
        bool?[] looks = [true, false, true, false, null, false, false, false, true, false, false];
        Assert.Equal([false, false, false, false, false, true, false, false, false, false, true], looks.Select(notice.Look));
        Assert.NotNull(ProtectionCheck.Guard().Name);
    }

    [Fact]
    public void Defender_exceptions_say_what_is_going_on()
    {
        var kept = NewFile(Path.Combine(_root, "tool.exe"));
        Assert.False(ProtectionCheck.IsGone(kept));
        Assert.True(ProtectionCheck.IsGone(Path.Combine(_root, "old")));
        Assert.True(ProtectionCheck.IsGone($@"{_root}\xC:\Users\y")); // two paths glued together
        foreach (var unknown in new[] { "java.exe", "exe", @"C:\Users\*\Downloads\nothing", @"\\server\share\x", @"%NoSuchThing%\x", FreeDrive() + @":\games" })
            Assert.False(ProtectionCheck.IsGone(unknown), unknown);

        var gone = ProtectionCheck.EvaluateException(@"C:\Games\Old", ExceptionKind.Path, false, true);
        Assert.Contains("nothing there any more", gone.Why);
        Assert.Contains("Another antivirus", gone.Hint);
        var whole = ProtectionCheck.EvaluateException(@"C:\Users\someone", ExceptionKind.Path, true, false);
        Assert.Equal((Severity.Danger, ""), (whole.Severity, whole.Hint));
        Assert.Equal(Severity.Review, ProtectionCheck.EvaluateException(@"C:\Users\someone", ExceptionKind.Path, false, false).Severity);
    }

    private static char FreeDrive() => Enumerable.Range('A', 26).Select(c => (char)c).Last(c => !Directory.Exists($@"{c}:\"));
}
