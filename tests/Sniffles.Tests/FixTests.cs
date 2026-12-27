using System.Diagnostics;
using Microsoft.Win32;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.Tests;

/// <summary>Real changes, but only to things each test made itself. The vault is a temporary folder too.</summary>
public sealed class FixTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-fix").FullName;
    private readonly string _keyPath = $@"Software\SnifflesTests\{Guid.NewGuid():N}";
    private readonly Vault _vault;

    public FixTests() => _vault = new Vault(Path.Combine(_root, "vault"));

    public void Dispose()
    {
        Directory.Delete(_root, true);
        Registry.CurrentUser.DeleteSubKeyTree(_keyPath, false);
        using var parent = Registry.CurrentUser.OpenSubKey(@"Software\SnifflesTests");
        if (parent is { SubKeyCount: 0 }) Registry.CurrentUser.DeleteSubKey(@"Software\SnifflesTests", false);
    }

    private string NewFile(string name, string text = "hello")
    {
        var path = Path.Combine(_root, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    private (RegistryKey Key, RegistryValueChange Change) NewValue(string value)
    {
        var key = Registry.CurrentUser.CreateSubKey(_keyPath);
        key.SetValue("App", value, RegistryValueKind.ExpandString);
        return (key, RegistryValueChange.For(RegistryHive.CurrentUser, RegistryView.Registry64, _keyPath, key, "App")!);
    }

    [Fact]
    public void Startup_entry_goes_and_comes_back_exactly()
    {
        var (key, change) = NewValue(@"%TEMP%\a.exe -x");
        _vault.Apply("App", change);
        Assert.Null(key.GetValue("App"));

        // From disk, as after a restart of the app.
        _vault.Undo(Assert.Single(new Vault(Path.Combine(_root, "vault")).List()));
        Assert.Equal(@"%TEMP%\a.exe -x", key.GetValue("App", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
        Assert.Equal(RegistryValueKind.ExpandString, key.GetValueKind("App"));
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void Startup_entry_that_changed_is_left_alone()
    {
        var (key, change) = NewValue("old");
        key.SetValue("App", "new", RegistryValueKind.ExpandString);
        Assert.Throws<FixException>(() => _vault.Apply("App", change));
        Assert.Equal("new", key.GetValue("App"));
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void Undo_never_replaces_a_newer_startup_entry()
    {
        var (key, change) = NewValue("old");
        var record = _vault.Apply("App", change);
        key.SetValue("App", "newer");
        Assert.Throws<FixException>(() => _vault.Undo(record));
        Assert.Equal("newer", key.GetValue("App"));
        Assert.Single(_vault.List());
    }

    [Fact]
    public void File_is_quarantined_and_restored()
    {
        var file = NewFile(@"sub\bad.exe");
        var record = _vault.Apply("bad", new QuarantineChange(file, false));
        Assert.False(File.Exists(file));
        Directory.Delete(Path.GetDirectoryName(file)!); // undo must cope with the folder being gone
        _vault.Undo(record);
        Assert.Equal("hello", File.ReadAllText(file));
    }

    [Fact]
    public void Folder_is_quarantined_and_restored()
    {
        var file = NewFile(@"kit\inner\a.txt");
        var record = _vault.Apply("kit", new QuarantineChange(Path.Combine(_root, "kit"), true));
        Assert.False(Directory.Exists(Path.Combine(_root, "kit")));
        _vault.Undo(record);
        Assert.Equal("hello", File.ReadAllText(file));
    }

    [Fact]
    public void Undo_never_overwrites_a_newer_file()
    {
        var file = NewFile("bad.exe");
        var record = _vault.Apply("bad", new QuarantineChange(file, false));
        File.WriteAllText(file, "newer");
        Assert.Throws<FixException>(() => _vault.Undo(record));
        Assert.Equal("newer", File.ReadAllText(file));
        File.Delete(file);
        _vault.Undo(record);
        Assert.Equal("hello", File.ReadAllText(file));
    }

    [Fact]
    public void A_running_program_is_closed_first()
    {
        var file = Path.Combine(_root, "running.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), file);
        using var process = Process.Start(new ProcessStartInfo(file, "-n 60 127.0.0.1") { CreateNoWindow = true })!;
        try
        {
            _vault.Apply("running", new QuarantineChange(file, false));
            Assert.True(process.WaitForExit(3000));
            Assert.False(File.Exists(file));
        }
        finally { if (!process.HasExited) process.Kill(); }
    }

    [Fact]
    public void A_locked_file_is_reported_and_nothing_is_left_behind()
    {
        var file = NewFile("locked.exe");
        using (File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))
            Assert.Throws<FixException>(() => _vault.Apply("locked", new QuarantineChange(file, false)));
        Assert.True(File.Exists(file));
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void Paths_through_a_link_are_refused()
    {
        NewFile(@"real\a.exe");
        var link = Path.Combine(_root, "link");
        // A junction, because unlike a symbolic link it needs no administrator rights.
        using (var make = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{Path.Combine(_root, "real")}\"") { CreateNoWindow = true })!) make.WaitForExit();
        Assert.True(Directory.Exists(link));
        Assert.Throws<FixException>(() => _vault.Apply("a", new QuarantineChange(Path.Combine(link, "a.exe"), false)));
        Assert.True(File.Exists(Path.Combine(_root, "real", "a.exe")));
        Directory.Delete(link); // only the link
    }

    [Fact]
    public void Important_places_can_never_be_moved()
    {
        string Special(Environment.SpecialFolder f) => Environment.GetFolderPath(f);
        var local = Special(Environment.SpecialFolder.LocalApplicationData);
        foreach (var folder in new[]
        {
            @"C:\", Special(Environment.SpecialFolder.Windows), Environment.SystemDirectory, Special(Environment.SpecialFolder.UserProfile),
            Path.GetDirectoryName(Special(Environment.SpecialFolder.UserProfile))!, local, local + "\\", Path.Combine(local, "x", ".."), Path.Combine(local, "Temp"),
            Path.Combine(local, @"Microsoft\Windows"), Special(Environment.SpecialFolder.ApplicationData), Special(Environment.SpecialFolder.ProgramFiles),
            Special(Environment.SpecialFolder.CommonApplicationData), Special(Environment.SpecialFolder.MyDocuments), AppContext.BaseDirectory, @"\\server\share\x", "relative",
        })
            if (folder != AppContext.BaseDirectory || QuarantineRules.IsInside(Environment.ProcessPath!, folder))
                Assert.True(QuarantineRules.Refusal(folder, true) is not null, folder);

        Assert.NotNull(QuarantineRules.Refusal(Path.Combine(Environment.SystemDirectory, "svchost.exe"), false));
        Assert.NotNull(QuarantineRules.Refusal(Environment.ProcessPath!, false));
        // The real malware's folders must still be movable.
        Assert.Null(QuarantineRules.Refusal(Path.Combine(local, @"Corsair\Device Controller Helper"), true));
        Assert.Null(QuarantineRules.Refusal(Path.Combine(local, @"Microsoft\Windows\INetCache\HealthCheckService"), true));
    }

    [Fact]
    public void Folders_with_many_files_are_refused()
    {
        for (var i = 0; i <= QuarantineRules.MaxEntries; i++) NewFile($@"big\{i}.txt", "");
        Assert.Throws<FixException>(() => _vault.Apply("big", new QuarantineChange(Path.Combine(_root, "big"), true)));
    }

    [Fact]
    public void Hosts_loses_only_the_bad_lines_and_keeps_later_edits_on_undo()
    {
        const string good = "# caf\u00e9 comment\r\n127.0.0.1 localhost\n127.0.0.1\tgen-webserver.internal # helper\r\n";
        var path = Path.Combine(_root, "hosts");
        File.WriteAllText(path, good + "203.0.113.7 a.test www.a.test\r\n203.0.113.7 b.test\r\n0.0.0.0 www.malwarebytes.com ads.test", System.Text.Encoding.Latin1);
        File.SetAttributes(path, FileAttributes.ReadOnly);

        var findings = HostsCheck.Evaluate(File.ReadAllLines(path), path).ToList();
        Assert.Equal(2, findings.Count);
        var records = findings.Select(f => _vault.Apply(f.Title, Assert.Single(f.Fixes))).ToList();
        Assert.Equal(good + "0.0.0.0 ads.test\r\n", File.ReadAllText(path, System.Text.Encoding.Latin1));

        File.AppendAllText(path, "127.0.0.1 added-later.test\r\n");
        foreach (var record in records) _vault.Undo(record);
        var text = File.ReadAllText(path, System.Text.Encoding.Latin1);
        Assert.StartsWith(good, text);
        Assert.Contains("added-later.test", text);
        Assert.Equal(2, HostsCheck.Evaluate(File.ReadAllLines(path), path).Count());
        Assert.Contains("203.0.113.7 www.a.test", text);
    }

    [Fact]
    public void A_refused_change_leaves_no_undo_entry_and_no_damage()
    {
        var path = NewFile("hosts", "203.0.113.7 a.test\r\n");
        var change = new HostsChange(path, [new HostsEntry("203.0.113.7", "a.test")]);
        using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read)) // others may read but not write
            Assert.Throws<FixException>(() => _vault.Apply("hosts", change));
        Assert.Equal("203.0.113.7 a.test\r\n", File.ReadAllText(path));
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void Task_is_turned_off_and_on()
    {
        var name = $"SnifflesTest-{Guid.NewGuid():N}";
        int Run(string arguments)
        {
            using var p = Process.Start(new ProcessStartInfo("schtasks.exe", arguments) { CreateNoWindow = true })!;
            p.WaitForExit();
            return p.ExitCode;
        }
        // Set for years ahead, and it would only print the Windows version.
        Assert.Equal(0, Run($"/create /tn {name} /tr \"cmd.exe /c ver\" /sc monthly /mo 12 /st 03:00"));
        try
        {
            var change = new TaskChange("\\" + name);
            var record = _vault.Apply(name, change);
            Assert.False(change.IsEnabled());
            _vault.Undo(record);
            Assert.True(change.IsEnabled());
        }
        finally { Assert.Equal(0, Run($"/delete /tn {name} /f")); }
        Assert.Throws<FixException>(() => _vault.Apply(name, new TaskChange("\\" + name)));
    }

    [Fact]
    public void Dangerous_files_get_a_quarantine_button_and_windows_tools_do_not()
    {
        var file = NewFile("bad.exe"); // under the Temp folder, which counts as a hiding place
        var finding = AutoStart.EvaluateFile("x", file, file, new SignatureVerifier());
        Assert.Equal(Severity.Danger, finding?.Severity);
        Assert.IsType<QuarantineChange>(Assert.Single(finding!.Fixes));

        var encoded = AutoStart.Evaluate("Startup entry", "x", "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", new SignatureVerifier());
        Assert.Equal(Severity.Danger, encoded?.Severity);
        Assert.Empty(encoded!.Fixes); // powershell itself is genuine
    }

    [Fact]
    public void Only_saved_installers_may_leave_the_windows_folder()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.Null(QuarantineRules.Refusal(Path.Combine(windows, @"Installer\9df471.msi"), false));
        Assert.True(new QuarantineChange(Path.Combine(windows, @"Installer\9df471.msi"), false).NeedsAdministrator);
        foreach (var path in new[] { @"Installer\a.dll", @"Installer\sub\a.msi", @"System32\a.msi", @"Installer\..\System32\a.msi" })
            Assert.NotNull(QuarantineRules.Refusal(Path.Combine(windows, path), false));
        Assert.NotNull(QuarantineRules.Refusal(Path.Combine(windows, "Installer"), true));
    }

    [Fact]
    public void Delete_for_good_removes_the_item_but_never_what_a_link_points_to()
    {
        var precious = NewFile(@"precious\keep.txt");
        File.SetAttributes(NewFile(@"kit\a.exe"), FileAttributes.ReadOnly);
        using (var make = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(_root, "kit", "link")}\" \"{Path.GetDirectoryName(precious)}\"") { CreateNoWindow = true })!) make.WaitForExit();
        var record = _vault.Apply("kit", new QuarantineChange(Path.Combine(_root, "kit"), true));
        _vault.DeleteForGood(record);
        Assert.Empty(_vault.List());
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(_root, "vault")));
        Assert.Equal("hello", File.ReadAllText(precious));
    }

    [Fact]
    public void Only_quarantined_items_can_be_deleted()
    {
        var (_, change) = NewValue("a");
        var record = _vault.Apply("App", change);
        Assert.Throws<FixException>(() => _vault.DeleteForGood(record));
        Assert.Single(_vault.List());
    }

    [Fact]
    public void Ignored_findings_stay_ignored_but_serious_ones_never_are()
    {
        var file = Path.Combine(_root, "ignored.json");
        var review = new Finding(Severity.Review, "App", "why", @"C:\a.exe");
        new IgnoreList(file).Add(review);
        new IgnoreList(file).Add(review with { Title = "Other", Severity = Severity.Danger });
        var list = new IgnoreList(file);
        Assert.True(list.Hides(review));
        Assert.False(list.Hides(review with { Severity = Severity.Danger }));
        Assert.False(list.Hides(review with { Location = @"C:\b.exe" }));
        Assert.False(list.Hides(review with { Why = "It changed after it was signed." }));
        list.Remove(Assert.Single(list.Items));
        Assert.Empty(new IgnoreList(file).Items);
        File.WriteAllText(file, "broken");
        Assert.Empty(new IgnoreList(file).Items);
    }

    [Fact]
    public void Services_that_exist_or_not_are_told_apart()
    {
        Assert.False(ServiceChange.For("EventLog", 2)!.IsOff());
        Assert.Throws<FixException>(() => _vault.Apply("x", new ServiceChange("Sniffles \"no\\such", "Manual")));
        Assert.Null(ServiceChange.For("BootDriver", 0));
    }

    [Fact]
    public void A_damaged_record_does_not_hide_the_others()
    {
        _vault.Apply("a", new QuarantineChange(NewFile("a.exe"), false));
        File.WriteAllText(Path.Combine(_root, "vault", "broken.json"), "{ not json");
        Assert.Single(_vault.List());
    }
}
