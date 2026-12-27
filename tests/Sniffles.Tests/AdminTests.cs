using System.Diagnostics;
using System.Management;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.Tests;

public sealed class AdminFactAttribute : FactAttribute
{
    public AdminFactAttribute()
    {
        if (!Scanner.IsAdministrator) Skip = "Needs an administrator terminal.";
    }
}

/// <summary>
/// The changes only an administrator can make, on the real system and through the real vault. Each test makes its
/// own harmless item, and puts the PC back even when it fails.
/// </summary>
public sealed class AdminTests : IDisposable
{
    private const string Service = "SnifflesTestService", RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", RunName = "SnifflesTest";
    private static readonly string Hosts = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
    private static readonly string Installer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"Installer\sniffles-test.msi");
    private readonly List<ChangeRecord> _made = [];

    public void Dispose()
    {
        if (!Scanner.IsAdministrator) return;
        foreach (var record in Vault.Current.List().Where(r => _made.Any(m => m.Id == r.Id)))
        {
            if (Vault.CanDelete(record)) Vault.Current.DeleteForGood(record);
            else Vault.Current.Undo(record);
        }
        File.Delete(Installer);
        using var run = Registry.LocalMachine.OpenSubKey(RunKey, true);
        run!.DeleteValue(RunName, false);
        Sc("delete", Service);
        Registry.LocalMachine.DeleteSubKeyTree(Exit, false);
        foreach (var type in new[] { WmiTriggerChange.LinkClass, "LogFileEventConsumer", "__EventFilter" })
            foreach (var item in Triggers(type)) item.Delete();
        if (Directory.Exists(Vault.MachineFolder) && !Directory.EnumerateFileSystemEntries(Vault.MachineFolder).Any()) Directory.Delete(Vault.MachineFolder);
    }

    private const string Exit = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\sniffles-test.exe";

    private static List<ManagementObject> Triggers(string type)
    {
        using var searcher = new ManagementObjectSearcher(WmiTriggerChange.Scope, $"SELECT * FROM {type}");
        return searcher.Get().Cast<ManagementObject>().Where(t => t.Path.RelativePath.Contains("SnifflesTest")).ToList();
    }

    private static int Sc(params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("sc.exe", arguments) { CreateNoWindow = true, RedirectStandardOutput = true })!;
        process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode;
    }

    private ChangeRecord Apply(Change change)
    {
        var record = Vault.Current.Apply("Test", change);
        _made.Add(record);
        return record;
    }

    private static Finding Find(ICheck check, string text) =>
        Assert.Single(Scanner.RunOne(check, new SignatureVerifier(), default).Findings, f => f.Title.Contains(text) || f.Location.Contains(text));

    private static object? StartMode() => Registry.GetValue($@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\{Service}", "Start", null);

    [AdminFact]
    public void Startup_entry_for_all_users()
    {
        using var run = Registry.LocalMachine.OpenSubKey(RunKey, true)!;
        run.SetValue(RunName, @"C:\sniffles-test\missing.exe");
        var record = Apply(Assert.Single(Find(new StartupCheck(), RunName).Fixes));
        Assert.Null(run.GetValue(RunName));
        Vault.Current.Undo(record);
        Assert.Equal(@"C:\sniffles-test\missing.exe", run.GetValue(RunName));
    }

    [AdminFact]
    public void Hijacked_setting_for_all_users()
    {
        // For a program that doesn't exist, and without the switch that makes Windows use it, so it does nothing.
        using (var key = Registry.LocalMachine.CreateSubKey(Exit)) key.SetValue("MonitorProcess", @"C:\sniffles-test\missing.exe");
        var record = Apply(Assert.Single(Find(new LogonHijackCheck(), "sniffles-test.exe").Fixes));
        using var now = Registry.LocalMachine.OpenSubKey(Exit)!;
        Assert.Null(now.GetValue("MonitorProcess"));
        Vault.Current.Undo(record);
        Assert.Equal(@"C:\sniffles-test\missing.exe", now.GetValue("MonitorProcess"));
    }

    [AdminFact]
    public void Hidden_trigger_and_its_link_go_and_come_back()
    {
        // The harmless kind that writes a line in a text file, waiting for the year 1990.
        ManagementObject Make(string type, params (string Name, object Value)[] values)
        {
            using var definition = new ManagementClass(WmiTriggerChange.Scope, type, null);
            var item = definition.CreateInstance();
            foreach (var (name, value) in values) item[name] = value;
            item.Put();
            return item;
        }
        using var filter = Make("__EventFilter", ("Name", "SnifflesTest"), ("QueryLanguage", "WQL"), ("EventNamespace", @"root\cimv2"),
            ("Query", "SELECT * FROM __InstanceModificationEvent WITHIN 86400 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Year = 1990"));
        using var trigger = Make("LogFileEventConsumer", ("Name", "SnifflesTest \"quoted\""), ("Filename", Path.Combine(Path.GetTempPath(), "sniffles-test.log")), ("Text", "never"), ("MaximumFileSize", 65536ul));
        using var link = Make(WmiTriggerChange.LinkClass, ("Filter", filter.Path.RelativePath), ("Consumer", trigger.Path.RelativePath));

        var before = WmiTriggerChange.Read(Assert.Single(Triggers("LogFileEventConsumer")));
        var change = WmiTriggerChange.For(Assert.Single(Triggers("LogFileEventConsumer")));
        Assert.Single(change.Links);
        var record = Apply(change);
        Assert.Empty(Triggers("LogFileEventConsumer"));
        Assert.Empty(Triggers(WmiTriggerChange.LinkClass));
        Assert.True(change.IsSettled());

        Vault.Current.Undo(Vault.Current.List().Single(r => r.Id == record.Id));
        Assert.Equal(before, WmiTriggerChange.Read(Assert.Single(Triggers("LogFileEventConsumer"))));
        Assert.Single(Triggers(WmiTriggerChange.LinkClass));
    }

    [AdminFact]
    public void What_is_in_use_waits_for_the_restart_and_can_be_called_off()
    {
        static string[] Moves() => Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations", null) as string[] ?? [];
        var file = Path.Combine(Path.GetTempPath(), "sniffles-test-busy.txt");
        File.WriteAllText(file, "busy");
        try
        {
            var before = Moves();
            using (File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                var record = Apply(new QuarantineChange(file, false));
                Assert.Equal(ChangeState.Waiting, Vault.Current.StateOf(record));
                Assert.True(Vault.Current.IsWaiting(file));
                Assert.Equal(before, Moves().Take(before.Length)); // what others had planned is still there
                Assert.Throws<FixException>(() => Vault.Current.DeleteForGood(record));
                // The place it would go to disappears, so Windows can't move it any more.
                Vault.Current.Undo(record);
                Assert.False(Vault.Current.IsWaiting(file));
                Assert.False(Directory.Exists(Path.Combine(Vault.MachineFolder, record.Id.ToString("N"))));
            }
            Assert.Equal("busy", File.ReadAllText(file));
        }
        finally { File.Delete(file); }
    }

    [AdminFact]
    public void Service_whose_file_is_gone()
    {
        Assert.Equal(0, Sc("create", Service, "binPath=", @"C:\sniffles-test\missing.exe", "start=", "auto"));
        var record = Apply(Assert.Single(Find(new ServiceCheck(), Service).Fixes));
        Assert.Equal(4, StartMode());
        Vault.Current.Undo(record);
        Assert.Equal(2, StartMode());
    }

    [AdminFact]
    public void Running_service_is_stopped()
    {
        // The old RPC Locator: part of Windows, does nothing, and runs under any name.
        Assert.Equal(0, Sc("create", Service, "binPath=", Path.Combine(Environment.SystemDirectory, "Locator.exe"), "start=", "demand"));
        Assert.Equal(0, Sc("start", Service));
        var record = Apply(ServiceChange.For(Service, StartMode())!);
        Assert.Equal(4, StartMode());
        Assert.NotEqual(0, Sc("start", Service)); // disabled services refuse to start
        Assert.True(SpinWait.SpinUntil(() => { Thread.Sleep(100); return Process.GetProcessesByName("Locator").Length == 0; }, 5000));
        Vault.Current.Undo(record);
        Assert.Equal(3, StartMode());
    }

    [AdminFact]
    public void Hosts_file_keeps_every_other_byte()
    {
        var original = File.ReadAllBytes(Hosts);
        var attributes = File.GetAttributes(Hosts);
        try
        {
            File.SetAttributes(Hosts, attributes & ~FileAttributes.ReadOnly);
            File.AppendAllText(Hosts, (original.Length > 0 && original[^1] != '\n' ? "\r\n" : "") + "203.0.113.7 sniffles-test.example\r\n");
            var change = new HostsChange(Hosts, [new HostsEntry("203.0.113.7", "sniffles-test.example")]);
            var record = Apply(change);
            Assert.Equal(original, File.ReadAllBytes(Hosts).Take(original.Length));
            Assert.DoesNotContain("sniffles-test", File.ReadAllText(Hosts));
            Vault.Current.Undo(record);
            Assert.Contains("203.0.113.7 sniffles-test.example", File.ReadAllText(Hosts));
        }
        finally
        {
            File.WriteAllBytes(Hosts, original);
            File.SetAttributes(Hosts, attributes);
        }
        Assert.Equal(original, File.ReadAllBytes(Hosts));
    }

    [AdminFact]
    public void Saved_installer_can_be_put_back_or_deleted_for_good()
    {
        File.WriteAllText(Installer, "not a real installer");
        var record = Apply(QuarantineChange.For(Installer, false)!);
        Assert.False(File.Exists(Installer));
        Vault.Current.Undo(record);
        Assert.Equal("not a real installer", File.ReadAllText(Installer));
        Vault.Current.DeleteForGood(Apply(QuarantineChange.For(Installer, false)!));
        Assert.False(File.Exists(Installer));
        Assert.DoesNotContain(Vault.Current.List(), r => r.Change is QuarantineChange c && c.Path == Installer);
    }

    [AdminFact]
    public void Other_programs_cannot_change_the_administrator_vault()
    {
        Directory.CreateDirectory(Vault.MachineFolder);
        var trusted = new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid, WellKnownSidType.CreatorOwnerSid };
        var writers = new DirectoryInfo(Vault.MachineFolder).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(r => r.AccessControlType == AccessControlType.Allow)
            .Where(r => ((int)r.FileSystemRights & unchecked((int)0x500D0156)) != 0) // write, delete, change permissions, generic write or all
            .Select(r => (SecurityIdentifier)r.IdentityReference)
            .Where(s => !trusted.Any(s.IsWellKnown) && s.Value != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"); // Windows itself
        Assert.Empty(writers);
    }
}
