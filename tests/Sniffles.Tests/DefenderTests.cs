using System.Text.Json;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.Tests;

public sealed class DefenderFactAttribute : FactAttribute
{
    public DefenderFactAttribute()
    {
        if (!Scanner.IsAdministrator || Environment.GetEnvironmentVariable("SNIFFLES_DEFENDER") != "1")
            Skip = "Needs an administrator terminal, SNIFFLES_DEFENDER=1, and someone to switch Periodic scanning on when another antivirus is in charge.";
    }
}

public sealed class DefenderTests
{
    [Fact]
    public void Exceptions_get_a_button_that_survives_the_vault()
    {
        foreach (var (kind, item) in new[] { (ExceptionKind.Path, @"C:\Games\Old"), (ExceptionKind.Process, "java.exe"), (ExceptionKind.Extension, "iso") })
        {
            var fix = Assert.IsType<DefenderExceptionChange>(Assert.Single(ProtectionCheck.EvaluateException(item, kind, false, false).Fixes));
            Assert.True(fix.NeedsAdministrator);
            Assert.Equal(fix, JsonSerializer.Deserialize<Change>(JsonSerializer.Serialize<Change>(fix)));
        }
    }

    [Fact]
    public void Asking_whether_defender_is_awake_never_fails() => Assert.Null(Record.Exception(() => DefenderExceptions.IsAwake()));

    [DefenderFact]
    public void Exception_goes_and_comes_back()
    {
        // A place that doesn't exist, so nothing goes unguarded.
        const string place = @"C:\sniffles-test\nothing";
        Assert.True(SpinWait.SpinUntil(() => { Thread.Sleep(200); return DefenderExceptions.IsAwake(); }, TimeSpan.FromMinutes(8)));
        var others = DefenderExceptions.Saved(ExceptionKind.Path);
        ChangeRecord? record = null;
        try
        {
            DefenderExceptions.Change("Add", ExceptionKind.Path, place);
            record = Vault.Current.Apply("Test", new DefenderExceptionChange(ExceptionKind.Path, place));
            Assert.Equal(others, DefenderExceptions.Saved(ExceptionKind.Path));
            Vault.Current.Undo(record);
            Assert.Contains(place, DefenderExceptions.Saved(ExceptionKind.Path));
        }
        finally
        {
            if (DefenderExceptions.Has(ExceptionKind.Path, place)) DefenderExceptions.Change("Remove", ExceptionKind.Path, place);
            if (Directory.Exists(Vault.MachineFolder) && !Directory.EnumerateFileSystemEntries(Vault.MachineFolder).Any()) Directory.Delete(Vault.MachineFolder);
        }
        Assert.Equal(others, DefenderExceptions.Saved(ExceptionKind.Path));
        Assert.DoesNotContain(Vault.Current.List(), r => r.Id == record!.Id);
    }
}
