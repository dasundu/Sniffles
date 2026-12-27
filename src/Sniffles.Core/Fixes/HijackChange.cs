using Microsoft.Win32;

namespace Sniffles.Core.Fixes;

/// <summary>Puts one Windows setting that something took over back to normal.</summary>
/// <param name="Normal">What Windows has there itself. Null when the setting normally doesn't exist.</param>
/// <param name="Effect">What the user will notice, in one sentence.</param>
public sealed record HijackChange(RegistryHive Hive, RegistryView View, string Key, string Name, string Value, RegistryValueKind Kind, string? Normal, string Effect) : Change
{
    public override string Label => "Put back to normal";
    public override string Explanation => $"{Effect}\n\nRight now it says: {(Value.Length <= 200 ? Value : Value[..200] + "...")}";
    public override string UndoWarning => "This puts back a setting I warned you about. Only do it if you're sure it belongs there.";
    public override bool NeedsAdministrator => Hive == RegistryHive.LocalMachine;

    /// <summary>Null when the value is gone or isn't text, which these settings always are.</summary>
    public static HijackChange? For(RegistryHive hive, RegistryView view, string path, RegistryKey? key, string name, string? normal, string effect) =>
        Read(key, name) is { } value ? new HijackChange(hive, view, path, name, value, key!.GetValueKind(name), normal, effect) : null;

    private static string? Read(RegistryKey? key, string name) =>
        key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;

    private string? Now()
    {
        using var root = RegistryKey.OpenBaseKey(Hive, View);
        using var key = root.OpenSubKey(Key, false);
        return Read(key, Name);
    }

    public override bool IsSettled() => Now() == Normal;

    public override void Check()
    {
        if (Now() != Value) throw new FixException("This setting has changed since the scan. Scan again first.");
    }

    public override void Apply(string storage)
    {
        using var root = RegistryKey.OpenBaseKey(Hive, View);
        using var key = root.OpenSubKey(Key, true);
        if (Normal is null) key?.DeleteValue(Name, false);
        else key?.SetValue(Name, Normal, Kind);
    }

    public override void Undo(string storage)
    {
        var now = Now();
        if (now == Value) return;
        if (now != Normal) throw new FixException("Something else has changed this setting since, so the old one wasn't put back.");
        using var root = RegistryKey.OpenBaseKey(Hive, View);
        using var key = root.CreateSubKey(Key, true);
        key.SetValue(Name, Value, Kind);
    }
}
