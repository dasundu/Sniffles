using Microsoft.Win32;

namespace Sniffles.Core.Fixes;

/// <summary>Removes one startup entry, or one line of what Windows remembers was run, from the registry.</summary>
public sealed record RegistryValueChange(RegistryHive Hive, RegistryView View, string Key, string Name, string Value, RegistryValueKind Kind) : Change
{
    /// <summary>It is only a line in a history: removing it stops the warning, not what the command did.</summary>
    public bool IsHistory { get; init; }

    public override string Label => IsHistory ? "I've dealt with it" : "Remove from startup";
    public override string Explanation => IsHistory
        ? "I'll take this command off Windows' list of recent commands, so I stop warning you about it. That doesn't undo what the command did, so go through \"I opened something bad\" first."
        : $"\"{Name}\" will no longer start when you sign in. The program itself stays on your PC.";
    public override bool NeedsAdministrator => Hive == RegistryHive.LocalMachine;

    /// <summary>Null for value types a startup entry never has.</summary>
    public static RegistryValueChange? For(RegistryHive hive, RegistryView view, string path, RegistryKey key, string name) =>
        Read(key, name) is { } value ? new RegistryValueChange(hive, view, path, name, value, key.GetValueKind(name)) : null;

    // The stored text, with %NAMES% left as they are, or undo would write back something different.
    private static string? Read(RegistryKey? key, string name) =>
        key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;

    public override bool IsSettled()
    {
        using var key = Open(false);
        return key?.GetValue(Name) is null;
    }

    public override void Check()
    {
        using var key = Open(false);
        if (Read(key, Name) != Value) throw new FixException($"This {(IsHistory ? "list" : "startup entry")} has changed since the scan. Scan again first.");
    }

    public override void Apply(string storage)
    {
        using var key = Open(true);
        key?.DeleteValue(Name, false);
    }

    public override void Undo(string storage)
    {
        using (var existing = Open(false))
        {
            if (Read(existing, Name) == Value) return;
            if (existing?.GetValue(Name) is not null)
                throw new FixException(IsHistory ? "Windows has put a newer command in its place, so the old one wasn't put back." : $"There is a newer startup entry called \"{Name}\", so the old one wasn't put back.");
        }
        using var root = RegistryKey.OpenBaseKey(Hive, View);
        using var key = root.CreateSubKey(Key, true);
        key.SetValue(Name, Value, Kind);
    }

    private RegistryKey? Open(bool writable)
    {
        using var root = RegistryKey.OpenBaseKey(Hive, View);
        return root.OpenSubKey(Key, writable);
    }
}
