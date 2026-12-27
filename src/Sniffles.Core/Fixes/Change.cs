using System.Text.Json.Serialization;

namespace Sniffles.Core.Fixes;

/// <summary>A fix that was refused or could not be done. The message is shown to the user as it is.</summary>
public sealed class FixException(string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>The same thing may work in a moment.</summary>
    public bool IsTemporary { get; init; }
}

/// <summary>
/// One change to the PC that can be put back. It holds everything needed to undo it, and is saved to disk
/// before it is applied, so a crash halfway never leaves a change that can't be undone.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(RegistryValueChange), "registry-value")]
[JsonDerivedType(typeof(QuarantineChange), "quarantine")]
[JsonDerivedType(typeof(TaskChange), "task")]
[JsonDerivedType(typeof(ServiceChange), "service")]
[JsonDerivedType(typeof(HostsChange), "hosts")]
[JsonDerivedType(typeof(ShortcutChange), "shortcut")]
[JsonDerivedType(typeof(ShowEndingsChange), "show-endings")]
[JsonDerivedType(typeof(HijackChange), "hijack")]
[JsonDerivedType(typeof(WmiTriggerChange), "wmi-trigger")]
[JsonDerivedType(typeof(DefenderExceptionChange), "defender-exception")]
[JsonDerivedType(typeof(DiscordChange), "discord")]
public abstract record Change
{
    /// <summary>Button text.</summary>
    public abstract string Label { get; }

    /// <summary>What will happen, in full, for the question before the change.</summary>
    public abstract string Explanation { get; }

    /// <summary>Asked before undoing. Null when putting it back carries no particular risk.</summary>
    public virtual string? UndoWarning => null;

    public abstract bool NeedsAdministrator { get; }

    /// <summary>Throws <see cref="FixException"/> if the PC no longer looks like it did in the scan, or the change is unsafe.</summary>
    public abstract void Check();

    /// <summary>True when there is nothing left to do, for example because another fix already took care of it.</summary>
    public virtual bool IsSettled() => false;

    /// <param name="storage">A folder that belongs to this change alone. It exists.</param>
    public abstract void Apply(string storage);

    /// <summary>
    /// Must never overwrite newer data, and must do nothing, without asking Windows for write access, when there
    /// is nothing to put back. It also runs right after a change that Windows refused.
    /// </summary>
    public abstract void Undo(string storage);
}
