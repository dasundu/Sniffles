using Microsoft.Win32;

namespace Sniffles.Core.Fixes;

/// <summary>Makes Explorer show file endings, so "movie.mp4.exe" can't pass for a film.</summary>
public sealed record ShowEndingsChange : Change
{
    private const string Key = @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", Name = "HideFileExt";

    public override string Label => "Show file endings";
    public override string Explanation => "Windows will show the full name of every file, like \"photo.jpg\" instead of \"photo\". You'll see it in the next folder you open.";
    public override bool NeedsAdministrator => false;

    // Windows hides them unless it is told not to.
    public static bool AreHidden()
    {
        using var key = Registry.CurrentUser.OpenSubKey(Key);
        return key?.GetValue(Name) is not 0;
    }

    public override void Check()
    {
        if (!AreHidden()) throw new FixException("File endings are already shown. Scan again first.");
    }
    public override void Apply(string storage) => Set(0);
    public override void Undo(string storage)
    {
        if (!AreHidden()) Set(1);
    }

    private static void Set(int value)
    {
        using var key = Registry.CurrentUser.CreateSubKey(Key, true);
        key.SetValue(Name, value, RegistryValueKind.DWord);
    }
}
