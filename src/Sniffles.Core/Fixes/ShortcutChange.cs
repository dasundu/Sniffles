namespace Sniffles.Core.Fixes;

/// <summary>Takes the extra instructions out of a browser shortcut, so it only starts the browser.</summary>
public sealed record ShortcutChange(string Path, string Target, string Arguments) : Change
{
    public override string Label => "Clean this shortcut";
    public override string Explanation => $"\"{System.IO.Path.GetFileNameWithoutExtension(Path)}\" will just open the browser. I'll take out the extra part:\n\n{Arguments}";
    public override bool NeedsAdministrator => new[] { Environment.SpecialFolder.CommonDesktopDirectory, Environment.SpecialFolder.CommonStartMenu }
        .Any(f => QuarantineRules.IsInside(Path, Environment.GetFolderPath(f)));

    public override void Check()
    {
        if (!Path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) || !File.Exists(Path)) throw new FixException("This shortcut is no longer there. Scan again first.");
        if (QuarantineRules.HasLink(Path)) throw new FixException("Its path goes through a link to another folder, so I left it alone.");
        if (Shortcut.Read(Path) != new Shortcut(Target, Arguments)) throw new FixException("This shortcut has changed since the scan. Scan again first.");
    }

    public override void Apply(string storage)
    {
        File.Copy(Path, Saved(storage)); // the whole file, because it also holds the icon and other settings
        Shortcut.SetArguments(Path, "");
    }

    public override void Undo(string storage)
    {
        if (!File.Exists(Saved(storage))) return;
        if (File.Exists(Path))
        {
            var now = Shortcut.Read(Path);
            if (now == new Shortcut(Target, Arguments)) return;
            if (now != new Shortcut(Target, "")) throw new FixException("This shortcut was changed later, so the old one wasn't put back.");
        }
        if (QuarantineRules.HasLink(Path)) throw new FixException("Its path now goes through a link to another folder, so it wasn't put back.");
        File.WriteAllBytes(Path, File.ReadAllBytes(Saved(storage)));
    }

    private static string Saved(string storage) => System.IO.Path.Combine(storage, "shortcut.lnk");
}
