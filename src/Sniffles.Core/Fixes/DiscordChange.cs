using System.Security.Cryptography;
using System.Text;

namespace Sniffles.Core.Fixes;

/// <summary>Puts Discord's own start file back to the one line it normally has.</summary>
/// <param name="Folder">Where Discord is installed. It is closed first: what runs already has the extra code in it.</param>
/// <param name="Found">Fingerprint of what the checkup saw.</param>
public sealed record DiscordChange(string Path, string Folder, string Found) : Change
{
    private const string Original = "module.exports = require('./core.asar');\n";

    public override string Label => "Repair Discord";
    public override string Explanation => "I'll close Discord and take the extra code out, so only Discord itself starts. An add-on that you put there yourself stops working too.";
    public override string UndoWarning => "This puts the extra code back into Discord. Only do it if it belongs to an add-on you trust.";
    public override bool NeedsAdministrator => false;

    public static string Fingerprint(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private bool IsOriginal() => File.Exists(Path) && Checks.DiscordCheck.Evaluate(File.ReadAllText(Path)) is null;

    public override bool IsSettled() => !File.Exists(Path) || IsOriginal();

    public override void Check()
    {
        if (!File.Exists(Path) || Fingerprint(File.ReadAllText(Path)) != Found) throw new FixException("Discord has changed since the scan. Scan again first.");
        if (QuarantineRules.HasLink(Path)) throw new FixException("Its path goes through a link to another folder, so I left it alone.");
    }

    public override void Apply(string storage)
    {
        QuarantineChange.CloseProgramsIn(Folder);
        File.WriteAllBytes(Saved(storage), File.ReadAllBytes(Path));
        Write(Encoding.UTF8.GetBytes(Original));
    }

    public override void Undo(string storage)
    {
        if (!File.Exists(Saved(storage))) return;
        if (!File.Exists(Path)) throw new FixException("This version of Discord is gone, so there is nothing to put it back into.");
        var saved = File.ReadAllBytes(Saved(storage));
        if (File.ReadAllBytes(Path).AsSpan().SequenceEqual(saved)) return;
        if (!IsOriginal()) throw new FixException("This file was changed later, so the old one wasn't put back.");
        if (QuarantineRules.HasLink(Path)) throw new FixException("Its path now goes through a link to another folder, so it wasn't put back.");
        QuarantineChange.CloseProgramsIn(Folder);
        Write(saved);
    }

    private void Write(byte[] content)
    {
        // Stealers mark it read-only, so Discord's own updates can't repair it.
        var attributes = File.GetAttributes(Path);
        if (attributes.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(Path, attributes & ~FileAttributes.ReadOnly);
        File.WriteAllBytes(Path, content);
    }

    private static string Saved(string storage) => System.IO.Path.Combine(storage, "index.js.txt"); // not a name that could start
}
