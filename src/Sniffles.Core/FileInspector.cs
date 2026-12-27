using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Sniffles.Core.Checks;

namespace Sniffles.Core;

public enum Advice { Fine, Careful, Stop }

/// <param name="Pirated">Whether a free, legal choice would help here.</param>
public sealed record Reason(Advice Advice, string Text, bool Pirated = false);

/// <param name="From">The website it was downloaded from, when Windows remembers it.</param>
public sealed record FileVerdict(string Path, IReadOnlyList<Reason> Reasons, string? From)
{
    /// <summary>A free, legal way to get the same thing, for cracks and pirated copies.</summary>
    public string? Instead { get; init; }

    /// <summary>For a folder: what was found about each file in it that isn't fine.</summary>
    public IReadOnlyList<FileVerdict> Inside { get; init; } = [];

    /// <summary>Who signed it, if that is certain.</summary>
    public string Signer { get; init; } = "";

    /// <summary>An unsigned program, so the file itself doesn't say who made it.</summary>
    public bool IsUnknown => Reasons.Any(r => r.Text == FileInspector.Unsigned);

    /// <summary>Set when the file is certain to be this program, unchanged.</summary>
    public KnownProgram? Real { get; init; }

    /// <summary>Set when it uses this program's name, without being a known version of it.</summary>
    public KnownProgram? CallsItself { get; init; }

    public Advice Advice => Reasons.Count == 0 ? Advice.Fine : Reasons.Max(r => r.Advice);
}

/// <summary>
/// Looks at a file or folder before it is opened, without ever running it. It can say "don't" or "nothing wrong
/// that I can see", but never "safe". See <see cref="RealOrNot"/> for a better answer than "I can't tell".
/// </summary>
public sealed partial class FileInspector(SignatureVerifier signatures, Func<byte[], string, bool?>? askAntivirus)
{
    private const int MaxFiles = 400, MaxText = 256 << 10;
    private const long MaxAsk = 64L << 20;

    private static readonly HashSet<string> Programs = Set(".exe .msi .scr .com .pif .cpl .hta .vbs .vbe .jse .wsf .lnk .appx .msix .jar");
    private static readonly HashSet<string> Scripts = Set(".bat .cmd .ps1 .js .vbs .vbe .jse .wsf .hta .reg");
    private static readonly HashSet<string> Locked = Set(".rar .7z .gz .tar .cab .xz");
    private static readonly HashSet<string> Discs = Set(".iso .img .vhd .vhdx");
    private static readonly HashSet<string> Macros = Set(".docm .xlsm .pptm .dotm .xlam .doc .xls .ppt");
    private static readonly HashSet<string> Harmless = Set(".jpg .jpeg .png .gif .webp .bmp .pdf .mp3 .mp4 .mkv .avi .mov .wav .txt .csv .docx .xlsx .pptx");
    private static readonly HashSet<string> Notes = Set(".txt .nfo .md .html .htm .rtf .diz");

    private static HashSet<string> Set(string text) => new(text.Split(' '), StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether a file of this kind can do something when it is opened, so it is worth a look when it arrives.</summary>
    public static bool IsInteresting(string name)
    {
        var kind = Path.GetExtension(name);
        return Programs.Contains(kind) || Scripts.Contains(kind) || Locked.Contains(kind) || Discs.Contains(kind) || Macros.Contains(kind)
            || kind.Equals(".zip", StringComparison.OrdinalIgnoreCase) || Disguised().IsMatch(name) || HiddenLetters().IsMatch(name);
    }

    /// <summary>Stricter: only what runs when it is opened, not web scripts or packed files.</summary>
    public static bool StartsSomething(string name) => Path.GetExtension(name).ToLowerInvariant() is not ".jar" and var kind
        && (Programs.Contains(kind) || kind is ".bat" or ".cmd" or ".ps1" || Disguised().IsMatch(name) || HiddenLetters().IsMatch(name));

    /// <summary>Which files inside a packed file are looked at themselves.</summary>
    internal static bool IsWorthReading(string name, long length, bool programs) => length > 0
        && (Programs.Contains(Path.GetExtension(name)) ? length <= MaxAsk && programs : Notes.Contains(Path.GetExtension(name)) && length <= MaxText);

    public FileVerdict Inspect(string path)
    {
        path = Path.GetFullPath(path);
        if (Directory.Exists(path)) return InspectFolder(path);
        var from = Origin(path);
        try
        {
            var reasons = InspectFile(path, from).ToList();
            return new FileVerdict(path, reasons.OrderByDescending(r => r.Advice).ToList(), from) { Instead = Instead(reasons, path), Signer = SignerOf(path) };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new FileVerdict(path, [new(Advice.Careful, "I couldn't open it to look inside. Another program may be using it, or your antivirus may have already grabbed it.")], from);
        }
    }

    private string SignerOf(string path) => Programs.Contains(Path.GetExtension(path)) && signatures.Verify(path) is { State: SignatureState.Valid } s ? s.Signer : "";

    private static string? Instead(List<Reason> reasons, string path) =>
        reasons.Any(r => r.Pirated) ? LegalChoices.For(Separators().Replace(Path.GetFileName(path), " ")) : null;

    private FileVerdict InspectFolder(string folder)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var files = Directory.EnumerateFiles(folder, "*", options).Take(5000).ToList();
        var worth = files.Where(IsInteresting).ToList();
        var reasons = new List<Reason>();
        var inside = new List<FileVerdict>();
        foreach (var verdict in worth.Take(MaxFiles).Select(Inspect).Where(v => v.Advice != Advice.Fine))
        {
            inside.Add(verdict);
            reasons.AddRange(verdict.Reasons.Where(r => r.Advice != Advice.Fine).Select(r => r with { Text = $"{Path.GetRelativePath(folder, verdict.Path)}: {r.Text}" }));
        }
        if (worth.Count > 0)
            foreach (var note in files.Where(f => Notes.Contains(Path.GetExtension(f)) && new FileInfo(f).Length <= MaxText))
                if (TellsYouToDropYourGuard(ReadText(note))) reasons.Add(DropYourGuard(Path.GetRelativePath(folder, note)));
        if (worth.Count > MaxFiles || files.Count == 5000) reasons.Add(new(Advice.Careful, "This folder is huge, so I only looked at part of it."));
        if (worth.Count == 0) reasons.Add(new(Advice.Fine, "There are no programs in this folder."));
        else if (reasons.Count == 0) reasons.Add(new(Advice.Fine, $"I looked at {worth.Count} {(worth.Count == 1 ? "file" : "files")} that can do something, and nothing stood out."));
        return new FileVerdict(folder, reasons.OrderByDescending(r => r.Advice).Take(12).ToList(), null) { Instead = Instead(reasons, folder), Inside = inside };
    }

    private IEnumerable<Reason> InspectFile(string path, string? from)
    {
        var name = Path.GetFileName(path);
        var kind = Path.GetExtension(path);
        var length = new FileInfo(path).Length;
        var isProgram = StartsLikeProgram(path);

        foreach (var reason in JudgeName(name)) yield return reason;
        if (isProgram && Harmless.Contains(kind))
            yield return new(Advice.Stop, $"The name ends in {kind.ToLowerInvariant()}, but it's really a program. Files don't get dressed up like that by accident.");

        var signature = isProgram || kind.Equals(".msi", StringComparison.OrdinalIgnoreCase) || Scripts.Contains(kind) ? signatures.Verify(path) : new SignatureInfo(SignatureState.Unreadable);
        var signed = signature.State == SignatureState.Valid;
        if (signed)
            yield return new(Advice.Fine, $"It's signed by {signature.Signer}. That's a real, checkable name, which is a good sign.");
        else if (signature.State == SignatureState.Tampered)
            yield return new(Advice.Stop, "Someone changed this file after its maker signed it. That doesn't happen to healthy programs.");

        if (length is > 0 and <= MaxAsk && askAntivirus is not null && IsInteresting(name) | isProgram)
            switch (askAntivirus(File.ReadAllBytes(path), path))
            {
                case true: yield return new(Advice.Stop, "I showed it to your antivirus, and it knows this one. It says it's harmful."); break;
                case false: yield return new(Advice.Fine, "Your antivirus has nothing against it. New malware can still slip past, so that's a hint, not a promise."); break;
                default: yield return new(Advice.Fine, "I wanted to ask your antivirus, but it didn't answer. Is it switched on?"); break;
            }

        if (Packed.CanRead(kind) || Locked.Contains(kind))
        {
            foreach (var reason in InspectPacked(path, kind, from)) yield return reason;
            yield break;
        }
        if (Discs.Contains(kind))
        {
            if (LooksPirated(name, from)) yield return Pirated;
            yield return new(Advice.Careful, "It's a disc image. Programs inside one can lose the \"this came from the internet\" warning, and that's why malware likes them. Only open it if you know the maker.");
            yield break;
        }
        if (Macros.Contains(kind))
        {
            yield return new(Advice.Careful, "This kind of document can carry a small program inside. If it asks you to press \"Enable content\", don't.");
            yield break;
        }

        if ((isProgram || Programs.Contains(kind) || Scripts.Contains(kind)) && !signed)
        {
            if (LooksPirated(name, from)) yield return Pirated;
            if (Scripts.Contains(kind) || kind.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                var hit = kind.Equals(".lnk", StringComparison.OrdinalIgnoreCase) ? JudgeShortcut(path) : length <= MaxText ? JudgeScript(kind, ReadText(path)) : null;
                yield return hit is { Severity: Severity.Danger }
                    ? new(Advice.Stop, $"{hit.Title}. {hit.Why}")
                    : new(Advice.Careful, "It's a list of commands that Windows runs as soon as you open it. Only open it if you know exactly what it's for.");
                yield break;
            }
            var company = isProgram ? FileVersionInfo.GetVersionInfo(path).CompanyName ?? "" : "";
            yield return InstallerCheck.IsKnownBrand(company)
                ? new(Advice.Careful, $"It says it's from {company.Trim()}, but it isn't signed. Big companies sign their programs, so get this one from their own website instead.")
                : new(Advice.Careful, Unsigned);
            if (isProgram && length > 100L << 20 && IsPadded(path, length))
                yield return new(Advice.Stop, "It's stuffed with hundreds of megabytes of nothing. That's a trick to make a file too big for antivirus programs to check.");
            yield break;
        }
        if (!signed && !IsInteresting(name) && !isProgram)
            yield return Harmless.Contains(kind)
                ? new(Advice.Fine, "It isn't a program, so opening it is normally fine.")
                : new(Advice.Fine, "It isn't a program, and I don't know much about this kind of file.");
    }

    private List<Reason> InspectPacked(string path, string kind, string? from)
    {
        var reasons = new List<Reason>();
        var named = LooksPirated(Path.GetFileName(path), from);
        List<PackedFile> files;
        try
        {
            if (!Packed.CanRead(kind)) throw new InvalidDataException();
            files = PackedReader.Read(path, askAntivirus is not null);
        }
        catch (PasswordException)
        {
            if (named) reasons.Add(Pirated);
            reasons.Add(new(Advice.Careful, "It has a password on it, and even the names of the files inside are hidden. A password stops your antivirus from looking in, and that's often the whole point."));
            return reasons;
        }
        catch (InvalidDataException)
        {
            if (named) reasons.Add(Pirated);
            reasons.Add(new(Advice.Careful, $"I couldn't look inside this {kind} file. It may be damaged, or one part of a set. If you unpack it, don't open anything in it yet. Drop the unpacked folder on me first."));
            return reasons;
        }

        var programs = files.Where(f => Programs.Contains(Path.GetExtension(f.Name))).ToList();
        var boxes = files.Where(f => Locked.Contains(Path.GetExtension(f.Name)) || Packed.CanRead(Path.GetExtension(f.Name)) || Discs.Contains(Path.GetExtension(f.Name))).ToList();
        foreach (var file in files) reasons.AddRange(JudgeName(file.Name).Select(r => r with { Text = $"{file.Name}: {r.Text}" }));
        if (programs.Count == 0 && boxes.Count == 0)
        {
            reasons.Add(new(Advice.Fine, "There are no programs inside."));
            return reasons;
        }

        if (named || programs.Concat(boxes).Any(p => LooksPirated(p.Path, null))) reasons.Add(Pirated);
        foreach (var note in files.Where(f => f.Content is not null && Notes.Contains(Path.GetExtension(f.Name))))
            if (TellsYouToDropYourGuard(Decode(note.Content!))) reasons.Add(DropYourGuard(note.Name));
        if (programs.Concat(boxes).Any(p => p.Locked))
            reasons.Add(new(Advice.Careful, "What's inside has a password on it. A password stops your antivirus from looking in, and that's often the whole point."));

        foreach (var program in programs.Where(p => p.Content is { Length: > 0 }))
            if (askAntivirus?.Invoke(program.Content!, program.Name) is true)
                reasons.Add(new(Advice.Stop, $"I showed {program.Name} to your antivirus, and it says it's harmful."));
        var inside = programs.Count > 0 ? $"{programs[0].Name}{(programs.Count > 1 ? $" and {programs.Count - 1} more" : "")}" : boxes[0].Name;
        if (reasons.Any(r => r.Advice == Advice.Stop)) // no point in telling someone how to go on with a file they shouldn't open
            reasons.Add(new(Advice.Careful, $"What's inside: {inside}."));
        else reasons.Add(new(Advice.Careful, programs.Count > 0
            ? $"There's a program inside ({inside}). I can't see who made it while it's packed. Unpack it, but don't open anything yet. Then drop the unpacked folder on me."
            : $"There's another packed file inside ({inside}). Unpack this one, but don't open anything yet. Then drop the unpacked folder on me."));
        return reasons;
    }

    internal const string Unsigned = "Nobody signed it, so the file itself doesn't prove who made it. Plenty of small, honest programs are like that too.";

    private static readonly Reason Pirated = new(Advice.Stop,
        "It looks like a crack, cheat or pirated copy. Those are a favourite hiding place for malware, and they steal passwords, Discord accounts and bank details. If a friend sent it, ask yourself if it's really your friend.", Pirated: true);

    private static Reason DropYourGuard(string note) => new(Advice.Stop,
        $"{note} tells you to switch off your antivirus. That's like a stranger asking you to leave the front door open. Honest programs don't need it.");

    public static IEnumerable<Reason> JudgeName(string name)
    {
        if (HiddenLetters().IsMatch(name))
            yield return new(Advice.Stop, "Its name has invisible characters that make it look like a different kind of file. Nobody does that by accident.");
        if (Disguised().Match(name) is { Success: true } match)
            yield return new(Advice.Stop, $"It pretends to be .{match.Groups[1].Value.ToLowerInvariant()}, but the real ending is .{match.Groups[2].Value.ToLowerInvariant()}, so it's a program in disguise.");
    }

    public static bool LooksPirated(string name, string? from) => PirateWords().IsMatch(Separators().Replace($"{name} {from}", " "));

    public static bool TellsYouToDropYourGuard(string text) => DropGuard().IsMatch(text);

    public static RuleHit? JudgeScript(string kind, string text) => text.Split('\n').Take(3000)
        .Select(line => CommandRules.Check(kind.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ? $"powershell {line}" : line))
        .Where(hit => hit is not null).MaxBy(hit => hit!.Severity);

    private static RuleHit? JudgeShortcut(string path)
    {
        var shortcut = Shortcut.Read(path);
        return CommandRules.Check($"\"{shortcut.Target}\" {shortcut.Arguments}");
    }

    private static bool StartsLikeProgram(string path)
    {
        using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return file.ReadByte() == 'M' && file.ReadByte() == 'Z';
    }

    /// <summary>Four samples from the second half; real installers are compressed and never look like this.</summary>
    private static bool IsPadded(string path, long length)
    {
        using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var sample = new byte[1 << 20];
        for (var part = 4; part < 8; part++)
        {
            file.Position = length / 8 * part;
            file.ReadExactly(sample);
            if (sample.AsSpan().ContainsAnyExcept(sample[0])) return false;
        }
        return true;
    }

    /// <summary>Windows keeps the address in a hidden note next to the file. Only the site's name is used.</summary>
    public static string? Origin(string path)
    {
        try
        {
            var note = File.ReadAllLines(path + ":Zone.Identifier");
            foreach (var key in new[] { "ReferrerUrl=", "HostUrl=" })
                if (note.FirstOrDefault(l => l.StartsWith(key)) is { } line && Uri.TryCreate(line[key.Length..], UriKind.Absolute, out var url) && url.Host.Length > 0 && url.Scheme.StartsWith("http"))
                    return url.Host;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException) { }
        return null;
    }

    private static string ReadText(string path)
    {
        try { return Decode(File.ReadAllBytes(path)); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
    }

    private static string Decode(byte[] content)
    {
        using var reader = new StreamReader(new MemoryStream(content), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    [GeneratedRegex(@"[\u202A-\u202E\u2066-\u2069]")] private static partial Regex HiddenLetters();
    [GeneratedRegex(@"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|mp[34]|mkv|avi|mov|txt|zip|rar)[\s_]*\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|msi|ps1)$", Options)] private static partial Regex Disguised();
    [GeneratedRegex(@"[\W_]+")] private static partial Regex Separators();
    [GeneratedRegex(@"\b(crack(ed|s|fix)?|keygens?|kms ?(pico|auto|activator|tools?)\w*|activator|warez|pre ?activated|nulled|repacks?|fitgirl|dodi|steamunlocked|igg ?games|getintopc|cheats?|aimbot|wallhack|mod ?menu|(robux|nitro|v ?bucks) ?(gen|generator|hack|free)|free ?(robux|nitro|v ?bucks)|license ?bypass|serial ?keys?)\b", Options)] private static partial Regex PirateWords();
    [GeneratedRegex(@"\b(disable|deactivate|turn(ing)? off|switch(ing)? off|pause|stop|uninstall|remove|close)\W+(\w+\W+){0,5}(anti ?-?virus|windows defender|defender|windows security|smartscreen|real ?-?time protection)\b|\badd\W+(\w+\W+){0,8}exclusions?\b|\b(anti ?-?virus|defender)\W+(\w+\W+){0,5}(off|disabled|false positive)\b", Options)] private static partial Regex DropGuard();
}
