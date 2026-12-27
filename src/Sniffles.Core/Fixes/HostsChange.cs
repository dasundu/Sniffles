using System.Text;

namespace Sniffles.Core.Fixes;

public sealed record HostsEntry(string Address, string Host);

/// <summary>
/// Removes chosen names from the hosts file. Undo adds those names back rather than restoring an old copy,
/// because antivirus programs rewrite this file often and their newer lines must survive.
/// </summary>
public sealed record HostsChange(string Path, IReadOnlyList<HostsEntry> Entries) : Change
{
    // Keeps every byte as it was, whatever the file's encoding.
    private static readonly Encoding Bytes = Encoding.Latin1;

    public override string Label => Entries.Count == 1 ? "Remove this redirect" : "Remove these redirects";
    public override string Explanation => $"{Entries.Count} {(Entries.Count == 1 ? "name" : "names")} will be removed from the hosts file. Every other line stays as it is.";
    public override string? UndoWarning => "This puts the redirects back. Only do this if you added them yourself.";
    public override bool NeedsAdministrator => true;

    public override void Check()
    {
        if (!File.Exists(Path) || Remove(Read(), Entries) == Read())
            throw new FixException("These lines are no longer in the hosts file. Scan again first.");
    }

    public override void Apply(string storage)
    {
        // For a person to look at; undo doesn't use it. Written, not copied, or a read-only mark would come along.
        File.WriteAllBytes(System.IO.Path.Combine(storage, "hosts.txt"), File.ReadAllBytes(Path));
        Write(Remove(Read(), Entries));
    }

    public override void Undo(string storage)
    {
        var current = File.Exists(Path) ? Read() : "";
        var restored = Restore(current, Entries);
        if (restored != current) Write(restored);
    }

    public static string Remove(string text, IReadOnlyList<HostsEntry> entries)
    {
        var unwanted = entries.ToHashSet();
        var kept = new StringBuilder();
        foreach (var line in Lines(text))
        {
            var (address, hosts) = Parse(line);
            var remaining = hosts.Where(h => !unwanted.Contains(new HostsEntry(address, h))).ToList();
            if (remaining.Count == hosts.Count) kept.Append(line);
            else if (remaining.Count > 0) kept.Append($"{address} {string.Join(' ', remaining)}\r\n");
        }
        return kept.ToString();
    }

    public static string Restore(string text, IReadOnlyList<HostsEntry> entries)
    {
        var present = Lines(text).Select(Parse).SelectMany(l => l.Hosts.Select(h => new HostsEntry(l.Address, h))).ToHashSet();
        var missing = entries.Where(e => !present.Contains(e)).ToList();
        if (missing.Count > 0 && text.Length > 0 && !text.EndsWith('\n')) text += "\r\n";
        return text + string.Concat(missing.Select(e => $"{e.Address} {e.Host}\r\n"));
    }

    private static (string Address, List<string> Hosts) Parse(string line)
    {
        var parts = line.Split('#')[0].Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        return parts.Length < 2 ? ("", []) : (parts[0], parts[1..].ToList());
    }

    private static IEnumerable<string> Lines(string text)
    {
        for (var start = 0; start < text.Length;)
        {
            var end = text.IndexOf('\n', start);
            end = end < 0 ? text.Length : end + 1;
            yield return text[start..end];
            start = end;
        }
    }

    private string Read() => File.ReadAllText(Path, Bytes);

    private void Write(string text)
    {
        // Malware often marks the file read-only so it can't be repaired.
        var attributes = File.Exists(Path) ? File.GetAttributes(Path) : FileAttributes.Normal;
        if (attributes.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(Path, attributes & ~FileAttributes.ReadOnly);
        // In place, which keeps the file's permissions. Opened without truncating, so a refusal can't empty it.
        using var file = File.Open(Path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
        var bytes = Bytes.GetBytes(text);
        file.Write(bytes);
        file.SetLength(bytes.Length);
    }
}
