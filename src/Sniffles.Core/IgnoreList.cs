using System.Text.Json;

namespace Sniffles.Core;

/// <summary>The reason is part of it: if something the user knows starts to look bad in a new way, it shows up again.</summary>
public sealed record IgnoredItem(string Title, string Location, string Why);

/// <summary>
/// Findings the user has recognised. Serious findings can never be ignored, so malware that writes to this
/// file can't use it to hide something the scan is sure about.
/// </summary>
public sealed class IgnoreList(string file)
{
    public static IgnoreList Current { get; } = new(Path.Combine(UserData.Folder, "ignored.json"));

    private readonly List<IgnoredItem> _items = Load(file);

    public IReadOnlyList<IgnoredItem> Items => _items;

    public static bool CanIgnore(Finding finding) => finding.Severity != Severity.Danger;

    public bool Hides(Finding finding) => CanIgnore(finding) && _items.Contains(new IgnoredItem(finding.Title, finding.Location, finding.Why));

    public void Add(Finding finding)
    {
        if (!CanIgnore(finding) || Hides(finding)) return;
        _items.Add(new IgnoredItem(finding.Title, finding.Location, finding.Why));
        Save();
    }

    public void Remove(IgnoredItem item)
    {
        _items.Remove(item);
        Save();
    }

    private void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, JsonSerializer.Serialize(_items));
    }

    private static List<IgnoredItem> Load(string file)
    {
        try { return File.Exists(file) ? JsonSerializer.Deserialize<List<IgnoredItem>>(File.ReadAllText(file)) ?? [] : []; }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException) { return []; }
    }
}
