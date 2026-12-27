using System.Text.Json;

namespace Sniffles.Core;

/// <summary>The few things Sniffles remembers between runs. Nothing here is needed for a scan to be right.</summary>
public sealed class AppState(string file)
{
    public static AppState Current { get; } = new(Path.Combine(UserData.Folder, "state.json"));

    private sealed record Data(DateTime? LastCheckup, List<string>? KnownStartups, string? WatchCommand = null, CleanedUp? CleanedUp = null,
        bool HoldDownloads = false, List<string>? LetGo = null, bool StayOffline = false);

    // Read each time: the window and the background watcher are separate programs that share this file.
    public DateTime? LastCheckup { get => Load().LastCheckup; set => Save(Load() with { LastCheckup = value }); }

    /// <summary>Null until the watcher has looked for the first time.</summary>
    public IReadOnlyCollection<string>? KnownStartups { get => Load().KnownStartups; set => Save(Load() with { KnownStartups = value?.ToList() }); }

    /// <summary>The startup command of Keep watch, while the user has it switched on.</summary>
    public string? WatchCommand { get => Load().WatchCommand; set => Save(Load() with { WatchCommand = value }); }

    /// <summary>Set after a clean-up, until Sniffles has looked again.</summary>
    public CleanedUp? CleanedUp { get => Load().CleanedUp; set => Save(Load() with { CleanedUp = value }); }

    /// <summary>The user wants dangerous downloads locked away as they arrive.</summary>
    public bool HoldDownloads { get => Load().HoldDownloads; set => Save(Load() with { HoldDownloads = value }); }

    /// <summary>The user doesn't want programs looked up in Microsoft's list.</summary>
    public bool StayOffline { get => Load().StayOffline; set => Save(Load() with { StayOffline = value }); }

    /// <summary>Size and fingerprint of files the user put back. Keep watch leaves those alone.</summary>
    public IReadOnlyList<string>? LetGo { get => Load().LetGo; set => Save(Load() with { LetGo = value?.ToList() }); }

    private Data Load()
    {
        try { return File.Exists(file) ? JsonSerializer.Deserialize<Data>(File.ReadAllText(file)) ?? new(null, null) : new(null, null); }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException) { return new(null, null); }
    }

    private void Save(Data data)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file + ".tmp", JsonSerializer.Serialize(data));
            File.Move(file + ".tmp", file, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // worst case it is remembered next time
    }
}
