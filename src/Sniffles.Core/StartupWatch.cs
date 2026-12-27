using Sniffles.Core.Checks;

namespace Sniffles.Core;

/// <summary>One thing Windows starts by itself.</summary>
public sealed record StartupItem(string Kind, string Name, string Command)
{
    /// <summary>
    /// Kind, name and program, but not the folder or the options: those change with every update of an honest
    /// program, and a guard that barks at each update gets ignored.
    /// </summary>
    public string Id => $"{Kind}|{Name}|{Path.GetFileName(Parsed.Executable ?? Parsed.BestGuess)}".ToLowerInvariant();
    private CommandLine Parsed => CommandLine.Parse(Command);
}

/// <summary>Notices when something new starts with Windows.</summary>
public static class StartupWatch
{
    public static IReadOnlyList<StartupItem> Now()
    {
        var context = new CheckContext(new SignatureVerifier(), default);
        return StartupCheck.Entries(context).Where(e => e.Kind != "Run once").Select(e => new StartupItem(e.Kind, e.Name, e.Command))
            .Concat(ScheduledTaskCheck.Entries(context).Where(t => !t.Path.StartsWith(@"\Microsoft\")).Select(t => new StartupItem("Scheduled task", t.Path, t.Command)))
            .ToList();
    }

    /// <summary>What is new since last time. The very first look only learns what is normal here.</summary>
    public static IReadOnlyList<StartupItem> New(AppState state, IReadOnlyList<StartupItem> now)
    {
        var known = state.KnownStartups?.ToHashSet();
        var fresh = known is null ? [] : now.Where(i => !known.Contains(i.Id)).DistinctBy(i => i.Id).ToList();
        // Things that went away are kept, so a program that is only switched off for a day isn't news again.
        if (known is null || fresh.Count > 0) state.KnownStartups = (known ?? []).Union(now.Select(i => i.Id)).ToList();
        return fresh;
    }
}
