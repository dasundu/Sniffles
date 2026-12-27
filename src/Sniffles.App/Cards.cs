using System.ComponentModel;
using System.IO;
using Sniffles.Core;

namespace Sniffles.App;

/// <summary>A line in the list on the left. Pages that aren't about one check have none.</summary>
public sealed class CheckRow(ICheck? check, string name, string summary, string? icon = null, string group = "") : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    public ICheck? Check { get; } = check;
    public string Group { get; } = group;
    public CheckResult? Result { get; private set; }
    public string Name { get; } = name;
    public string Summary { get; private set; } = summary;
    public string Icon { get; private set; } = icon ?? Look.Waiting.Icon;
    public string Tone { get; private set; } = icon is null ? Look.Waiting.Tone : "Accent";
    /// <summary>What fits next to the name in the list on the left. Empty when there is nothing to report.</summary>
    public string Short { get; private set; } = "";
    public string Spoken => $"{Name}. {Summary}";

    public void Reset() => Set(Look.Waiting, "Waiting", null);
    public void Start() => Set(Look.Running, "Sniffing around", null);

    public void Finish(CheckResult result) => Set(Look.For(result.Status), result.Status switch
    {
        CheckStatus.Clean => "All good",
        CheckStatus.Incomplete => "Couldn't check it all",
        CheckStatus.Info => result.Findings.Count == 1 ? "1 note" : $"{result.Findings.Count} notes",
        CheckStatus.Review => $"{result.Findings.Count(f => f.Severity == Severity.Review)} worth a look",
        _ => $"{result.Findings.Count(f => f.Severity == Severity.Danger)} serious",
    }, result);

    public void FinishOverview(IReadOnlyList<CheckResult> results)
    {
        var count = results.Sum(r => r.Findings.Count(f => f.Severity != Severity.Info));
        var worst = results.Max(r => r.Status == CheckStatus.Incomplete ? CheckStatus.Clean : r.Status);
        Set(Look.For(count == 0 ? CheckStatus.Clean : worst), count == 0 ? "Nothing. Lovely." : count == 1 ? "1 thing" : $"{count} things", null, count == 0 ? "" : $"{count}");
    }

    public void Say(string summary, string shown) => Set((Icon, Tone), summary, null, shown);

    public void FinishList(int count, string none, string some) => Set((Icon, Tone), count == 0 ? none : $"{count} {some}", null, count == 0 ? "" : $"{count}");

    private void Set((string Icon, string Tone) look, string summary, CheckResult? result, string shown = "")
    {
        (Icon, Tone, Summary, Result, Short) = (look.Icon, look.Tone, summary, result, shown);
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
    }
}

/// <param name="Tone">A colour from the palette.</param>
/// <param name="Technical">Shown behind "Details".</param>
public sealed record Card(string Icon, string Tone, string Label, string Title, string Why, string Technical, IReadOnlyList<CardAction> Actions)
{
    public string Hint { get; init; } = "";
    public string Number { get; init; } = "";
}

public sealed record CardAction(string Label, string Spoken, Func<Task> Run, bool Primary = false);

/// <summary>A line in a list that goes somewhere when it is clicked.</summary>
public sealed record Choice(string Icon, string Title, string Text, Func<Task> Run);

/// <summary>A line in a list that is only there to be read.</summary>
public sealed record Fact(string Icon, string Tone, string Title, string Text);

/// <param name="Empty">What to say when there is nothing to show.</param>
internal sealed record Page(string Title, string Text, IEnumerable<Card>? Cards = null, IEnumerable<object>? Rows = null, string Empty = "");

internal static class LocalFile
{
    /// <summary>
    /// The file a finding is about, if Explorer can show it. Only paths on a drive letter: a finding can come from
    /// malware, and opening a network path would hand this user's sign-in to someone else's computer.
    /// </summary>
    public static string? Find(Finding finding) =>
        new[] { finding.Location, CommandLine.Parse(finding.Location).Executable, CommandLine.Parse(finding.Detail).Executable }
            .FirstOrDefault(IsLocal);

    public static bool IsLocal(string? p) => p is { Length: > 3 } && char.IsAsciiLetter(p[0]) && p[1] == ':' && p[2] == '\\' && !p.Contains('"')
                && new DriveInfo(p[..1]).DriveType is DriveType.Fixed or DriveType.Removable && Path.Exists(p);
}

/// <summary>Icon and colour for each state.</summary>
internal static class Look
{
    public static readonly (string Icon, string Tone) Waiting = ("\uE9CE", "Muted"), Undo = ("\uE7A7", "Muted"), Known = ("\uE8E1", "Muted"), Running = ("\uE721", "Accent");

    public static (string Icon, string Tone) For(CheckStatus status) => status switch
    {
        CheckStatus.Clean => ("\uE73E", "Good"),
        CheckStatus.Info => ("\uE946", "Info"),
        CheckStatus.Review => ("\uE7BA", "Warn"),
        CheckStatus.Danger => ("\uEA39", "Bad"),
        CheckStatus.Incomplete => ("\uE72E", "Muted"),
        _ => Waiting,
    };
}
