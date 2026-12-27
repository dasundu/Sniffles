using Sniffles.Core.Fixes;

namespace Sniffles.Core;

public sealed record CleanUpStep(Finding Finding, Change Change);

/// <param name="Problem">What went wrong, for the user. Null when it worked or was already settled.</param>
public sealed record CleanUpOutcome(CleanUpStep Step, ChangeState State, string? Problem);

/// <summary>
/// Handles all serious findings together. It only plans and carries out fixes the user could also press one by one,
/// and each one gets its own record, so each can be undone on its own.
/// </summary>
public static class CleanUp
{
    /// <summary>
    /// Only what is serious: a wrong guess about a merely odd program must stay the user's own decision. What starts
    /// a program goes before the program itself, and whole folders before single files.
    /// </summary>
    public static IReadOnlyList<CleanUpStep> Plan(IEnumerable<CheckResult> results) =>
        results.SelectMany(r => r.Findings).Where(f => f.Severity == Severity.Danger)
            .SelectMany(f => f.Fixes.Select(c => new CleanUpStep(f, c)))
            .Where(s => s.Change is not RegistryValueChange { IsHistory: true }) // that only says "I've dealt with it"
            .DistinctBy(s => s.Change is QuarantineChange q ? q.Path.ToUpperInvariant() : (object)s.Change)
            .OrderBy(s => s.Change is QuarantineChange q ? q.IsFolder ? 1 : 2 : 0).ToList();

    public static IReadOnlyList<CleanUpOutcome> Run(Vault vault, IReadOnlyList<CleanUpStep> steps, Action<CleanUpStep>? starting = null)
    {
        // Services first: Windows starts one again when only its program is closed. Then everything else that runs, or
        // it could put back its startup entries while they are being removed.
        var outcomes = new List<CleanUpOutcome>();
        foreach (var step in steps.Where(s => s.Change is ServiceChange)) outcomes.Add(Do(vault, step, starting));
        foreach (var step in steps)
            if (step.Change is QuarantineChange item && IsReady(item)) QuarantineChange.CloseProgramsIn(item.Path);
        foreach (var step in steps.Where(s => s.Change is not ServiceChange)) outcomes.Add(Do(vault, step, starting));
        return outcomes;
    }

    private static bool IsReady(QuarantineChange item)
    {
        try { item.Check(); return true; }
        catch (Exception e) when (e is FixException or IOException or UnauthorizedAccessException) { return false; }
    }

    private static CleanUpOutcome Do(Vault vault, CleanUpStep step, Action<CleanUpStep>? starting)
    {
        starting?.Invoke(step);
        try
        {
            if (IsSettled(step.Change)) return new(step, ChangeState.Done, null); // it was inside a folder that has gone, for example
            return new(step, vault.StateOf(vault.Apply($"{step.Change.Label}: {step.Finding.Title}", step.Change)), null);
        }
        // One stubborn item must not keep the others from being cleaned up.
        catch (Exception e) when (e is FixException or IOException or UnauthorizedAccessException) { return new(step, ChangeState.Missing, e.Message); }
    }

    private static bool IsSettled(Change change)
    {
        try { return change.IsSettled(); }
        catch (Exception e) when (e is not OutOfMemoryException) { return false; } // then let the fix itself say what's wrong
    }

    /// <summary>Recognises a finding in a later checkup.</summary>
    public static string Key(Finding finding) => $"{finding.Title}\n{finding.Location}";

    /// <summary>Serious findings that were cleaned up before and are there again: something keeps putting them back.</summary>
    public static IReadOnlyList<Finding> CameBack(IReadOnlyCollection<string> cleaned, IEnumerable<CheckResult> results) =>
        results.SelectMany(r => r.Findings).Where(f => f.Severity == Severity.Danger && cleaned.Contains(Key(f))).ToList();
}

/// <summary>The last clean-up, until a second look has shown whether anything came back.</summary>
public sealed record CleanedUp(DateTime When, bool NeedsRestart, List<string> Keys)
{
    /// <summary>Malware that comes back does so within minutes, or when Windows starts.</summary>
    public bool IsDue(DateTime now, DateTime started) => NeedsRestart ? started > When : now - When > TimeSpan.FromMinutes(9);

    public static DateTime WindowsStarted => DateTime.Now - TimeSpan.FromMilliseconds(Environment.TickCount64);
}
