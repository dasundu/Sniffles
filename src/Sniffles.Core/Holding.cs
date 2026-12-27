using Sniffles.Core.Fixes;

namespace Sniffles.Core;

/// <param name="WasOpen">It was already running, and was closed. So it may have done something first.</param>
public sealed record Held(ChangeRecord Record, bool WasOpen);

/// <summary>
/// "Hold bad downloads": locks a dangerous download away as it arrives, instead of only warning about it. This is the
/// one thing Sniffles does without asking each time, so the user has to switch it on, it uses the same vault as every
/// other fix, and it takes the user's word when they put something back.
/// </summary>
public sealed class Holding(Vault vault, AppState state)
{
    /// <summary>From another drive it has to be copied. Doing that unasked with a huge file could fill up this one.</summary>
    internal const long MaxFromOtherDrive = 1L << 30;
    private const int MaxRemembered = 100;

    /// <summary>Whether to lock it away. Only what must not be opened: a wrong guess about the rest stays the user's decision.</summary>
    public static bool IsWanted(FileVerdict verdict) => verdict.Advice == Advice.Stop && File.Exists(verdict.Path);

    /// <summary>Null when it can't be held, and it never will be: a warning has to do.</summary>
    /// <exception cref="FixException">Not now, for example because something is using it.</exception>
    public Held? Take(FileVerdict verdict)
    {
        var path = verdict.Path;
        if (!IsWanted(verdict) || QuarantineChange.For(path, false) is not { } change || QuarantineRules.HasLink(path)) return null;
        if (!vault.IsOnDriveOf(path) && new FileInfo(path).Length > MaxFromOtherDrive) return null;
        var wasOpen = QuarantineChange.CloseProgramsIn(path);
        return new Held(vault.Apply($"Held download: {Path.GetFileName(path)}", change, verdict.Reasons.MaxBy(r => r.Advice)!.Text), wasOpen);
    }

    /// <summary>Puts a file or any other change back, and remembers the file, or it would be locked away again at once.</summary>
    public void PutBack(ChangeRecord record)
    {
        if (vault.ItemOf(record) is { } item && File.Exists(item) && Fingerprint(item) is { } print)
            state.LetGo = (state.LetGo ?? []).Where(p => p != print).Append(print).TakeLast(MaxRemembered).ToList();
        // Only there when Sniffles was stopped at the wrong moment, but then the file would never start again.
        if (vault.ItemOf(record) is { } file && File.Exists(file)) StartBlock.Free(file);
        vault.Undo(record);
    }

    /// <summary>Whether the user put exactly this file back before. One with other content is another file.</summary>
    public bool IsLetGo(string path)
    {
        try
        {
            // Reading a whole file takes time, so only when one of the same size was put back.
            var size = $"{new FileInfo(path).Length}:";
            return state.LetGo is { Count: > 0 } known && known.Any(p => p.StartsWith(size)) && Fingerprint(path) is { } print && known.Contains(print);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    private static string? Fingerprint(string path)
    {
        try
        {
            using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return $"{file.Length}:{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file))}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }
}
