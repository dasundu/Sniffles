using System.Security.Cryptography;
using System.Text.Json;

namespace Sniffles.Core;

/// <summary>
/// Remembers which files needed no further look, so the next checkup can spend its time on new ones. Files are
/// known by a fingerprint of their whole content, so a file that was swapped or changed is a new file, whatever its
/// name and date say. "Harmful" is never remembered, only asked again.
/// Any program of this user could write to this file, so a checkup as administrator doesn't use it.
/// </summary>
public sealed class AnswerMemory
{
    private sealed record Data(string Antivirus, Dictionary<string, DateTime> Quiet);

    private readonly string? _file;
    private readonly string _antivirus;
    private readonly DateTime _now;
    private readonly Dictionary<string, DateTime> _quiet = [];
    private bool _changed;

    /// <param name="antivirus">Another antivirus knows other things, so its predecessor's answers are dropped.</param>
    public AnswerMemory(string file, string antivirus, DateTime now)
    {
        (_file, _antivirus, _now) = (file, antivirus, now);
        try
        {
            if (File.Exists(file) && JsonSerializer.Deserialize<Data>(File.ReadAllText(file)) is { Quiet: { } quiet } data && data.Antivirus == antivirus)
                foreach (var (print, asked) in quiet) if (IsWithin(asked, OldFile)) _quiet[print] = asked;
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException) { } // then everything is asked again
    }

    private AnswerMemory() => _antivirus = "";

    /// <summary>Remembers nothing.</summary>
    public static AnswerMemory None => new();

    // Antiviruses learn about new malware within days, so a file that has just arrived is asked about every day.
    private static readonly TimeSpan OldFile = TimeSpan.FromDays(7), NewFile = TimeSpan.FromDays(1), New = TimeSpan.FromDays(14);

    public static string Fingerprint(byte[] content) => Convert.ToHexString(SHA256.HashData(content));

    public bool Knows(string fingerprint, DateTime arrived) =>
        _file is not null && _quiet.TryGetValue(fingerprint, out var asked) && IsWithin(asked, _now - arrived < New ? NewFile : OldFile);

    // A date in the future is a broken clock or a forgery.
    private bool IsWithin(DateTime asked, TimeSpan time) => asked <= _now && _now - asked < time;

    public void Remember(string fingerprint)
    {
        if (_file is null) return;
        _quiet[fingerprint] = _now;
        _changed = true;
    }

    public void Save()
    {
        if (_file is null || !_changed) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
            File.WriteAllText(_file + ".tmp", JsonSerializer.Serialize(new Data(_antivirus, _quiet)));
            File.Move(_file + ".tmp", _file, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // the next checkup is just slower
    }
}
