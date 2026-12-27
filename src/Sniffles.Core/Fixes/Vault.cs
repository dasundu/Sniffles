using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Text.Json;

namespace Sniffles.Core.Fixes;

/// <param name="Reason">Why, when Sniffles did it by itself. Empty when the user pressed the button.</param>
public sealed record ChangeRecord(Guid Id, DateTime When, string Title, Change Change, string Reason = "");

/// <summary>Waiting: Windows will do it at the next restart. Missing: the item isn't in the vault, and not on its way there.</summary>
public enum ChangeState { Done, Waiting, Missing }

/// <summary>
/// Makes changes and remembers how to undo them.
///
/// There are two vaults on purpose. Undo writes files and registry values from what the vault says, so if an
/// administrator's undo read a vault that any program can edit, malware could use it to gain administrator
/// rights. Changes made as administrator are therefore kept in Program Files, which other programs can't write to.
/// </summary>
public sealed class Vault(string folder)
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, IgnoreReadOnlyProperties = true };

    public static string UserFolder { get; } =
        Path.Combine(UserData.Folder, "Vault");
    public static string MachineFolder { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sniffles Vault");

    public static Vault Current { get; } = new(Scanner.IsAdministrator ? MachineFolder : UserFolder);

    /// <summary>Changes that can be undone, newest first.</summary>
    public IReadOnlyList<ChangeRecord> List()
    {
        if (!Directory.Exists(folder)) return [];
        var records = new List<ChangeRecord>();
        foreach (var file in Directory.EnumerateFiles(folder, "*.json"))
        {
            try
            {
                if (JsonSerializer.Deserialize<ChangeRecord>(File.ReadAllText(file), Json) is { } record) records.Add(record);
            }
            catch (Exception e) when (e is JsonException or IOException or NotSupportedException) { } // unreadable; its files are left alone
        }
        return records.OrderByDescending(r => r.When).ToList();
    }

    public ChangeRecord Apply(string title, Change change, string reason = "") => Explain(() =>
    {
        change.Check();
        var record = new ChangeRecord(Guid.NewGuid(), DateTime.Now, title, change, reason);
        var storage = Directory.CreateDirectory(Storage(record.Id)).FullName;
        Save(record);
        try { change.Apply(storage); }
        catch
        {
            // Put back whatever was done. If even that fails, the record stays so the user can still try.
            change.Undo(storage);
            Forget(record.Id);
            throw;
        }
        return record;
    });

    public void Undo(ChangeRecord record) => Explain(() =>
    {
        record.Change.Undo(Storage(record.Id));
        Forget(record.Id);
        return true;
    });

    public ChangeState StateOf(ChangeRecord record) =>
        record.Change is QuarantineChange change ? change.StateIn(Storage(record.Id)) : ChangeState.Done;

    /// <summary>Whether Windows will move this file or folder, or the folder it is in, at the next restart.</summary>
    public bool IsWaiting(string path) => List().Any(r => r.Change is QuarantineChange q && StateOf(r) == ChangeState.Waiting
        && (q.Path.Equals(path, StringComparison.OrdinalIgnoreCase) || q.IsFolder && QuarantineRules.IsInside(path, q.Path)));

    /// <summary>Only quarantined items hold anything worth deleting; other changes are just a note of what to put back.</summary>
    public static bool CanDelete(ChangeRecord record) => record.Change is QuarantineChange;

    /// <summary>The one thing here that can't be undone.</summary>
    public void DeleteForGood(ChangeRecord record) => Explain(() =>
    {
        if (record.Change is not QuarantineChange change) throw new FixException("There is nothing to delete here.");
        if (StateOf(record) == ChangeState.Waiting) throw new FixException("It hasn't moved yet. Restart your PC first.");
        change.Delete(Storage(record.Id));
        File.Delete(RecordFile(record.Id));
        return true;
    });

    /// <summary>Where a quarantined item is kept.</summary>
    internal string? ItemOf(ChangeRecord record) => record.Change is QuarantineChange ? Path.Combine(Storage(record.Id), "item") : null;

    internal bool IsOnDriveOf(string path) =>
        string.Equals(Path.GetPathRoot(Path.GetFullPath(folder)), Path.GetPathRoot(Path.GetFullPath(path)), StringComparison.OrdinalIgnoreCase);

    private string Storage(Guid id) => Path.Combine(folder, id.ToString("N"));
    private string RecordFile(Guid id) => Storage(id) + ".json";

    private void Save(ChangeRecord record)
    {
        var temporary = RecordFile(record.Id) + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(record, Json));
        File.Move(temporary, RecordFile(record.Id));
    }

    private void Forget(Guid id)
    {
        // Only ever deletes our own bookkeeping. An item still in there means something went wrong, so keep it.
        var storage = Storage(id);
        if (Path.Exists(Path.Combine(storage, "item"))) return;
        File.Delete(RecordFile(id));
        if (Directory.Exists(storage)) Directory.Delete(storage, true);
    }

    private static T Explain<T>(Func<T> action)
    {
        try { return action(); }
        catch (Exception e) when (e is UnauthorizedAccessException or SecurityException)
        {
            throw new FixException(Scanner.IsAdministrator
                ? "Windows or your antivirus said no to this change."
                : "Windows said no. Restart Sniffles as administrator and try again.", e);
        }
        catch (Exception e) when (e is IOException or COMException or Win32Exception or System.Management.ManagementException)
        {
            throw new FixException($"That didn't work. {e.Message}", e);
        }
    }
}
