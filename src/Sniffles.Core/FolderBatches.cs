namespace Sniffles.Core;

/// <param name="IsNew">The folder itself has just arrived, so all of it deserves a look. Otherwise only the new files do.</param>
public sealed record FolderBatch(string Folder, IReadOnlyList<string> Files, bool IsNew);

/// <summary>
/// Collects what arrives in folders inside a download folder, usually an unpacked zip. The files come one by one, but
/// belong together, so they are handed on as one when it has been quiet for a moment.
/// </summary>
public sealed class FolderBatches(TimeSpan settle, TimeSpan longest, Action<FolderBatch> ready) : IDisposable
{
    private const int MaxFiles = 100;
    private static readonly TimeSpan New = TimeSpan.FromMinutes(10);

    private sealed class Batch(Timer timer)
    {
        public Timer Timer { get; } = timer;
        public DateTime Started { get; } = DateTime.UtcNow;
        public HashSet<string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly Dictionary<string, Batch> _open = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _new = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    /// <summary>The folder right under the download folder that this belongs to. Null for something directly in it.</summary>
    public static string? FolderOf(string root, string path)
    {
        var inside = Path.GetRelativePath(root, path);
        var end = inside.IndexOf('\\');
        return end <= 0 || inside.StartsWith("..") || Path.IsPathRooted(inside) ? null : Path.Combine(root, inside[..end]);
    }

    /// <summary>Tools for developers put thousands of files in these, all the time.</summary>
    public static bool IsWorthALook(string path) => FileInspector.StartsSomething(path)
        && !path.Contains(@"\node_modules\", StringComparison.OrdinalIgnoreCase) && !path.Contains(@"\.git\", StringComparison.OrdinalIgnoreCase);

    public void FolderArrived(string folder) => Add(folder, null);

    public void FileArrived(string folder, string file)
    {
        if (IsWorthALook(file)) Add(folder, file);
    }

    private void Add(string folder, string? file)
    {
        lock (_open)
        {
            if (_disposed) return;
            var now = DateTime.UtcNow;
            if (file is null)
            {
                foreach (var old in _new.Where(n => now - n.Value > New).Select(n => n.Key).ToList()) _new.Remove(old);
                _new[folder] = now;
            }
            if (!_open.TryGetValue(folder, out var batch)) _open[folder] = batch = new Batch(new Timer(_ => Hand(folder)));
            if (file is not null && batch.Files.Count < MaxFiles) batch.Files.Add(file);
            var left = longest - (now - batch.Started); // a huge zip must not put it off for minutes
            batch.Timer.Change(left < settle ? left > TimeSpan.Zero ? left : TimeSpan.Zero : settle, Timeout.InfiniteTimeSpan);
        }
    }

    private void Hand(string folder)
    {
        FolderBatch done;
        lock (_open)
        {
            if (_disposed || !_open.Remove(folder, out var batch)) return;
            batch.Timer.Dispose();
            done = new FolderBatch(folder, batch.Files.ToList(), _new.TryGetValue(folder, out var since) && DateTime.UtcNow - since <= New);
        }
        ready(done);
    }

    public void Dispose()
    {
        lock (_open)
        {
            _disposed = true;
            foreach (var batch in _open.Values) batch.Timer.Dispose();
            _open.Clear();
        }
    }
}
