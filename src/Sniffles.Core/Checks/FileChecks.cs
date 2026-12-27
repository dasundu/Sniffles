using System.Collections.Concurrent;
using System.IO.Enumeration;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

/// <summary>Finds folders that hold a build kit where no build kit belongs.</summary>
public sealed class PayloadFolderCheck : ICheck
{
    // Deep enough for every hiding place seen so far, without reading whole developer caches.
    private const int MaxDepth = 6;

    public string Name => "Hidden program folders";
    public string Description => "Programs hiding where programs shouldn't live";
    public bool LooksAtUser => true;

    public void Run(CheckContext context)
    {
        Search(context,
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
    }

    /// <summary>One pass that only stops at project files; a folder is looked at closely when it has one.</summary>
    public static void Search(CheckContext context, params string[] roots)
    {
        var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Much of the time is waiting, often for an antivirus that looks along. Small PCs get two at once, to stay usable.
        Parallel.ForEach(Partitioner.Create(roots.Where(Directory.Exists).SelectMany(r => Split(r, 2, MaxDepth)), EnumerablePartitionerOptions.NoBuffering),
            new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 4, 2, 4), CancellationToken = context.Cancellation }, part =>
            {
                var own = new CheckContext(context.Signatures, context.Cancellation); // a context isn't made for two threads
                var found = new List<string>();
                try
                {
                    using var search = new ProjectSearch(own, part.Folder, part.Depth);
                    while (search.MoveNext()) found.Add(search.Current);
                }
                catch (DirectoryNotFoundException) { } // removed while scanning
                lock (folders)
                {
                    folders.UnionWith(found);
                    context.Count(own.ItemsChecked);
                    foreach (var limit in own.Limitations) context.Limit(limit);
                }
            });

        foreach (var folder in folders.Order(StringComparer.OrdinalIgnoreCase))
        {
            string[] files;
            try { files = Directory.GetFiles(folder).Select(f => Path.GetFileName(f)).ToArray(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; } // removed while scanning
            if (Evaluate(files) is not { } hit) continue;
            var severity = PathRules.IsDisguised(folder + "\\") ? Severity.Danger : hit.Severity;
            context.Add(new Finding(severity, hit.Title, hit.Why, folder)
                .WithFix(severity == Severity.Danger ? QuarantineChange.For(folder, true) : null));
        }
    }

    /// <summary>The top levels one folder at a time, and everything below them in parts that can be searched side by side.</summary>
    private static IEnumerable<(string Folder, int Depth)> Split(string folder, int levels, int depth)
    {
        if (levels == 0) return [(folder, depth)];
        IEnumerable<string> children;
        try { children = Directory.GetDirectories(folder, "*", new EnumerationOptions { AttributesToSkip = Skipped }).Where(c => !IsSkipped(Path.GetFileName(c), c)); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { children = []; } // the search of the folder itself says so
        return children.SelectMany(c => Split(c, levels - 1, depth - 1)).Prepend((folder, 0));
    }

    private const FileAttributes Skipped = FileAttributes.ReparsePoint; // links can loop; hidden folders must be searched

    private static bool IsSkipped(ReadOnlySpan<char> name, string path) =>
        name.Equals("node_modules", StringComparison.OrdinalIgnoreCase)
        || path.Equals(Vault.UserFolder, StringComparison.OrdinalIgnoreCase); // things already in quarantine are not found again

    private sealed class ProjectSearch(CheckContext context, string root, int depth) : FileSystemEnumerator<string>(root, new EnumerationOptions
    {
        RecurseSubdirectories = depth > 0,
        MaxRecursionDepth = depth,
        AttributesToSkip = Skipped,
        IgnoreInaccessible = false,
    })
    {
        protected override bool ShouldIncludeEntry(ref FileSystemEntry entry) =>
            !entry.IsDirectory && IsProject(entry.FileName);

        // Building the full path for every folder would be slow, so only when the name could match.
        protected override bool ShouldRecurseIntoEntry(ref FileSystemEntry entry) =>
            !IsSkipped(entry.FileName, entry.FileName.Equals("Vault", StringComparison.OrdinalIgnoreCase) ? entry.ToFullPath() : "");

        protected override string TransformEntry(ref FileSystemEntry entry) => entry.Directory.ToString();

        protected override void OnDirectoryFinished(ReadOnlySpan<char> directory) => context.Count();

        protected override bool ContinueOnError(int error)
        {
            if (error == 5) context.Limit("I need administrator rights to look inside some folders.");
            return true;
        }
    }

    private static bool IsProject(ReadOnlySpan<char> file) =>
        file.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) || file.EndsWith(".vbproj", StringComparison.OrdinalIgnoreCase)
        || file.EndsWith(".proj", StringComparison.OrdinalIgnoreCase);

    public static RuleHit? Evaluate(IReadOnlyCollection<string> files)
    {
        bool Any(params string[] endings) => files.Any(f => endings.Any(e => f.EndsWith(e, StringComparison.OrdinalIgnoreCase)));
        if (!files.Any(f => IsProject(f))) return null;
        if (files.Contains("MSBuild.exe", StringComparer.OrdinalIgnoreCase))
            return new(Severity.Danger, "A folder holds its own copy of MSBuild and a project file",
                "Developer tools live in Program Files. Nobody copies them into a data folder without a reason, and the PavinLoader malware family has one: hiding.");
        if (Any(".cmd", ".bat") && Any(".resx"))
            return new(Severity.Review, "A folder holds a project with a start script",
                "If you're a developer and it's yours, fine. If you're not, ask someone who is.");
        return null;
    }
}

public sealed class TempFilesCheck : ICheck
{
    public string Name => "Temporary files";
    public string Description => "Digital dust bunnies";

    public void Run(CheckContext context)
    {
        long total = 0;
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var file in new DirectoryInfo(Path.GetTempPath()).EnumerateFiles("*", options))
        {
            context.Count();
            try { total += file.Length; } catch (IOException) { } // deleted while scanning
        }
        if (total > 500L << 20)
            context.Add(new Finding(Severity.Info, $"{total / (double)(1L << 30):0.0} GB of temporary files",
                "Nothing dangerous, just clutter. Windows can sweep it up for you in Storage settings.", Path.GetTempPath()) { SettingsPage = "ms-settings:storagesense" });
    }
}
