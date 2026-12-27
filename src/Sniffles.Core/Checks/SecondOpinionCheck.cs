using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

/// <summary>Shows unsigned programs and scripts from the usual landing places to the PC's own antivirus.</summary>
public sealed class SecondOpinionCheck : ICheck
{
    private const long MaxSize = 32L << 20;
    private const int MaxDepth = 4;
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(20);
    private static readonly HashSet<string> Runnable = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".scr", ".com", ".msi", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".bat", ".cmd" };

    private const string NoAnswer = "Your antivirus didn't answer. Is it switched on?";

    public string Name => "Second opinion";
    public string Description => "I show the odd-looking files to your antivirus and ask \"do you know this guy?\"";
    public bool LooksAtUser => true;

    public void Run(CheckContext context)
    {
        using var antivirus = AntivirusOpinion.Open();
        if (antivirus is null)
        {
            context.Limit("Your antivirus doesn't take questions from other programs, or there isn't one, so I couldn't ask.");
            return;
        }
        if (antivirus.IsHarmful("Hello, anyone there?"u8.ToArray(), "Sniffles") is null)
        {
            context.Limit(NoAnswer);
            return;
        }
        // A paused antivirus also finds nothing, so its answers are worth nothing tomorrow.
        var memory = !Scanner.IsAdministrator && ProtectionCheck.ActiveAntivirus() is { Count: > 0 } active
            ? new AnswerMemory(Path.Combine(UserData.Folder, "asked.json"), string.Join(", ", active), DateTime.UtcNow) : AnswerMemory.None;
        try { Ask(context, Places(), antivirus.IsHarmful, Budget, memory); }
        finally { memory.Save(); }
    }

    public static void Ask(CheckContext context, IEnumerable<string> places, Func<byte[], string, bool?> isHarmful, TimeSpan budget, AnswerMemory memory)
    {
        // Newest first: if time runs out, what arrived lately has been looked at.
        var files = places.Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists).SelectMany(Find)
            .DistinctBy(f => f.Path, StringComparer.OrdinalIgnoreCase).OrderByDescending(f => f.Arrived).ToList();
        var watch = Stopwatch.StartNew();
        int asked = 0, silent = 0;
        // Checking signatures is slow, so three at once. Everything else happens one at a time, the questions to the
        // antivirus too: Windows doesn't promise that asking several at once is safe.
        Parallel.ForEach(Partitioner.Create(files, EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = 3, CancellationToken = context.Cancellation }, (file, loop) =>
        {
            var (path, arrived) = file;
            lock (files)
            {
                if (watch.Elapsed > budget)
                {
                    context.Limit("There were a lot of files, so I only asked about the newest ones.");
                    loop.Stop();
                    return;
                }
                context.Count();
            }
            byte[] content;
            try { content = File.ReadAllBytes(path); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return; } // in use, or already taken away by the antivirus
            // Reading is quick. The signature and the antivirus take nearly all the time.
            var fingerprint = AnswerMemory.Fingerprint(content);
            lock (files) if (memory.Knows(fingerprint, arrived.UtcDateTime)) return;
            var signature = context.Signatures.Verify(path).State;
            lock (files)
            {
                // Signed programs have a known maker; asking about each one would take minutes.
                if (signature == SignatureState.Valid) memory.Remember(fingerprint);
                if (signature is SignatureState.Valid or SignatureState.Unreadable) return;
                asked++;
                var answer = isHarmful(content, path);
                if (answer is null) silent++;
                if (answer is false) memory.Remember(fingerprint);
                if (answer is true)
                    context.Add(new Finding(Severity.Danger, $"Your antivirus says this is harmful: {Path.GetFileName(path)}",
                        "I asked the antivirus on this PC, and it recognised this file. Don't open it. Quarantine it here, then let your antivirus do a full scan.",
                        path).WithFix(QuarantineChange.For(path, false)));
            }
        });
        if (asked > 0 && silent == asked) context.Limit(NoAnswer);
    }

    private static IEnumerable<string> Places() =>
    [
        Downloads(),
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
        Path.GetTempPath(),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows"),
        Path.Combine(Environment.GetEnvironmentVariable("PUBLIC") ?? @"C:\Users\Public", "Downloads"),
        .. DownloadFolders.Chosen(),
    ];

    private static FileSystemEnumerable<(string Path, DateTimeOffset Arrived)> Find(string root) =>
        new(root, (ref FileSystemEntry e) => (e.ToFullPath(), e.CreationTimeUtc > e.LastWriteTimeUtc ? e.CreationTimeUtc : e.LastWriteTimeUtc),
            new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = MaxDepth, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint })
        {
            ShouldIncludePredicate = (ref FileSystemEntry e) => !e.IsDirectory && e.Length is > 0 and <= MaxSize
                && Runnable.GetAlternateLookup<ReadOnlySpan<char>>().Contains(Path.GetExtension(e.FileName)),
            ShouldRecursePredicate = (ref FileSystemEntry e) => !e.FileName.Equals("node_modules", StringComparison.OrdinalIgnoreCase),
        };

    /// <summary>People move this folder to other drives, so ask Windows where it is.</summary>
    public static string Downloads()
    {
        if (SHGetKnownFolderPath(new Guid("374DE290-123F-4565-9164-39C4925E467B"), 0, IntPtr.Zero, out var path) != 0) return "";
        try { return Marshal.PtrToStringUni(path) ?? ""; }
        finally { Marshal.FreeCoTaskMem(path); }
    }

    [DllImport("shell32.dll")] private static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);
}
