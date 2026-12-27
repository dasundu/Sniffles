using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.App;

/// <summary>
/// "Keep watch": a second, windowless Sniffles that looks at new downloads, notices new startup programs and does
/// a weekly checkup. Off until the user switches it on. It can't stop a program as it starts: that takes a driver, and
/// is the antivirus's job. If the user wants, it locks dangerous downloads away before they are opened.
/// </summary>
internal static class Watch
{
    private const string RunName = UserData.Name;
    // The installer uses this name too, to stop the watcher before it replaces the program.
    private const string StopName = @"Local\" + UserData.Name + ".Watch.Stop", OneName = @"Local\" + UserData.Name + ".Watch";

    private static string Command => $"\"{Environment.ProcessPath}\" --watch";

    public static bool IsOn => WatchGuard.Now() == WatchState.On;

    public static void TurnOn()
    {
        using (var approved = Registry.CurrentUser.OpenSubKey(WatchGuard.ApprovedKey, true)) approved?.DeleteValue(RunName, false);
        using (var key = Registry.CurrentUser.CreateSubKey(WatchGuard.OwnKey, true)) key.SetValue(RunName, Command);
        AppState.Current.WatchCommand = Command;
        Start();
    }

    public static void TurnOff()
    {
        AppState.Current.WatchCommand = null; // first, or it would look like something else did it
        using (var key = Registry.CurrentUser.OpenSubKey(WatchGuard.OwnKey, true)) key?.DeleteValue(RunName, false);
        if (EventWaitHandle.TryOpenExisting(StopName, out var stop)) using (stop) stop.Set();
    }

    /// <summary>Starts the watcher again if it should be running and isn't, for example because something closed it.</summary>
    public static void Wake()
    {
        if (Scanner.IsAdministrator || !IsOn) return;
        RememberCommand();
        if (Mutex.TryOpenExisting(OneName, out var running)) running.Dispose();
        else Start(); // which also frees a file that it was checking when it was closed
    }

    private static void Start() => Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "--watch"))?.Dispose();

    /// <summary>For people who switched it on in a version that didn't remember its command yet.</summary>
    private static void RememberCommand()
    {
        using var key = Registry.CurrentUser.OpenSubKey(WatchGuard.OwnKey);
        if (AppState.Current.WatchCommand is null && key?.GetValue(RunName) as string == Command) AppState.Current.WatchCommand = Command;
    }

    private static readonly List<IDisposable> Alive = [];
    private static readonly Dictionary<string, FileSystemWatcher> Folders = new(StringComparer.OrdinalIgnoreCase);
    private static volatile string[] _roots = []; // the same folders, for the threads that report files
    private static readonly HashSet<string> Commands = [];
    private static StartupNotice? _startups;
    private static RegistryWatch? _runBox;
    private static WatchState _told = WatchState.On;
    private static readonly GuardNotice Guards = new();
    private static readonly HashSet<string> Busy = new(StringComparer.OrdinalIgnoreCase);
    private static bool _checking, _looking, _lookAgain;
    private static readonly Holding Holding = new(Vault.Current, AppState.Current);
    // Going back to its own name after a failed try looks like a new arrival, and would start it all over again.
    private static readonly HashSet<(string, long, DateTime)> CouldNotHold = [];

    /// <summary>For testing: the one folder to watch for downloads.</summary>
    public static string? Only { get; set; }

    /// <summary>Runs until the user signs out or switches it off. Returns false if one is already running.</summary>
    /// <param name="hurry">For testing: does the weekly checkup without waiting for a quiet moment.</param>
    public static bool Run(Application app, bool hurry)
    {
        var one = new Mutex(true, OneName, out var first);
        if (!first) { one.Dispose(); return false; }
        var stop = new EventWaitHandle(false, EventResetMode.AutoReset, StopName);
        ThreadPool.RegisterWaitForSingleObject(stop, (_, _) => app.Dispatcher.BeginInvoke(() => app.Shutdown()), null, Timeout.Infinite, true);
        Alive.AddRange([one, stop]);
        StartBlock.Recover();
        app.Exit += (_, _) => StartBlock.LiftAll();

        RememberCommand();
        Commands.UnionWith(RecentCommands().Select(c => c.Command)); // what was there before is for the checkup
        // Windows says when something changes, so there is nothing to do in between.
        _startups = new StartupNotice(() => app.Dispatcher.BeginInvoke(() => _ = Look(false)));
        Refresh(app);

        // Slow on purpose: for the weekly checkup, and for anything Windows forgot to mention.
        var ticks = 0;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(10) };
        timer.Tick += async (_, _) =>
        {
            await LookAtAntivirus();
            if (++ticks % 6 != 0) { await CheckUp(); return; }
            Refresh(app);
            await Look(true);
        };
        timer.Start();
        _ = Look(hurry);
        return true;
    }

    /// <summary>Follows folders that were picked, moved or deleted since last time.</summary>
    private static async void Refresh(Application app)
    {
        _startups?.Refresh();
        if (_runBox?.IsAlive != true)
        {
            _runBox?.Dispose();
            _runBox = RegistryWatch.Start(RegistryHive.CurrentUser, RegistryView.Registry64, PastedCommands.RunBox, false, () => app.Dispatcher.BeginInvoke(Pasted));
            Pasted(); // on a new account the list only exists after the first command
        }

        var folders = Only is { } only ? [only] : await Task.Run(DownloadFolders.ToWatch);
        foreach (var gone in Folders.Keys.Except(folders, StringComparer.OrdinalIgnoreCase).ToList()) Forget(gone);
        foreach (var folder in folders.Where(f => !Folders.ContainsKey(f)))
            try
            {
                var watcher = new FileSystemWatcher(folder)
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName, InternalBufferSize = 64 << 10,
                    IncludeSubdirectories = Only is not null || DownloadFolders.MayLookInside(folder),
                };
                // Browsers download under another name and rename at the end; other programs write straight away.
                watcher.Created += (_, e) => Came(app, folder, e.FullPath, false);
                watcher.Renamed += (_, e) => Came(app, folder, e.FullPath, true);
                // Too many files at once, or the folder went away. Start again, but not in a tight loop.
                watcher.Error += (_, _) => app.Dispatcher.BeginInvoke(async () => { Forget(folder); await Task.Delay(2000); Refresh(app); });
                watcher.EnableRaisingEvents = true;
                Folders[folder] = watcher;
                _roots = [.. Folders.Keys];
            }
            catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException) { } // went away just now
    }

    private static void Forget(string folder)
    {
        if (Folders.Remove(folder, out var watcher)) watcher.Dispose();
        _roots = [.. Folders.Keys];
    }

    private static IReadOnlyList<PastedCommand> RecentCommands() => PastedCommands.Recent(new CheckContext(new SignatureVerifier(), default));

    /// <summary>Something was run with Windows+R. Too late to stop it, but every minute counts now.</summary>
    private static void Pasted()
    {
        foreach (var command in RecentCommands().Where(c => Commands.Add(c.Command)))
            if (PastedCommands.Evaluate(command) is { Severity: Severity.Danger })
                new NudgeWindow(Mood.Sick, "Did a website tell you to paste that?",
                    "The command you just ran is a well-known trick to get malware onto your PC. If you didn't type it yourself, go offline now. I'll show you what to do next.",
                    true, () => OpenApp("--page", "help")).Show();
    }

    private static readonly FolderBatches Unpacked = new(TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(10), batch => LookInside(batch));

    private static void Came(Application app, string root, string path, bool renamed)
    {
        // One download folder can be inside another; then the inner one has its own watcher.
        if (_roots.Any(f => f.Length > root.Length && QuarantineRules.IsInside(path, f))) return;
        if (FolderBatches.FolderOf(root, path) is { } folder) Unpacked.FileArrived(folder, path);
        else if (Directory.Exists(path)) Unpacked.FolderArrived(path);
        else Arrived(app, path, renamed);
    }

    private static async void Arrived(Application app, string path, bool renamed)
    {
        if (!FileInspector.IsInteresting(path)) return;
        // The second half: the name it gets for a moment while it moves to another drive.
        lock (Busy) if (Busy.Any(b => path.StartsWith(b + ".sniffles-", StringComparison.OrdinalIgnoreCase)) || !Busy.Add(path)) return;
        try
        {
            var hold = AppState.Current.HoldDownloads;
            // Before anything else, so nobody can be quicker than the check.
            using var block = hold ? StartBlock.For(path) : null;
            if (!await IsFinished(path, renamed, block)) return;
            if (await Task.Run(() => Holding.IsLetGo(path))) return;
            var verdict = await Task.Run(() => Inspect(path));
            if (verdict.Advice != Advice.Stop && verdict.From is null)
            {
                block?.Lift();
                // Browsers write down the website just after they give the file its name.
                await Task.Delay(800);
                if (FileInspector.Origin(path) is { } site && FileInspector.LooksPirated(Path.GetFileName(path), site)) verdict = await Task.Run(() => Inspect(path));
            }
            if (verdict.Advice == Advice.Fine) return;
            if (hold && Holding.IsWanted(verdict))
            {
                var stamp = Stamp(path);
                lock (CouldNotHold) if (CouldNotHold.Contains(stamp)) return;
                if (await Hold(verdict) is { } held)
                {
                    await app.Dispatcher.InvokeAsync(() => ShowHeld(Path.GetFileName(path), held));
                    return;
                }
                if (!File.Exists(path)) return; // the antivirus or the user was quicker
                lock (CouldNotHold) CouldNotHold.Add(stamp);
            }
            if (verdict.Advice == Advice.Careful && !AppState.Current.StayOffline)
            {
                var asking = Task.Run(() => RealOrNot.AskAsync(verdict, InstallerList.Create(), TimeSpan.FromSeconds(20)));
                await Task.WhenAny(asking, Task.Delay(3000)); // no longer, or it feels as if the file is broken
                block?.Lift();
                verdict = await asking;
                if (verdict.Advice == Advice.Fine || !File.Exists(path)) return;
            }
            block?.Lift();
            var worst = verdict.Reasons.Where(r => r.Advice == verdict.Advice).ToList();
            await app.Dispatcher.InvokeAsync(() => Warn(verdict.Advice, Path.GetFileName(path), (verdict.CallsItself is null ? worst[0] : worst[^1]).Text, path,
                verdict.CallsItself is { } twin ? $"Is this the real {twin.Name}?" : verdict.IsUnknown ? "I don't know this one" : null));
        }
        finally { lock (Busy) Busy.Remove(path); }
    }

    private static void Warn(Advice advice, string name, string reason, string path, string? title = null) =>
        new NudgeWindow(advice == Advice.Stop ? Mood.Sick : Mood.Suspicious, title ?? (advice == Advice.Stop ? "Hold on! Don't open that" : "Before you open that..."),
            $"{name}\n\n{reason}", advice == Advice.Stop, () => OpenApp("--check", path)).Show();

    private static readonly SemaphoreSlim OneFolder = new(1);
    private static readonly HashSet<string> ToldInside = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Something was unpacked, or a program was added to a folder. In a folder that was already there, only dangerous
    /// files are worth a message: whoever writes programs makes unsigned ones all day.
    /// </summary>
    private static async void LookInside(FolderBatch batch)
    {
        await OneFolder.WaitAsync();
        try
        {
            // What is still being written now comes along again later, or is for the checkup.
            await Task.WhenAny(Task.WhenAll(batch.Files.Select(f => IsFinished(f, true))), Task.Delay(TimeSpan.FromSeconds(20)));
            var (all, whole) = await Task.Run(() =>
            {
                if (!batch.IsNew) return (batch.Files.Where(File.Exists).Select(Inspect).ToList(), Advice.Fine);
                if (!Directory.Exists(batch.Folder)) return ([], Advice.Fine);
                var verdict = Inspect(batch.Folder);
                return (verdict.Inside.Append(verdict with { Inside = [] }).ToList(), verdict.Advice);
            });
            if (all.Count == 0) return;
            var bad = await Task.Run(() => all.Where(v => Holding.IsWanted(v) && !Holding.IsLetGo(v.Path)).ToList());
            var held = new List<Held>();
            if (AppState.Current.HoldDownloads)
                foreach (var verdict in bad.ToList())
                {
                    var stamp = Stamp(verdict.Path);
                    lock (CouldNotHold) if (CouldNotHold.Contains(stamp)) continue;
                    if (await Hold(verdict) is { } one) { held.Add(one); bad.Remove(verdict); }
                    else lock (CouldNotHold) CouldNotHold.Add(stamp);
                }
            bad.RemoveAll(v => !File.Exists(v.Path));

            var folder = Path.GetFileName(batch.Folder);
            await Application.Current.Dispatcher.InvokeAsync(() =>
            {
                if (held.Count > 0)
                    ShowHeld($"{string.Join("\n", held.Take(3).Select(h => Path.GetFileName(((QuarantineChange)h.Record.Change).Path)))}{(held.Count > 3 ? $"\nand {held.Count - 3} more" : "")}\nin the folder {folder}",
                        held.OrderByDescending(h => h.WasOpen).First());
                if (bad.FirstOrDefault(v => ToldInside.Add(v.Path)) is { } open)
                    Warn(Advice.Stop, $"{Path.GetFileName(open.Path)}\nin the folder {folder}", open.Reasons[0].Text, batch.Folder);
                // A note that says "switch off your antivirus" is about everything in the folder.
                else if (whole == Advice.Stop && all[..^1].All(v => v.Advice != Advice.Stop) && ToldInside.Add(batch.Folder + "|stop"))
                    Warn(Advice.Stop, $"The folder {folder}", all[^1].Reasons[0].Text, batch.Folder);
                else if (batch.IsNew && held.Count == 0 && all[..^1].FirstOrDefault(v => v.Advice == Advice.Careful && FileInspector.StartsSomething(v.Path)) is { } careful && ToldInside.Add(batch.Folder + "|careful"))
                    Warn(Advice.Careful, $"{Path.GetFileName(careful.Path)}\nin the folder {folder}", careful.Reasons[0].Text, batch.Folder);
            });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } // the folder went away meanwhile
        finally { OneFolder.Release(); }
    }

    private static (string, long, DateTime) Stamp(string path)
    {
        var file = new FileInfo(path);
        return file.Exists ? (path, file.Length, file.LastWriteTimeUtc) : (path, 0, default);
    }

    /// <summary>A browser or antivirus can hold on to a new file for a moment. Null when a warning has to do.</summary>
    private static async Task<Held?> Hold(FileVerdict verdict)
    {
        for (var attempt = 1; ; attempt++)
            try { return await Task.Run(() => Holding.Take(verdict)); }
            catch (Exception e) when (e is FixException or IOException or UnauthorizedAccessException)
            {
                if (attempt == 3 || !File.Exists(verdict.Path)) return null;
                await Task.Delay(500);
            }
    }

    private static void ShowHeld(string name, Held held)
    {
        if (held.WasOpen)
            new NudgeWindow(Mood.Sick, "That was already open", $"{name}\n\n{held.Record.Reason}\n\nI closed it and locked it away, but it may have done something first. Go offline now. I'll show you what to do next.",
                true, () => OpenApp("--page", "help"), "Show me what to do").Show();
        else
            new NudgeWindow(Mood.Suspicious, "I locked that download away", $"{name}\n\n{held.Record.Reason}\n\nIt can't be opened now, and nothing is deleted. If you're sure about it, you can put it back.",
                true, () => OpenApp("--page", "changes"), "Show me").Show();
    }

    /// <summary>Waits until nothing is writing to the file any more. False if it went away.</summary>
    /// <param name="complete">It got its name at the end, as with a browser. Otherwise it must also stop growing.</param>
    private static async Task<bool> IsFinished(string path, bool complete, StartBlock? block = null)
    {
        var clock = Stopwatch.StartNew();
        for (long last = -1; clock.Elapsed.TotalSeconds < 600; await Task.Delay(clock.Elapsed.TotalSeconds < 5 ? 150 : 1000))
        {
            if (!File.Exists(path)) return false;
            block?.Renew();
            try
            {
                using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (file.Length > 0 && (complete || file.Length == last)) return true;
                last = file.Length;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { return false; }
        }
        return false;
    }

    public static FileVerdict Inspect(string path)
    {
        using var antivirus = AntivirusOpinion.Open();
        return new FileInspector(new SignatureVerifier(), antivirus is null ? null : antivirus.IsHarmful).Inspect(path);
    }

    private static async Task Look(bool mayCheckUp)
    {
        if (_looking) { _lookAgain = true; return; }
        _looking = true;
        try
        {
            var state = WatchGuard.Now();
            if (state != _told && WatchGuard.Explain(state) is var (title, text))
                new NudgeWindow(Mood.Suspicious, title, $"{text}\n\nWasn't you? Then switch me back on and let me check your PC.", true, () => OpenApp("--page", "watch")).Show();
            _told = state;

            var fresh = (await Task.Run(() => StartupWatch.New(AppState.Current, StartupWatch.Now()))).Where(i => i.Command != Command).ToList();
            if (fresh.Count > 0)
                new NudgeWindow(Mood.Suspicious, "Something new starts with Windows",
                    $"{string.Join("\n", fresh.Take(4).Select(i => i.Name))}\n\nDid you just install something? Then it's probably that. If not, have a look.",
                    false, () => OpenApp("--page", "startup")).Show();
        }
        finally { _looking = false; }
        if (_lookAgain) { _lookAgain = false; await Look(false); } // something changed while looking
        if (mayCheckUp) await CheckUp();
    }

    /// <summary>Two looks in a row, so a pause for an update or an installer goes unmentioned.</summary>
    private static async Task LookAtAntivirus()
    {
        var (guarded, name) = await Task.Run(ProtectionCheck.Guard);
        if (Guards.Look(guarded))
            new NudgeWindow(Mood.Suspicious, "Your antivirus is off",
                $"{name} has been off for a while.\n\nDid you pause it? Then switch it back on now. If it wasn't you, let me check your PC, because malware likes to do that.",
                true, () => OpenApp("--scan")).Show();
    }

    private static async Task CheckUp()
    {
        if (_checking) return;
        _checking = true;
        try
        {
            var cleaned = AppState.Current.CleanedUp;
            var second = cleaned?.IsDue(DateTime.Now, CleanedUp.WindowsStarted) == true;
            if (!second && (SystemParameters.PowerLineStatus == PowerLineStatus.Offline || DateTime.Now - AppState.Current.LastCheckup < TimeSpan.FromDays(7))) return;
            using (var self = Process.GetCurrentProcess()) self.PriorityClass = ProcessPriorityClass.BelowNormal;
            var results = await new Scanner().RunAsync();
            using (var self = Process.GetCurrentProcess()) self.PriorityClass = ProcessPriorityClass.Normal;
            AppState.Current.LastCheckup = DateTime.Now;
            var serious = results.SelectMany(r => r.Findings).Where(f => f.Severity == Severity.Danger).ToList();
            if (second)
            {
                AppState.Current.CleanedUp = null;
                var back = CleanUp.CameBack(cleaned!.Keys, results);
                if (back.Count > 0)
                {
                    new NudgeWindow(Mood.Sick, "Something I cleaned up came back", $"{back[0].Title}\n\nSo something on this PC keeps putting it there. Go offline and open me.", true, () => OpenApp("--scan")).Show();
                    return;
                }
                if (serious.Count == 0) new NudgeWindow(Mood.Happy, "Nothing came back", "I looked again after the clean-up, and it's still gone.", false, () => OpenApp()).Show();
            }
            if (serious.Count > 0) // no news is good news, so a clean week stays quiet
                new NudgeWindow(Mood.Sick, $"{(second ? "Second look" : "Weekly checkup")}: {serious.Count} serious {(serious.Count == 1 ? "problem" : "problems")}",
                    serious[0].Title, true, () => OpenApp("--scan")).Show();
        }
        finally { _checking = false; }
    }

    private static void OpenApp(params string[] arguments) => Process.Start(new ProcessStartInfo(Environment.ProcessPath!, arguments))?.Dispose();
}
