using Microsoft.Win32;

namespace Sniffles.Core;

/// <summary>Calls back shortly after something changes in the places Windows starts programs from.</summary>
public sealed class StartupNotice : IDisposable
{
    private static readonly TimeSpan Settle = TimeSpan.FromSeconds(3); // an installer makes several changes in a row

    private static readonly (RegistryHive Hive, RegistryView View, string Path, bool Subkeys)[] Keys =
    [
        (RegistryHive.CurrentUser, RegistryView.Registry64, WatchGuard.RunKey, false),
        (RegistryHive.CurrentUser, RegistryView.Registry64, WatchGuard.ApprovedKey, false),
        (RegistryHive.LocalMachine, RegistryView.Registry64, WatchGuard.RunKey, false),
        (RegistryHive.LocalMachine, RegistryView.Registry32, WatchGuard.RunKey, false),
        // Has the list of scheduled tasks, but not when they ran, so it is quiet until one is added or changed.
        (RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", true),
    ];

    private readonly RegistryWatch?[] _keys = new RegistryWatch?[Keys.Length];
    private readonly List<FileSystemWatcher> _folders = [];
    private readonly Timer _timer;

    public StartupNotice(Action changed)
    {
        _timer = new Timer(_ => changed());
        foreach (var folder in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup }.Select(Environment.GetFolderPath).Where(Directory.Exists))
        {
            var watcher = new FileSystemWatcher(folder) { NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite };
            watcher.Created += (_, _) => Soon();
            watcher.Changed += (_, _) => Soon();
            watcher.Renamed += (_, _) => Soon();
            watcher.EnableRaisingEvents = true;
            _folders.Add(watcher);
        }
        Refresh();
    }

    /// <summary>Starts watching keys that didn't exist before, or were deleted and made again.</summary>
    public void Refresh()
    {
        for (var i = 0; i < Keys.Length; i++)
        {
            if (_keys[i]?.IsAlive == true) continue;
            _keys[i]?.Dispose();
            _keys[i] = RegistryWatch.Start(Keys[i].Hive, Keys[i].View, Keys[i].Path, Keys[i].Subkeys, Soon);
        }
    }

    private void Soon()
    {
        try { _timer.Change(Settle, Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { } // a last change while closing down
    }

    public void Dispose()
    {
        foreach (var key in _keys) key?.Dispose();
        foreach (var folder in _folders) folder.Dispose();
        _timer.Dispose();
    }
}
