using System.Runtime.InteropServices;
using System.Security;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Sniffles.Core;

/// <summary>Windows says when a registry key changes, so nobody has to keep looking. Only opens the key for reading.</summary>
public sealed class RegistryWatch : IDisposable
{
    private readonly RegistryKey _key;
    private readonly bool _subkeys;
    private readonly Action _changed;
    private readonly AutoResetEvent _signal = new(false);
    private readonly RegisteredWaitHandle _wait;
    private bool _disposed;

    /// <summary>False when Windows stopped telling us, for example because the key was deleted.</summary>
    public bool IsAlive { get; private set; }

    private RegistryWatch(RegistryKey key, bool subkeys, Action changed)
    {
        (_key, _subkeys, _changed) = (key, subkeys, changed);
        IsAlive = Ask();
        _wait = ThreadPool.RegisterWaitForSingleObject(_signal, (_, _) => OnSignal(), null, Timeout.Infinite, false);
    }

    /// <summary>Null when the key doesn't exist or can't be read.</summary>
    public static RegistryWatch? Start(RegistryHive hive, RegistryView view, string path, bool subkeys, Action changed)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            return root.OpenSubKey(path, false) is { } key ? new RegistryWatch(key, subkeys, changed) : null;
        }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException or IOException) { return null; }
    }

    private void OnSignal()
    {
        lock (_signal)
        {
            if (_disposed) return;
            IsAlive = Ask(); // first ask again, then tell: a change in between is then not missed
        }
        _changed();
    }

    // Names and values, and not tied to the thread that asked: pool threads come and go.
    private bool Ask() => RegNotifyChangeKeyValue(_key.Handle, _subkeys, 0x1 | 0x4 | 0x10000000, _signal.SafeWaitHandle, true) == 0;

    public void Dispose()
    {
        lock (_signal)
        {
            if (_disposed) return;
            _disposed = true;
        }
        _wait.Unregister(null);
        _key.Dispose();
        _signal.Dispose();
    }

    [DllImport("advapi32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegNotifyChangeKeyValue(SafeRegistryHandle key, [MarshalAs(UnmanagedType.Bool)] bool subkeys, uint what, SafeWaitHandle signal, [MarshalAs(UnmanagedType.Bool)] bool asynchronous);
}
