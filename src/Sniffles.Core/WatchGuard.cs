using Microsoft.Win32;

namespace Sniffles.Core;

public enum WatchState { Off, On, Removed, Changed, Blocked }

/// <summary>
/// Tells "the user switched Keep watch off" apart from "something else did". Sniffles only says so and never puts
/// itself back: a program that can't be removed is exactly what it warns about.
/// </summary>
public static class WatchGuard
{
    public const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    /// <summary>Where Sniffles puts its own entry. A Debug build must not really start with Windows.</summary>
#if DEBUG
    public const string OwnKey = @"Software\Sniffles Test\Run";
#else
    public const string OwnKey = RunKey;
#endif
    /// <summary>Where Task Manager keeps which startup programs are switched off.</summary>
    public const string ApprovedKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

    public static WatchState Now()
    {
        using var run = Registry.CurrentUser.OpenSubKey(OwnKey);
        using var approved = Registry.CurrentUser.OpenSubKey(ApprovedKey);
        return State(AppState.Current.WatchCommand, run?.GetValue(UserData.Name) as string, approved?.GetValue(UserData.Name) as byte[]);
    }

    /// <param name="remembered">The startup command Sniffles wrote when the user switched it on; null when they didn't.</param>
    public static WatchState State(string? remembered, string? registered, byte[]? approved)
    {
        if (string.IsNullOrEmpty(registered)) return remembered is null ? WatchState.Off : WatchState.Removed;
        // Versions before 0.7 didn't remember their command.
        if (remembered is null ? !registered.EndsWith("--watch") : registered != remembered) return remembered is null ? WatchState.Off : WatchState.Changed;
        return approved is [var flags, ..] && (flags & 1) == 1 ? WatchState.Blocked : WatchState.On;
    }

    public static (string Title, string Text)? Explain(WatchState state) => state switch
    {
        WatchState.Removed => ("Something switched off Keep watch",
            "I used to start with Windows, but my startup entry is gone. A clean-up tool can do that, and so can malware that doesn't like being watched."),
        WatchState.Changed => ("Something changed how Keep watch starts",
            "My startup entry now starts something else. If you moved me to another folder, that explains it. If not, malware may be using my name."),
        WatchState.Blocked => ("Keep watch is blocked from starting",
            "Windows has been told to skip me when you sign in. If you did that in Task Manager or Settings, fine. If not, something doesn't like being watched."),
        _ => null,
    };
}
