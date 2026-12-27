using System.Diagnostics;
using System.Management;
using Microsoft.Win32;
using Sniffles.Core.Checks;

namespace Sniffles.Core.Fixes;

public enum ExceptionKind { Path, Process, Extension }

/// <summary>
/// The things Microsoft Defender doesn't look at. Windows lets nobody but Defender itself write this list, not even
/// an administrator, so Defender has to be running. While another antivirus is in charge it only wakes up for a few
/// seconds, when the user switches on "Periodic scanning".
/// </summary>
public static class DefenderExceptions
{
    private const string Scope = @"root\Microsoft\Windows\Defender", Preferences = "MSFT_MpPreference";

    private static string Folder(ExceptionKind kind) => kind switch { ExceptionKind.Path => "Paths", ExceptionKind.Process => "Processes", _ => "Extensions" };

    /// <summary>Needs an administrator. Throws when Windows refuses, so that never looks like an empty list.</summary>
    public static IReadOnlyList<string> Saved(ExceptionKind kind)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey($@"SOFTWARE\Microsoft\Windows Defender\Exclusions\{Folder(kind)}", false);
        return key?.GetValueNames() ?? [];
    }

    /// <summary>Its program can run for a moment before it answers, so the answer is what counts.</summary>
    public static bool IsAwake()
    {
        var running = Process.GetProcessesByName("MsMpEng");
        foreach (var process in running) process.Dispose();
        if (running.Length == 0) return false; // asking takes much longer than this
        try { return Wmi.Query(Scope, $"SELECT ComputerID FROM {Preferences}").Count > 0; }
        catch (Exception e) when (e is ManagementException or System.Runtime.InteropServices.COMException) { return false; }
    }

    /// <param name="method">Add or Remove, the names Defender uses.</param>
    internal static void Change(string method, ExceptionKind kind, string item)
    {
        try
        {
            using var preferences = new ManagementClass(Scope, Preferences, null);
            using var arguments = preferences.GetMethodParameters(method);
            arguments[$"Exclusion{kind}"] = new[] { item };
            preferences.InvokeMethod(method, arguments, null)?.Dispose();
        }
        catch (Exception e) when (e is ManagementException or System.Runtime.InteropServices.COMException)
        {
            throw new FixException("Microsoft Defender didn't answer. It may have gone back to sleep.", e) { IsTemporary = true };
        }
        // It answers first and writes a moment later.
        for (var wait = 0; wait < 20; wait++)
        {
            if (Has(kind, item) == (method == "Add")) return;
            Thread.Sleep(100);
        }
        throw new FixException("Microsoft Defender said yes but didn't change its list. On a work or school PC, the organisation may decide what is on it.");
    }

    internal static bool Has(ExceptionKind kind, string item) => Saved(kind).Contains(item, StringComparer.OrdinalIgnoreCase);
}

/// <summary>Takes one thing off the list of what Microsoft Defender doesn't look at.</summary>
public sealed record DefenderExceptionChange(ExceptionKind Kind, string Item) : Change
{
    public override string Label => "Remove exception";
    public override string Explanation => $"{Item}\n\nMicrosoft Defender will look at this again. Your files stay as they are.";
    public override string UndoWarning => "Microsoft Defender will skip this again, so it won't warn you about anything in there.";
    public override bool NeedsAdministrator => true;

    public override bool IsSettled() => !DefenderExceptions.Has(Kind, Item);

    public override void Check()
    {
        if (IsSettled()) throw new FixException("It is no longer on Defender's list. Scan again first.");
    }

    public override void Apply(string storage) => DefenderExceptions.Change("Remove", Kind, Item);

    public override void Undo(string storage)
    {
        if (IsSettled()) DefenderExceptions.Change("Add", Kind, Item);
    }
}
