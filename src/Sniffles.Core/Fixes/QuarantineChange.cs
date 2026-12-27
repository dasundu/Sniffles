using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Sniffles.Core.Fixes;

/// <summary>Moves a file or folder out of the way, so nothing can start it. Nothing is deleted.</summary>
public sealed record QuarantineChange(string Path, bool IsFolder) : Change
{
    public override string Label => IsFolder ? "Quarantine folder" : "Quarantine file";
    public override string Explanation =>
        $"{Path}\n\nThis {(IsFolder ? "folder" : "file")} will be moved to a safe place where nothing can start it. If it is running, it will be closed and unsaved work in it is lost.";
    public override string? UndoWarning => "This puts back something I marked as serious. Only do it if you're sure it's safe.";
    public override bool NeedsAdministrator => PathRules.IsProgramFiles(Path) || PathRules.IsWindows(Path);

    /// <summary>Null when the item must never be moved, so no button is offered for it.</summary>
    public static QuarantineChange? For(string path, bool isFolder) =>
        QuarantineRules.Refusal(path, isFolder) is null ? new QuarantineChange(path, isFolder) : null;

    public override void Check()
    {
        if (QuarantineRules.Refusal(Path, IsFolder) is { } reason) throw new FixException(reason);
        if (!Exists(Path)) throw new FixException("It is no longer there. Scan again first.");
        if (QuarantineRules.HasLink(Path)) throw new FixException("Its path goes through a link to another folder, so it wasn't moved.");
        if (IsFolder && Directory.EnumerateFileSystemEntries(Path, "*", QuarantineRules.Everything).Skip(QuarantineRules.MaxEntries).Any())
            throw new FixException("This folder holds a lot of files, so I don't want to move it on my own. Ask someone who knows PCs to look at it.");
    }

    public override bool IsSettled() => !Exists(Path);

    public override void Apply(string storage)
    {
        CloseProgramsIn(Path);
        try
        {
            if (OnSameDrive(storage)) Patiently(() => Rename(Path, Item(storage)));
            else MoveToOtherDrive(Aside(storage), storage);
        }
        catch (Exception e) when (IsHeld(e))
        {
            if (!OnSameDrive(storage)) throw new FixException("Something is still using it. Restart your PC and try again straight away.", e);
            if (!QuarantineRules.IsInside(storage, Vault.MachineFolder))
                throw new FixException("Something is still using it and won't let go. Restart Sniffles as administrator and try again: then I can move it while your PC restarts, before anything can start.", e);
            if (!MoveFileEx(Path, Item(storage), 4)) throw new Win32Exception(); // 4: at the next restart
        }
    }

    public override void Undo(string storage)
    {
        var (item, aside) = (Item(storage), Aside(storage));
        if (!Exists(item) && !Exists(aside)) return; // It was never moved. One that waits for a restart loses its place to go with our bookkeeping.
        if (File.Exists(Path) || Directory.Exists(Path)) throw new FixException($"There is something new at {Path}, so the old item wasn't put back.");
        if (QuarantineRules.HasLink(Path)) throw new FixException("Its old path now goes through a link to another folder, so it wasn't put back.");
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
        if (!Exists(item)) Rename(aside, Path); // stopped halfway, for example by a power cut, before the copy was complete
        else if (OnSameDrive(storage)) Patiently(() => Rename(item, Path));
        else
        {
            FileTree.Delete(aside); // what a power cut left there; the item is only called that when it is complete
            FileTree.Copy(item, aside);
            Rename(aside, Path);
            FileTree.Delete(item);
        }
    }

    /// <summary>
    /// Windows' own move leaves the original behind, and says all is well, when a file on another drive is in use. So:
    /// give it another name first, copy it, and only then delete it. Whatever goes wrong, it ends up as it was.
    /// </summary>
    private void MoveToOtherDrive(string aside, string storage)
    {
        var (item, part) = (Item(storage), System.IO.Path.Combine(storage, "part"));
        Patiently(() => Rename(Path, aside));
        try
        {
            FileTree.Copy(aside, part);
            Rename(part, item);
        }
        catch
        {
            Rename(aside, Path);
            FileTree.Delete(part);
            throw;
        }
        try { Patiently(() => FileTree.Delete(aside)); }
        catch
        {
            FileTree.Copy(item, aside, onlyMissing: true);
            Rename(aside, Path);
            FileTree.Delete(item);
            throw;
        }
    }

    /// <summary>What became of it. Moving at a restart is done by Windows, so the only way to know is to look.</summary>
    public ChangeState StateIn(string storage) =>
        Exists(Item(storage)) || Exists(Aside(storage)) ? ChangeState.Done
        : IsWaiting(Item(storage)) ? ChangeState.Waiting
        : ChangeState.Missing;

    private static bool IsWaiting(string item)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager", false);
        return key?.GetValue("PendingFileRenameOperations") is string[] moves && moves.Any(m => m.EndsWith(item, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Deletes what is in the vault, and what a power cut left next to the old place.</summary>
    internal void Delete(string storage)
    {
        FileTree.Delete(Aside(storage));
        FileTree.Delete(storage);
    }

    private static string Item(string storage) => System.IO.Path.Combine(storage, "item");
    private string Aside(string storage) => $"{System.IO.Path.TrimEndingDirectorySeparator(Path)}.sniffles-{System.IO.Path.GetFileName(storage)}";
    private bool Exists(string path) => IsFolder ? Directory.Exists(path) : File.Exists(path);
    private bool OnSameDrive(string storage) =>
        string.Equals(System.IO.Path.GetPathRoot(Path), System.IO.Path.GetPathRoot(System.IO.Path.GetFullPath(storage)), StringComparison.OrdinalIgnoreCase);

    private void Rename(string from, string to)
    {
        if (IsFolder) Directory.Move(from, to); else File.Move(from, to);
    }

    /// <summary>A program that was just closed can hold its files a moment longer.</summary>
    private static void Patiently(Action action)
    {
        for (var attempt = 1; ; attempt++)
        {
            try { action(); return; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && attempt < 5) { Thread.Sleep(200); }
        }
    }

    // Refused, or in use by another program. As administrator a refusal nearly always means in use too.
    private static bool IsHeld(Exception e) =>
        e is IOException && (e.HResult & 0xFFFF) is 5 or 32 or 33 || e is UnauthorizedAccessException && Scanner.IsAdministrator;

    /// <summary>True when something was running from there.</summary>
    internal static bool CloseProgramsIn(string path)
    {
        var any = false;
        foreach (var process in Process.GetProcesses())
            using (process)
            {
                try
                {
                    if (process.Id == Environment.ProcessId || ImagePath(process.Id) is not { } file) continue;
                    if (!file.Equals(path, StringComparison.OrdinalIgnoreCase) && !QuarantineRules.IsInside(file, path)) continue;
                    any = true;
                    process.Kill();
                    process.WaitForExit(3000);
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException) { } // protected, or already closed
            }
        return any;
    }

    // Process.MainModule reads each program's memory, which takes seconds over a few hundred of them.
    private static string? ImagePath(int id)
    {
        var handle = OpenProcess(0x1000, false, id); // 0x1000: basic information only
        if (handle == IntPtr.Zero) return null;
        try
        {
            var buffer = new char[1024];
            var length = buffer.Length;
            return QueryFullProcessImageName(handle, 0, buffer, ref length) ? new string(buffer, 0, length) : null;
        }
        finally { CloseHandle(handle); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool MoveFileEx(string from, string to, uint flags);
    [DllImport("kernel32.dll")] private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int id);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, [Out] char[] name, ref int size);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
}

/// <summary>What may never be moved, however suspicious it looks. A wrong answer here can break the PC.</summary>
public static class QuarantineRules
{
    public const int MaxEntries = 500;
    public static readonly EnumerationOptions Everything = new() { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };

    private static readonly string[] KnownFolders = Enum.GetValues<Environment.SpecialFolder>().Distinct()
        .Select(f => Environment.GetFolderPath(f)).Append(System.IO.Path.GetTempPath())
        .Where(f => f.Length > 0).Select(Clean).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    public static string? Refusal(string path, bool isFolder)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\")) return "Only files on this PC can be moved.";
        path = Clean(path);
        // The one thing in Windows that may go: a saved copy of an installer. Without it, "Repair" can't bring malware back.
        var savedInstaller = !isFolder && path.EndsWith(".msi", StringComparison.OrdinalIgnoreCase)
            && Path.GetDirectoryName(path)!.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Installer"), StringComparison.OrdinalIgnoreCase);
        if (!savedInstaller && PathRules.IsWindows(path + "\\")) return "Windows files are never moved, because that could stop your PC from starting.";
        if (PathRules.IsStorePackage(path + "\\")) return "This belongs to a Store app. Uninstall it in Settings > Apps instead.";
        if (IsInside(path, Vault.UserFolder) || IsInside(path, Vault.MachineFolder)) return "It is already in quarantine.";
        if (Environment.ProcessPath is { } self && (path.Equals(self, StringComparison.OrdinalIgnoreCase) || isFolder && IsInside(self, path)))
            return "That's me! I can't move myself.";
        if (!isFolder) return null;

        // A payload dropped straight into AppData must not take the whole of AppData with it.
        if (Path.GetPathRoot(path) is { } root && Clean(root).Equals(path, StringComparison.OrdinalIgnoreCase)
            || KnownFolders.Any(f => f.Equals(path, StringComparison.OrdinalIgnoreCase) || IsInside(f, path)))
            return "This folder also holds your other programs and files, so it can't be moved as a whole.";
        return null;
    }

    public static bool IsInside(string path, string folder) =>
        Clean(path).StartsWith(Clean(folder) + "\\", StringComparison.OrdinalIgnoreCase);

    /// <summary>A link in the path could make a harmless-looking path lead into Windows.</summary>
    public static bool HasLink(string path)
    {
        for (var part = Clean(path); part is not null; part = Path.GetDirectoryName(part))
            if ((File.Exists(part) || Directory.Exists(part)) && File.ResolveLinkTarget(part, false) is not null) return true;
        return false;
    }

    private static string Clean(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)).TrimEnd('\\');
}
