using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Sniffles.Core;

/// <summary>
/// Keeps a new download from being started while it is being checked. It adds one line to the file's own permissions,
/// "nobody may run this", and takes exactly that line away again. Reading stays possible, for the check and for the
/// antivirus. It works for everything Windows starts as a program; scripts and .msi files are only read by another
/// program, so they are not covered.
/// </summary>
public sealed class StartBlock : IDisposable
{
    private const int Execute = 0x20;
    /// <summary>A check that hangs must not leave the user with a file that won't start.</summary>
    internal static TimeSpan Longest { get; set; } = TimeSpan.FromSeconds(30);

    private static readonly HashSet<string> Kinds = new([".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".cpl"], StringComparer.OrdinalIgnoreCase);
    private static readonly SecurityIdentifier Everyone = new(WellKnownSidType.WorldSid, null);
    private static readonly HashSet<StartBlock> Active = [];

    /// <summary>What is blocked right now, so it can be put right if Sniffles is stopped halfway.</summary>
    internal static string Notes { get; set; } = Path.Combine(UserData.Folder, "checking.json");

    private readonly string _path;
    private readonly Timer _timer;
    // Windows' own number for the file, so it is found again after it was moved or renamed. Keeping it open instead
    // would stop a browser from replacing it.
    private FileId? _id;

    private StartBlock(string path)
    {
        _path = path;
        _timer = new Timer(_ => Lift());
    }

    /// <summary>Does nothing until <see cref="Renew"/>, and also not when the file or drive doesn't allow it.</summary>
    public static StartBlock For(string path) => new(path);

    public static bool Covers(string path) => Kinds.Contains(Path.GetExtension(path));

    public bool IsOn { get { lock (Active) return _id is not null; } }

    /// <summary>
    /// Blocks it, or starts the time again. An empty file is left alone: Firefox puts one there to keep the name free,
    /// and replaces it with the real download.
    /// </summary>
    public void Renew()
    {
        if (!Covers(_path) || new FileInfo(_path) is not { Exists: true, Length: > 0 }) return;
        lock (Active)
        {
            using var file = Open(_path);
            if (file.IsInvalid || !GetFileInformationByHandleEx(file, 18, out var id, Marshal.SizeOf<FileId>())) return;
            if (_id != id)
            {
                Lift(); // the name now belongs to another file
                Active.Add(this);
                Note(); // first, or a crash right now would leave it blocked for good
                if (!Change(file, add: true)) { Active.Remove(this); Note(); return; }
                _id = id;
            }
            _timer.Change(Longest, Timeout.InfiniteTimeSpan);
        }
    }

    public void Lift()
    {
        lock (Active)
        {
            if (_id is not { } id) return;
            using (var folder = CreateFile(Path.GetDirectoryName(_path)!, 0x80, 7, IntPtr.Zero, 3, 0x2000000, IntPtr.Zero)) // only says which drive
            using (var file = OpenFileById(folder, new Wanted { Size = Marshal.SizeOf<Wanted>(), Kind = 2, Low = id.Low, High = id.High }, 0x20000 | 0x40000, 7, IntPtr.Zero, 0x200000))
                if (!file.IsInvalid) Change(file, add: false); // otherwise it was deleted
            _id = null;
            Active.Remove(this);
            Note();
        }
    }

    public void Dispose()
    {
        Lift();
        _timer.Dispose();
    }

    /// <summary>For when Sniffles stops.</summary>
    public static void LiftAll()
    {
        lock (Active) foreach (var block in Active.ToList()) block.Lift();
    }

    /// <summary>Frees what an earlier Sniffles was checking when it was stopped. It only ever removes its own line.</summary>
    public static void Recover()
    {
        lock (Active)
        {
            try
            {
                if (Active.Count > 0 || !File.Exists(Notes)) return;
                foreach (var path in JsonSerializer.Deserialize<List<string>>(File.ReadAllText(Notes)) ?? [])
                    Free(path);
                File.Delete(Notes);
            }
            catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException) { }
        }
    }

    /// <summary>Takes our line off, if it is there.</summary>
    public static void Free(string path)
    {
        using var file = Open(path);
        if (!file.IsInvalid) Change(file, add: false);
    }

    private static void Note()
    {
        try
        {
            if (Active.Count == 0) { File.Delete(Notes); return; }
            Directory.CreateDirectory(Path.GetDirectoryName(Notes)!);
            File.WriteAllText(Notes, JsonSerializer.Serialize(Active.Select(b => b._path)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static bool IsOurs(GenericAce ace) => ace is CommonAce { AceQualifier: AceQualifier.AccessDenied, AccessMask: Execute, AceFlags: AceFlags.None } a && a.SecurityIdentifier == Everyone;

    /// <summary>The permissions are changed as Windows stores them, so everything else in them stays as it is.</summary>
    private static bool Change(SafeFileHandle file, bool add)
    {
        const int permissions = 4;
        GetKernelObjectSecurity(file, permissions, null, 0, out var size);
        var stored = new byte[size];
        if (size == 0 || !GetKernelObjectSecurity(file, permissions, stored, size, out _)) return false; // a drive without permissions, such as many USB sticks
        var security = new RawSecurityDescriptor(stored, 0);
        if (security.DiscretionaryAcl is not { } list) return false;
        var there = Enumerable.Range(0, list.Count).Where(i => IsOurs(list[i])).Reverse().ToList();
        if (add == there.Count > 0) return !add; // someone else had the same idea: then it isn't ours to remove later
        if (add) list.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied, Execute, Everyone, false, null));
        else foreach (var i in there) list.RemoveAce(i);
        // Or Windows would forget that some permissions come from the folder.
        if (security.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclAutoInherited)) security.SetFlags(security.ControlFlags | ControlFlags.DiscretionaryAclAutoInheritRequired);
        var changed = new byte[security.BinaryLength];
        security.GetBinaryForm(changed, 0);
        return SetKernelObjectSecurity(file, permissions, changed);
    }

    // Read and change permissions, sharing everything, and never through a link.
    private static SafeFileHandle Open(string path) => CreateFile(path, 0x20000 | 0x40000, 7, IntPtr.Zero, 3, 0x200000, IntPtr.Zero);

    [StructLayout(LayoutKind.Sequential)] private record struct FileId(ulong Drive, ulong Low, ulong High);
    [StructLayout(LayoutKind.Sequential)] private struct Wanted { public int Size, Kind; public ulong Low, High; }

    private const DllImportSearchPath System32 = DllImportSearchPath.System32;
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true), DefaultDllImportSearchPaths(System32)] private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint how, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true), DefaultDllImportSearchPaths(System32)] private static extern SafeFileHandle OpenFileById(SafeFileHandle drive, in Wanted wanted, uint access, uint share, IntPtr security, uint flags);
    [DllImport("kernel32.dll", SetLastError = true), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int what, out FileId id, int size);
    [DllImport("advapi32.dll", SetLastError = true), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetKernelObjectSecurity(SafeFileHandle file, int what, byte[]? security, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError = true), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetKernelObjectSecurity(SafeFileHandle file, int what, byte[] security);
}
