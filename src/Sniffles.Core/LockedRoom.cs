using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sniffles.Core;

/// <summary>
/// Starts a program where it can do no harm: in an AppContainer, the box Windows made for Store apps. It can't open
/// the user's files, reach the network or start other programs, and it has only so much memory. All it gets is what
/// is lent to it. It ends together with this object.
/// </summary>
internal sealed class LockedRoom : IDisposable
{
    private const long MaxMemory = 1L << 30;
    private static readonly Lock Starting = new();
    // Windows keeps a small empty folder and a registry key under this name. The installer knows it too, to clean up.
    private static readonly string Name = UserData.Name.Replace(" ", "") + ".LockedRoom";

    private static IntPtr Sid()
    {
        const int alreadyThere = unchecked((int)0x800700B7);
        var result = CreateAppContainerProfile(Name, "Sniffles locked room", "Where Sniffles looks inside packed files", IntPtr.Zero, 0, out var sid);
        if (result == alreadyThere) result = DeriveAppContainerSidFromAppContainerName(Name, out sid);
        return result == 0 ? sid : throw new Win32Exception(result);
    }

    /// <summary>Takes away what Windows keeps about the room.</summary>
    public static void Forget() => DeleteAppContainerProfile(Name);

    private readonly SafeFileHandle _job, _process;

    /// <summary>What the program writes.</summary>
    public Stream Output { get; }

    private LockedRoom(SafeFileHandle job, SafeFileHandle process, Stream output) => (_job, _process, Output) = (job, process, output);

    /// <param name="lend">Open files the program may use, under the same handle numbers.</param>
    /// <exception cref="Win32Exception">Windows wouldn't start it.</exception>
    public static LockedRoom Open(string program, string arguments, params SafeFileHandle[] lend)
    {
        var sid = Sid();
        SafeFileHandle? job = null, read = null, write = null;
        IntPtr attributes = IntPtr.Zero, handles = IntPtr.Zero, box = IntPtr.Zero, environment = IntPtr.Zero;
        try
        {
            job = MakeJob();
            Check(CreatePipe(out read, out write, IntPtr.Zero, 0));

            var lent = lend.Append(write).ToArray();
            handles = Marshal.AllocHGlobal(IntPtr.Size * lent.Length);
            for (var i = 0; i < lent.Length; i++) Marshal.WriteIntPtr(handles, i * IntPtr.Size, lent[i].DangerousGetHandle());
            box = Marshal.AllocHGlobal(Marshal.SizeOf<SECURITY_CAPABILITIES>());
            Marshal.StructureToPtr(new SECURITY_CAPABILITIES { AppContainerSid = sid }, box, false); // and not one capability

            nint size = 0;
            InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref size);
            var list = Marshal.AllocHGlobal(size);
            if (!InitializeProcThreadAttributeList(list, 2, 0, ref size)) { Marshal.FreeHGlobal(list); throw new Win32Exception(); }
            attributes = list;
            Check(UpdateProcThreadAttribute(attributes, 0, 0x20009, box, Marshal.SizeOf<SECURITY_CAPABILITIES>(), IntPtr.Zero, IntPtr.Zero));
            Check(UpdateProcThreadAttribute(attributes, 0, 0x20002, handles, IntPtr.Size * lent.Length, IntPtr.Zero, IntPtr.Zero)); // only these handles

            // Not the user's own environment: people keep keys and tokens in there. Windows insists on LOCALAPPDATA,
            // and points it at the room's own folder.
            environment = Marshal.StringToHGlobalUni($"DOTNET_EnableDiagnostics=0\0LOCALAPPDATA={Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)}\0SystemDrive={Environment.GetEnvironmentVariable("SystemDrive")}\0SystemRoot={Environment.GetFolderPath(Environment.SpecialFolder.Windows)}\0\0");
            var start = new STARTUPINFOEX { lpAttributeList = attributes };
            start.StartupInfo.cb = Marshal.SizeOf<STARTUPINFOEX>();
            start.StartupInfo.dwFlags = 0x100; // use the output below
            start.StartupInfo.hStdOutput = write.DangerousGetHandle();

            PROCESS_INFORMATION made;
            lock (Starting)
                try
                {
                    foreach (var handle in lent) Check(SetHandleInformation(handle, 1, 1));
                    // Suspended until it is in its job, with a Unicode environment and no console.
                    Check(CreateProcess(program, new StringBuilder($"\"{program}\" {arguments}"), IntPtr.Zero, IntPtr.Zero, true, 0x80000 | 0x400 | 0x8 | 0x4,
                        environment, Environment.SystemDirectory, ref start, out made));
                }
                finally { foreach (var handle in lent) SetHandleInformation(handle, 1, 0); }

            var process = new SafeFileHandle(made.hProcess, true);
            using var thread = new SafeFileHandle(made.hThread, true);
            if (!AssignProcessToJobObject(job, process) || ResumeThread(thread) == uint.MaxValue)
            {
                var error = new Win32Exception();
                TerminateProcess(process, 1);
                process.Dispose();
                throw error;
            }
            var room = new LockedRoom(job, process, new FileStream(read, FileAccess.Read));
            (job, read) = (null, null);
            return room;
        }
        finally
        {
            write?.Dispose(); // or the output would never end
            read?.Dispose();
            job?.Dispose();
            if (attributes != IntPtr.Zero) { DeleteProcThreadAttributeList(attributes); Marshal.FreeHGlobal(attributes); }
            Marshal.FreeHGlobal(handles);
            Marshal.FreeHGlobal(box);
            Marshal.FreeHGlobal(environment);
            FreeSid(sid);
        }
    }

    private static SafeFileHandle MakeJob()
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid) throw new Win32Exception();
        var limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION { ProcessMemoryLimit = (nuint)MaxMemory };
        limits.Basic.LimitFlags = 0x8 | 0x100 | 0x400 | 0x2000; // one program, limited memory, no error window, ends with us
        limits.Basic.ActiveProcessLimit = 1;
        var alone = 0xFFu; // no clipboard, no other windows, no signing out
        if (SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()) && SetInformationJobObject(job, 4, ref alone, sizeof(uint))) return job;
        var error = new Win32Exception();
        job.Dispose();
        throw error;
    }

    /// <summary>Ends the program; whoever is reading its output then reaches the end.</summary>
    public void Stop()
    {
        try { TerminateJobObject(_job, 1); }
        catch (ObjectDisposedException) { } // it was just closed
    }

    /// <summary>Null when it is still running after this time.</summary>
    public uint? ExitCode(TimeSpan wait) =>
        WaitForSingleObject(_process, (uint)wait.TotalMilliseconds) == 0 && GetExitCodeProcess(_process, out var code) ? code : null;

    public void Dispose()
    {
        Stop();
        Output.Dispose();
        _process.Dispose();
        _job.Dispose();
    }

    private static void Check(bool worked)
    {
        if (!worked) throw new Win32Exception();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_CAPABILITIES { public IntPtr AppContainerSid, Capabilities; public uint CapabilityCount, Reserved; }

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFO
    {
        public int cb;
        public IntPtr lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION Basic;
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount;
        public nuint ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    private const DllImportSearchPath System32 = DllImportSearchPath.System32;
    [DllImport("userenv.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(System32)] private static extern int CreateAppContainerProfile(string name, string display, string description, IntPtr capabilities, int count, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(System32)] private static extern int DeleteAppContainerProfile(string name);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(System32)] private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("advapi32.dll"), DefaultDllImportSearchPaths(System32)] private static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, IntPtr security, int size);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetHandleInformation(SafeFileHandle handle, uint mask, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref nint size);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, nint attribute, IntPtr value, nint size, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")] private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateProcessW", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateProcess(string program, StringBuilder command, IntPtr processSecurity, IntPtr threadSecurity, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint flags, IntPtr environment, string folder, ref STARTUPINFOEX start, out PROCESS_INFORMATION made);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(SafeFileHandle thread);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool TerminateProcess(SafeFileHandle process, uint code);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(SafeFileHandle handle, uint milliseconds);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetExitCodeProcess(SafeFileHandle process, out uint code);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateJobObject(IntPtr security, string? name);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits, int size);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref uint limits, int size);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeFileHandle process);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool TerminateJobObject(SafeFileHandle job, uint code);
}
