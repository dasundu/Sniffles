using System.ComponentModel;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sniffles.Core;

/// <summary>
/// Reads packed files in a <see cref="LockedRoom"/>. An archive can be made to break whatever reads it; there, a
/// broken reader has nothing to steal and nowhere to send it. Its answer is not trusted either: it is checked
/// against the same limits, and only ever used as names and bytes to look at.
/// </summary>
public static class PackedReader
{
    /// <summary>What Sniffles is started with to be the one in the room.</summary>
    public const string Argument = "--read-packed";

    private const byte Ready = 0x53, Fine = 0, Password = 1, Damaged = 2;
    private static readonly TimeSpan ToStart = TimeSpan.FromSeconds(20), ToRead = TimeSpan.FromSeconds(60), Rest = TimeSpan.FromMinutes(10);
    private static long _notBefore;

    /// <summary>The program to start in the room. Null reads in this process, for tests and other programs.</summary>
    public static string? Program { get; set; }

    internal static List<PackedFile> Read(string path, bool programs)
    {
        using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var kind = Path.GetExtension(path);
        if (Program is { } program && Environment.TickCount64 >= Interlocked.Read(ref _notBefore))
        {
            if (ReadInRoom(program, file, kind, programs) is { } files) return files;
            Interlocked.Exchange(ref _notBefore, Environment.TickCount64 + (long)Rest.TotalMilliseconds); // don't wait for it again with every file
        }
        // The room couldn't be opened at all. That has nothing to do with the archive, which wasn't touched yet, so
        // looking inside is worth more than the extra lock. But never with the rights of an administrator.
        if (Program is not null && Scanner.IsAdministrator) throw new InvalidDataException("Not without a locked room.");
        using var stream = new FileStream(file, FileAccess.Read);
        return Packed.Read(stream, kind, programs);
    }

    /// <summary>Null when the room couldn't be opened.</summary>
    internal static List<PackedFile>? ReadInRoom(string program, SafeFileHandle file, string kind, bool programs)
    {
        LockedRoom room;
        try { room = LockedRoom.Open(program, $"{Argument} {file.DangerousGetHandle()} {kind} {programs}", file); }
        catch (Win32Exception) { return null; }
        using (room)
        using (var clock = new Timer(_ => room.Stop(), null, ToStart, Timeout.InfiniteTimeSpan))
        {
            if (room.Output.ReadByte() != Ready) return null;
            // From here on any trouble may be the archive's doing, so it is never read outside the room after this.
            clock.Change(ToRead, Timeout.InfiniteTimeSpan);
            try { return Receive(new BufferedStream(room.Output, 1 << 16)); }
            catch (IOException e) { throw new InvalidDataException("The reader stopped.", e); }
        }
    }

    /// <summary>In the room: reads the one file that was lent.</summary>
    public static int Serve(string[] arguments)
    {
        using var output = new BufferedStream(Console.OpenStandardOutput(), 1 << 16);
        output.WriteByte(Ready);
        output.Flush();
        try
        {
            using var file = new FileStream(new SafeFileHandle(nint.Parse(arguments[1]), true), FileAccess.Read);
            Send(output, Packed.Read(file, arguments[2], bool.Parse(arguments[3])));
        }
        catch (PasswordException) { output.WriteByte(Password); }
        catch (InvalidDataException) { output.WriteByte(Damaged); }
        return 0;
    }

    internal static void Send(Stream output, List<PackedFile> files)
    {
        using var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);
        writer.Write(Fine);
        writer.Write(files.Count);
        foreach (var file in files)
        {
            var name = Encoding.UTF8.GetBytes(file.Path.Length <= Packed.MaxName ? file.Path : file.Path[^Packed.MaxName..]); // the end has the kind of file
            writer.Write(name.Length);
            writer.Write(name);
            writer.Write(file.Length);
            writer.Write(file.Locked);
            writer.Write(file.Content?.Length ?? -1);
            if (file.Content is not null) writer.Write(file.Content);
        }
    }

    internal static List<PackedFile> Receive(Stream input)
    {
        using var reader = new BinaryReader(input, Encoding.UTF8, leaveOpen: true);
        switch (reader.ReadByte())
        {
            case Fine: break;
            case Password: throw new PasswordException();
            default: throw new InvalidDataException("Damaged.");
        }
        int Number(long most) => reader.ReadInt32() is var n && n >= -1 && n <= most ? n : throw new InvalidDataException("That can't be right.");
        byte[] Bytes(int count) => reader.ReadBytes(Math.Max(0, count)) is var bytes && bytes.Length == Math.Max(0, count) ? bytes : throw new EndOfStreamException();

        var files = new List<PackedFile>();
        var left = Packed.MaxTotal;
        for (var count = Number(Packed.MaxEntries); count > 0; count--)
        {
            var name = Encoding.UTF8.GetString(Bytes(Number(Packed.MaxName * 3)));
            var (length, locked, size) = (reader.ReadInt64(), reader.ReadBoolean(), Number(left));
            left -= Math.Max(0, size);
            files.Add(new PackedFile(name, length, locked, size < 0 ? null : Bytes(size)));
        }
        return files;
    }
}
