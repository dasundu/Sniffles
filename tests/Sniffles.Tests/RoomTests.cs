using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sniffles.Core;

namespace Sniffles.Tests;

/// <summary>Needs the finished program, which release.ps1 builds first and names in SNIFFLES_APP.</summary>
public sealed class FinishedFactAttribute : FactAttribute
{
    public static string? App { get; } = Environment.GetEnvironmentVariable("SNIFFLES_APP");
    public FinishedFactAttribute()
    {
        if (App is null) Skip = "Needs the finished program: set SNIFFLES_APP to the folder.";
    }
}

/// <summary>A folder that programs in a room may read, like Program Files.</summary>
public sealed class OpenFolder : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("sniffles-room").FullName;
    public string? App { get; }

    public OpenFolder()
    {
        var folder = new DirectoryInfo(Path);
        var access = folder.GetAccessControl();
        access.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-15-2-1"), FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        folder.SetAccessControl(access);
        if (FinishedFactAttribute.App is not { } app) return;
        foreach (var file in Directory.GetFiles(app)) File.Copy(file, System.IO.Path.Combine(Path, System.IO.Path.GetFileName(file)));
        App = System.IO.Path.Combine(Path, "Sniffles.exe");
    }

    public void Dispose()
    {
        Directory.Delete(Path, true);
        LockedRoom.Forget();
    }
}

public sealed class RoomTests(OpenFolder open) : IClassFixture<OpenFolder>, IDisposable
{
    private static readonly string Cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe"), Curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
    private static readonly TimeSpan Long = TimeSpan.FromSeconds(15);
    private readonly string _private = Directory.CreateTempSubdirectory("sniffles-private").FullName;
    public void Dispose() => Directory.Delete(_private, true);

    private static string Say(string program, string arguments, params SafeFileHandle[] lend)
    {
        using var room = LockedRoom.Open(program, arguments, lend);
        using var clock = new Timer(_ => room.Stop(), null, Long, Timeout.InfiniteTimeSpan);
        return new StreamReader(room.Output).ReadToEnd().Trim();
    }

    [Fact]
    public void Only_open_places_can_be_read()
    {
        var (secret, fine) = (Path.Combine(_private, "secret.txt"), Path.Combine(open.Path, "fine.txt"));
        File.WriteAllText(secret, "my secret");
        File.WriteAllText(fine, "hello");
        Assert.Equal("hello", Say(Cmd, $"/d /c type \"{fine}\"")); // so the room itself works
        Assert.Equal("", Say(Cmd, $"/d /c type \"{secret}\""));
        Assert.Equal("", Say(Cmd, $"/d /c dir /b \"{_private}\""));
        Assert.Equal("", Say(Cmd, $"/d /c dir /b \"{Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)}\""));
    }

    [Fact]
    public void Nothing_can_be_written()
    {
        Assert.Equal("worked", Say(Cmd, "/d /c \"(echo x> \"%LOCALAPPDATA%\\x.txt\") 2>&1 && echo worked\"")); // except in the room's own folder
        foreach (var folder in new[] { _private, open.Path, Path.GetTempPath(), Environment.GetFolderPath(Environment.SpecialFolder.Startup) })
        {
            var file = Path.Combine(folder, $"sniffles-room-{Guid.NewGuid():N}.txt");
            var said = Say(Cmd, $"/d /c \"(echo x> \"{file}\") 2>&1 && echo worked\"");
            Assert.True(said.Length > 0 && !said.Contains("worked"), said); // it says that access is denied, in the language of the PC
            Assert.False(File.Exists(file), folder);
        }
    }

    [Fact]
    public void No_other_program_can_be_started()
    {
        Assert.Contains("curl", Say(Curl, "--version"));
        var said = Say(Cmd, $"/d /c \"\"{Curl}\" --version 2>&1 || echo refused\"");
        Assert.EndsWith("refused", said);
        Assert.DoesNotContain("libcurl", said);
    }

    [Fact]
    public void There_is_no_network()
    {
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        var arguments = $"-s --max-time 3 http://127.0.0.1:{((IPEndPoint)server.LocalEndpoint).Port}/";
        Say(Curl, arguments);
        Assert.False(server.Pending());

        using var outside = Process.Start(new ProcessStartInfo(Curl, arguments) { CreateNoWindow = true })!; // outside the room it does arrive
        Assert.True(SpinWait.SpinUntil(server.Pending, 5000));
        outside.Kill();
    }

    [Fact]
    public void The_users_environment_stays_outside()
    {
        Environment.SetEnvironmentVariable("SNIFFLES_TEST_KEY", "my secret");
        Assert.DoesNotContain("my secret", Say(Cmd, "/d /c set"));
        Assert.Contains("SystemRoot", Say(Cmd, "/d /c set"));
    }

    [Fact]
    public void Ends_when_told()
    {
        using var room = LockedRoom.Open(Cmd, "/d /c for /l %i in (0,0,1) do @rem");
        Assert.Null(room.ExitCode(TimeSpan.FromMilliseconds(500)));
        room.Stop();
        Assert.NotNull(room.ExitCode(Long));
    }

    [Fact]
    public void A_program_that_is_not_ours_is_no_reader()
    {
        var path = Path.Combine(_private, "a.zip");
        File.WriteAllBytes(path, new byte[100]);
        using var file = File.OpenHandle(path);
        Assert.Null(PackedReader.ReadInRoom(Curl, file, ".zip", true));
        Assert.Null(PackedReader.ReadInRoom(Path.Combine(_private, "missing.exe"), file, ".zip", true));
    }

    [Fact]
    public void Without_a_room_it_still_looks_inside_but_not_as_administrator()
    {
        var path = Path.Combine(_private, "a.zip");
        File.WriteAllBytes(path, Zip());
        PackedReader.Program = Path.Combine(_private, "missing.exe");
        try
        {
            if (Scanner.IsAdministrator) Assert.Throws<InvalidDataException>(() => PackedReader.Read(path, true));
            else Assert.Equal(3, PackedReader.Read(path, true).Count);
        }
        finally { PackedReader.Program = null; }
    }

    private static string Text(List<PackedFile> files) => string.Join("\n", files.Select(f => $"{f.Path}|{f.Length}|{f.Locked}|{(f.Content is null ? "-" : Convert.ToHexString(f.Content))}"));

    [Fact]
    public void An_answer_arrives_as_it_was_sent()
    {
        List<PackedFile> files = [new(@"a\é 한.exe", 5, false, [1, 2, 3, 4, 5]), new("b.txt", 0, false, []), new("c.exe", long.MaxValue, true, null)];
        var stream = new MemoryStream();
        PackedReader.Send(stream, files);
        stream.Position = 0;
        Assert.Equal(Text(files), Text(PackedReader.Receive(stream)));
    }

    [Fact]
    public void A_crooked_answer_does_no_harm()
    {
        var stream = new MemoryStream();
        PackedReader.Send(stream, [new("a.exe", 5, false, [1, 2, 3, 4, 5]), new("readme.txt", 5, false, [1, 2, 3])]);
        var good = stream.ToArray();
        var random = new Random(1);
        for (var i = 0; i < 5000; i++)
        {
            var bad = (byte[])good.Clone();
            for (var hit = 0; hit < 4; hit++) bad[random.Next(bad.Length)] = (byte)random.Next(256);
            try { PackedReader.Receive(new MemoryStream(i % 3 == 0 ? bad[..random.Next(bad.Length)] : bad)); }
            catch (Exception e) when (e is IOException or InvalidDataException or PasswordException) { }
        }
        // Claims to bring two gigabytes.
        var claim = new MemoryStream();
        using (var writer = new BinaryWriter(claim, Encoding.UTF8, true)) { writer.Write((byte)0); writer.Write(1); writer.Write(1); writer.Write((byte)'a'); writer.Write(5L); writer.Write(false); writer.Write(int.MaxValue); }
        claim.Position = 0;
        Assert.Throws<InvalidDataException>(() => PackedReader.Receive(claim));
    }

    private string Outcome(Func<List<PackedFile>?> read)
    {
        try { return read() is { } files ? Text(files) : "NO ROOM"; }
        catch (PasswordException) { return "password"; }
        catch (InvalidDataException) { return "damaged"; }
    }

    private (string Inside, string Outside) Both(string name, byte[] content)
    {
        var path = Path.Combine(_private, name);
        File.WriteAllBytes(path, content);
        using var file = File.OpenHandle(path);
        return (Outcome(() => PackedReader.ReadInRoom(open.App!, file, Path.GetExtension(name), true)),
            Outcome(() => { using var stream = File.OpenRead(path); return Packed.Read(stream, Path.GetExtension(name), true); }));
    }

    private static byte[] Zip()
    {
        var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, true))
            foreach (var (name, size) in new[] { ("photo.jpg", 100), ("setup.exe", 3_000_000), ("README.txt", 50) })
                using (var entry = zip.CreateEntry(name).Open()) entry.Write(new byte[size]);
        return stream.ToArray();
    }

    [FinishedFact]
    public void Reads_the_same_in_the_room_as_outside()
    {
        foreach (var (name, content) in PackedTests.Samples.Select(s => (s.Name, Convert.FromBase64String(s.Content))).Append(("a.zip", Zip())).Append(("b.7z", new byte[3])))
        {
            var (inside, outside) = Both(name, content);
            Assert.Equal(outside, inside);
        }
        Assert.Contains("setup.exe|3000000|False|00", Both("a.zip", Zip()).Inside);
    }

    [FinishedFact]
    public void Damaged_archives_end_the_same_way()
    {
        var random = new Random(2);
        for (var i = 0; i < 20; i++)
        {
            var (name, content) = i % 3 == 0 ? ("a.zip", Zip()) : (PackedTests.Samples[i % 5].Name, Convert.FromBase64String(PackedTests.Samples[i % 5].Content));
            for (var hit = 0; hit < 3; hit++) content[random.Next(8, content.Length)] = (byte)random.Next(256);
            var (inside, outside) = Both(name, content);
            Assert.Equal(outside, inside);
        }
    }

    [FinishedFact]
    public void Opening_the_room_is_quick()
    {
        Both("a.zip", Zip());
        var watch = Stopwatch.StartNew();
        for (var i = 0; i < 5; i++) Assert.NotEqual("NO ROOM", Both("a.zip", Zip()).Inside);
        Assert.True(watch.Elapsed.TotalSeconds / 5 < 1.5, $"{watch.Elapsed.TotalSeconds / 5:0.00} s each");
    }
}
