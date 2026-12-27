using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Sniffles.Core;
using Xunit.Abstractions;

namespace Sniffles.Tests;

/// <summary>Asks the real list. Only with SNIFFLES_ONLINE=1, because it needs the internet.</summary>
public sealed class OnlineFactAttribute : FactAttribute
{
    public OnlineFactAttribute() { if (Environment.GetEnvironmentVariable("SNIFFLES_ONLINE") != "1") Skip = "Needs the internet: set SNIFFLES_ONLINE=1."; }
}

public sealed class OnlineListTests(ITestOutputHelper output)
{
    [OnlineFact]
    public async Task Finds_programs_in_the_real_list_by_their_file_name()
    {
        var list = InstallerList.Create();
        var clock = Stopwatch.StartNew();
        Assert.Equal("7-Zip", (await list.MadeByAsync(new("7z2606-x64.exe", ["7-Zip"], "", []), "Igor Pavlov", default))?.Name);
        output.WriteLine($"list loaded in {clock.ElapsedMilliseconds} ms");

        // Random programs, only by the name of their installer: does it find the very same file again?
        var index = InstallerIndex.Read(File.OpenRead(Path.Combine(UserData.Folder, "known-programs.msix")), UserData.Folder);
        var random = new Random(int.Parse(Environment.GetEnvironmentVariable("SNIFFLES_SEED") ?? "1"));
        using var client = new HttpClient { BaseAddress = new("https://cdn.winget.microsoft.com/cache/") };
        var (found, tried, times, gate) = (0, 0, new List<long>(), new SemaphoreSlim(6));
        await Task.WhenAll(random.GetItems(index.Packages.ToArray(), 60).Select(async package =>
        {
            await gate.WaitAsync();
            try
            {
                var versions = InstallerList.ParseVersions(System.Text.Encoding.UTF8.GetString(InstallerList.Unpack(await client.GetByteArrayAsync($"packages/{Uri.EscapeDataString(package.Id)}/{package.Details[..8]}/versionData.mszyml"))));
                var details = await client.GetStringAsync(versions[0].Path);
                string Value(string key) => details.Split('\n').First(l => l.Contains(key)).Split(key)[1].Trim().Trim('"', '\'');
                var name = Uri.UnescapeDataString(Value("InstallerUrl: ").Split('?')[0].Split('/').Last(p => p.Length > 0));
                var clock = Stopwatch.StartNew();
                var answer = await list.FindAsync(new(name, [], "", []), Value("InstallerSha256: "), default);
                lock (times)
                {
                    tried++;
                    times.Add(clock.ElapsedMilliseconds);
                    if (answer.Real is not null) found++;
                    else output.WriteLine($"missed {package.Id} {versions[0].Name}: {name} -> {InstallerIndex.Key(Path.GetFileNameWithoutExtension(name))}; asked {string.Join(", ", index.Candidates(new(name, [], "", [])).Select(c => $"{c.Package.Id}={c.Score}"))}");
                }
            }
            finally { gate.Release(); }
        }));
        output.WriteLine($"{found} of {tried}, median {times.Order().ElementAt(times.Count / 2)} ms, longest {times.Max()} ms");
        Assert.True(found > tried / 2);
    }
}

/// <summary>With a small list of our own, so nothing goes online.</summary>
public sealed class ListTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-list").FullName;
    private readonly Dictionary<string, byte[]> _site = [];
    private readonly List<string> _asked = [];
    private static readonly string Right = new('A', 64), Wrong = new('B', 64);

    public ListTests()
    {
        var names = Details("7-Zip", "26.06", Right, "https://7-zip.org/");
        var versions = Versions(("26.06", names), ("26.05", Details("7-Zip", "26.05", new('C', 64), "https://7-zip.org/")));
        var other = Versions(("1.0", Details("Zipper", "1.0", new('D', 64), "http://zipper.test/")));
        _site["source2.msix"] = List(("7zip.7zip", "7-Zip", "7zip", "igorpavlov", versions), ("Some.Zipper", "Zipper", "", "some", other));
    }

    public void Dispose() => Directory.Delete(_root, true);

    private static string Hash(byte[] content) => Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();

    private string Details(string name, string version, string fingerprint, string site)
    {
        var content = Encoding.UTF8.GetBytes($"PackageName: {name}\nInstallers:\n- Architecture: x64\n  InstallerSha256: {fingerprint}\nPackageUrl: {site}\n");
        _site[$"manifests/{name}/{version}"] = content;
        return $"- v: {version}\n  rP: manifests/{name}/{version}\n  s256H: {Hash(content)}\n";
    }

    private static byte[] Versions(params (string Name, string Text)[] versions) => Pack(Encoding.UTF8.GetBytes("sV: 1.0\nvD:\n" + string.Concat(versions.Select(v => v.Text))));

    private byte[] List(params (string Id, string Name, string Moniker, string Maker, byte[] Versions)[] programs)
    {
        var path = Path.Combine(_root, "make.db");
        using (var database = new InstallerIndex.Database(path, create: true))
        {
            void Do(string query) => database.Each(query, _ => { });
            Do("CREATE TABLE packages(rowid INTEGER PRIMARY KEY, id TEXT, name TEXT, moniker TEXT, latest_version TEXT, hash BLOB)");
            Do("CREATE TABLE norm_names2(norm_name TEXT, package INT64)");
            Do("CREATE TABLE norm_publishers2(norm_publisher TEXT, package INT64)");
            Do("CREATE TABLE commands2(rowid INTEGER PRIMARY KEY, command TEXT)");
            Do("CREATE TABLE commands2_map(command INT64, package INT64)");
            foreach (var (p, i) in programs.Select((p, i) => (p, i + 1)))
            {
                Do($"INSERT INTO packages VALUES({i}, '{p.Id}', '{p.Name}', '{p.Moniker}', '1', x'{Hash(p.Versions)}')");
                Do($"INSERT INTO norm_publishers2 VALUES('{p.Maker}', {i})");
                _site[$"packages/{p.Id}/{Hash(p.Versions)[..8]}/versionData.mszyml"] = p.Versions;
            }
        }
        var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, true)) zip.CreateEntryFromFile(path, "Public/index.db");
        File.Delete(path);
        return stream.ToArray();
    }

    private InstallerList Open(bool genuine = true) => new(Path.Combine(_root, "data"), (address, _, _) =>
    {
        lock (_asked) _asked.Add(address);
        return Task.FromResult(_site.GetValueOrDefault(address));
    }, _ => genuine);

    private static readonly Claims Seven = new("7z2606-x64.exe", ["7-Zip"], "Igor Pavlov", ["26.06"]);
    private string Stored => Path.Combine(_root, "data", "known-programs.msix");

    [Fact]
    public async Task The_same_file_is_the_real_one_in_an_older_version_too()
    {
        Assert.Equal(new KnownProgram("7-Zip", "26.06", "https://7-zip.org/"), (await Open().FindAsync(Seven, Right, default)).Real);
        Assert.Equal("26.05", (await Open().FindAsync(Seven, new('c', 64), default)).Real?.Version);
        Assert.DoesNotContain(_asked, a => a.Contains(Right, StringComparison.OrdinalIgnoreCase) || a.Contains("2606")); // neither the file nor its fingerprint is mentioned
    }

    [Fact]
    public async Task Another_file_with_that_name_is_not()
    {
        var answer = await Open().FindAsync(Seven, Wrong, default);
        Assert.Null(answer.Real);
        Assert.Equal(("7-Zip", "https://7-zip.org/"), (answer.CallsItself?.Name, answer.CallsItself?.Site));
        Assert.Equal(new ListAnswer(null, null, true), await Open().FindAsync(new("unheard of.exe", ["Unheard of"], "", []), Wrong, default));
        Assert.Equal("", (await Open().FindAsync(new("zipper.exe", ["Zipper"], "", []), Wrong, default)).CallsItself?.Site); // no unprotected website
    }

    [Fact]
    public async Task Changed_details_are_not_believed()
    {
        _site["manifests/7-Zip/26.06"] = Encoding.UTF8.GetBytes($"  InstallerSha256: {Wrong}\n");
        Assert.Null((await Open().FindAsync(Seven, Wrong, default)).Real);
    }

    [Fact]
    public async Task A_list_that_is_not_from_microsoft_is_thrown_away()
    {
        Assert.Equal(new ListAnswer(null, null, false), await Open(genuine: false).FindAsync(Seven, Right, default));
        Assert.False(File.Exists(Stored));
        Assert.Empty(Directory.GetFiles(Path.Combine(_root, "data")));
    }

    [Fact]
    public async Task Without_internet_it_says_so_and_uses_the_list_it_has()
    {
        var list = _site["source2.msix"];
        _site.Remove("source2.msix");
        Assert.False((await Open().FindAsync(Seven, Right, default)).Reached);
        _site["source2.msix"] = list;
        await Open().FindAsync(Seven, Right, default);
        _site.Remove("source2.msix");
        File.SetLastWriteTimeUtc(Stored, DateTime.UtcNow.AddDays(-30));
        Assert.NotNull((await Open().FindAsync(Seven, Right, default)).Real);
        _site.Clear();
        Assert.Equal(new ListAnswer(null, null, false), await Open().FindAsync(Seven, Right, default));
    }

    [Fact]
    public async Task A_brand_new_version_is_found_by_getting_the_list_again()
    {
        await Open().FindAsync(Seven, Right, default);
        _site["source2.msix"] = List(("7zip.7zip", "7-Zip", "7zip", "igorpavlov", Versions(("27.00", Details("7-Zip", "27.00", Wrong, "https://7-zip.org/")))));
        Assert.Null((await Open().FindAsync(Seven, Wrong, default)).Real); // it was only just fetched
        File.SetLastWriteTimeUtc(Stored, DateTime.UtcNow.AddHours(-4));
        Assert.Equal("27.00", (await Open().FindAsync(Seven, Wrong, default)).Real?.Version);
        Assert.Equal(2, _asked.Count(a => a == "source2.msix"));
    }

    [Fact]
    public async Task A_signature_counts_only_from_the_maker_of_that_program()
    {
        Assert.Equal("7-Zip", (await Open().MadeByAsync(Seven, "Igor Pavlov", default))?.Name);
        Assert.Null(await Open().MadeByAsync(Seven, "Somebody Else Ltd", default));
        Assert.Null(await Open().MadeByAsync(new("tool.exe", ["Another tool"], "7-Zip", []), "Igor Pavlov", default));
    }

    [Theory]
    [InlineData("7z2606-x64", "7z")]
    [InlineData("7-Zip", "7zip")]
    [InlineData("npp.8.9.9.Installer.x64", "npp")]
    [InlineData("VSCodeUserSetup-x64-1.99.0", "vscode")]
    [InlineData("vlc-3.0.24-win64", "vlc")]
    [InlineData("OBS-Studio-32.0.1-Windows-x64-Installer", "obsstudio")]
    [InlineData("Git-2.50.1-64-bit", "git")]
    [InlineData("Audacity (64-bit)", "audacity")]
    [InlineData("Setup", "")]
    public void Finds_the_bare_name(string name, string expected) => Assert.Equal(expected, InstallerIndex.Key(name));

    private static FileVerdict Verdict(params Reason[] reasons) => new(@"C:\a.exe", reasons, null);
    private static readonly Reason Nobody = new(Advice.Careful, FileInspector.Unsigned), Quiet = new(Advice.Fine, "Your antivirus has nothing against it.");

    [Fact]
    public void A_real_program_is_good_and_a_namesake_is_not()
    {
        var real = RealOrNot.Judge(Verdict(Nobody, Quiet), new(new("7-Zip", "26.06", ""), null, true));
        Assert.Equal((Advice.Fine, "7-Zip", 2), (real.Advice, real.Real?.Name, real.Reasons.Count));
        var fake = RealOrNot.Judge(Verdict(Nobody, Quiet), new(null, new("7-Zip", "26.06", "https://7-zip.org/"), true));
        Assert.Equal((Advice.Careful, null, "7-Zip"), (fake.Advice, fake.Real, fake.CallsItself?.Name));
        Assert.Equal([Advice.Careful, Advice.Careful, Advice.Fine], fake.Reasons.Select(r => r.Advice));
    }

    [Fact]
    public void Not_found_and_not_reached_are_different_answers()
    {
        Assert.Contains("isn't in there", RealOrNot.Judge(Verdict(Nobody), new(null, null, true)).Reasons[1].Text);
        Assert.Contains("couldn't reach", RealOrNot.Judge(Verdict(Nobody), new(null, null, false)).Reasons[1].Text);
        var macro = Verdict(new Reason(Advice.Careful, "Something else."));
        Assert.Same(macro, RealOrNot.Judge(macro, new(null, null, true)));
    }

    [Theory]
    [InlineData("AnyDesk")]
    [InlineData("TeamViewer Host")]
    [InlineData("µTorrent")]
    public void Real_is_not_always_harmless(string name) =>
        Assert.Equal(Advice.Careful, RealOrNot.Judge(Verdict(Nobody), new(new(name, "1", ""), null, true)).Advice);

    [Fact]
    public async Task A_dangerous_file_stays_dangerous_whatever_the_list_says()
    {
        var path = Path.Combine(_root, "7z2606-x64.exe");
        File.WriteAllText(path, "hello");
        var bad = new FileVerdict(path, [new(Advice.Stop, "Harmful."), Nobody], null);
        Assert.Same(bad, await RealOrNot.AskAsync(bad, Open(), TimeSpan.FromSeconds(5)));
        Assert.Empty(_asked);
    }

    private static byte[] Pack(byte[] content)
    {
        Assert.True(CreateCompressor(2, IntPtr.Zero, out var packer));
        try
        {
            var packed = new byte[content.Length + 1000];
            Assert.True(Compress(packer, content, content.Length, packed, packed.Length, out var size));
            return packed[..(int)size];
        }
        finally { CloseCompressor(packer); }
    }

    [DllImport("cabinet.dll")] private static extern bool CreateCompressor(int kind, IntPtr allocate, out IntPtr packer);
    [DllImport("cabinet.dll")] private static extern bool Compress(IntPtr packer, byte[] content, nint length, byte[] packed, nint size, out nint used);
    [DllImport("cabinet.dll")] private static extern bool CloseCompressor(IntPtr packer);
}
