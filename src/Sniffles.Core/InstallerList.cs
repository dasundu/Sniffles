using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Sniffles.Core;

/// <param name="Site">The maker's own website, or empty.</param>
public sealed record KnownProgram(string Name, string Version, string Site);

/// <param name="Real">The file is exactly what this program's maker published.</param>
/// <param name="CallsItself">It isn't, but it uses this program's name.</param>
/// <param name="Reached">False when the list couldn't be asked, so nothing is known either way.</param>
public sealed record ListAnswer(KnownProgram? Real, KnownProgram? CallsItself, bool Reached);

/// <summary>
/// Compares a file with the installers in Microsoft's winget list. Each step is checked with the fingerprint from the
/// step before, and the first one is signed by Microsoft. Microsoft sees which program's details are asked for, never
/// the file, its name or its fingerprint.
/// </summary>
/// <param name="fetch">Gets something from the list's website, or null when it isn't there.</param>
/// <param name="isGenuine">Whether the downloaded list is really Microsoft's.</param>
public sealed partial class InstallerList(string folder, Func<string, int, CancellationToken, Task<byte[]?>> fetch, Func<string, bool> isGenuine)
{
    private const string Index = "source2.msix";
    private const int MaxIndex = 64 << 20, MaxDetails = 4 << 20, Versions = 3;
    private static readonly TimeSpan Fresh = TimeSpan.FromDays(7), MaybeOutdated = TimeSpan.FromHours(3);
    private static readonly SemaphoreSlim One = new(1);

    private readonly string _file = Path.Combine(folder, "known-programs.msix");
    private InstallerIndex? _index;

    /// <summary>One per question or batch of files: it keeps the whole list in memory.</summary>
    public static InstallerList Create() => new(UserData.Folder, Fetch, path => new SignatureVerifier().Verify(path) is { State: SignatureState.Valid, Signer: "Microsoft Corporation" });

    /// <summary>Whether the signer of a file makes the program that the file says it is.</summary>
    public async Task<KnownProgram?> MadeByAsync(Claims claims, string signer, CancellationToken cancellation)
    {
        try { return (await Load(Fresh, cancellation))?.MadeBy(claims, signer) is { } package ? new(package.Name, "", "") : null; }
        catch (Exception e) when (IsExpected(e)) { return null; }
    }

    public async Task<ListAnswer> FindAsync(Claims claims, string fingerprint, CancellationToken cancellation)
    {
        try
        {
            if (await Load(Fresh, cancellation) is not { } index) return new(null, null, false);
            var answer = await Find(index, claims, fingerprint, cancellation);
            // It may be brand new. The list changes many times a day.
            if (answer.Real is null && await Load(MaybeOutdated, cancellation) is { } newer && newer != index) answer = await Find(newer, claims, fingerprint, cancellation);
            return answer;
        }
        catch (Exception e) when (IsExpected(e)) { return new(null, null, false); }
    }

    private static bool IsExpected(Exception e) => e is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException or OperationCanceledException;

    private async Task<ListAnswer> Find(InstallerIndex index, Claims claims, string fingerprint, CancellationToken cancellation)
    {
        using var enough = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        var candidates = index.Candidates(claims);
        KnownProgram? twin = null;
        var reached = candidates.Count == 0;
        var programs = candidates.Select(c => AskFor(c.Package, claims, fingerprint, enough.Token)).ToList();
        try
        {
            await foreach (var asked in Task.WhenEach(programs))
            {
                if (await asked is not var (real, newest)) continue; // this one couldn't be asked
                reached = true;
                if (real is not null) return new(real, null, true);
                // A made-up name must not send anyone to a website that has nothing to do with it, so only for a full match.
                if (asked == programs[0] && candidates[0].Score >= 40) twin = newest;
            }
            return new(null, twin, reached);
        }
        finally { enough.Cancel(); }
    }

    /// <summary>One program: is the file one of its likeliest versions? Null when there was no answer.</summary>
    private async Task<(KnownProgram? Real, KnownProgram? Newest)?> AskFor(ListedPackage package, Claims claims, string fingerprint, CancellationToken cancellation)
    {
        try
        {
            KnownProgram? newest = null;
            foreach (var version in await Task.WhenAll((await VersionsOf(package, claims, cancellation)).Select(async v => (v.Name, Text: await Checked(v.Path, v.Hash, cancellation)))))
            {
                if (version.Text is null) continue;
                var details = Encoding.UTF8.GetString(version.Text);
                var program = new KnownProgram(package.Name, version.Name, SiteIn(details));
                if (Fingerprints().Matches(details).Any(m => m.Groups[1].Value.Equals(fingerprint, StringComparison.OrdinalIgnoreCase))) return (program, null);
                newest ??= program;
            }
            return newest is null ? null : (null, newest);
        }
        catch (Exception e) when (IsExpected(e)) { return null; }
    }

    internal sealed record ListedVersion(string Name, string Path, string Hash);

    private async Task<IReadOnlyList<ListedVersion>> VersionsOf(ListedPackage package, Claims claims, CancellationToken cancellation)
    {
        if (await Checked($"packages/{Uri.EscapeDataString(package.Id)}/{package.Details[..8]}/versionData.mszyml", package.Details, cancellation) is not { } packed) return [];
        var all = ParseVersions(Encoding.UTF8.GetString(Unpack(packed)));
        // Stable sort: the ones the file mentions first, and otherwise the newest.
        return all.OrderByDescending(v => IsMentioned(v.Name, claims)).Take(Versions).ToList();
    }

    internal static IReadOnlyList<ListedVersion> ParseVersions(string text)
    {
        var found = new List<ListedVersion>();
        string name = "", path = "";
        foreach (var line in text.Split('\n'))
        {
            string Value(string key) => line.Contains(key) ? line[(line.IndexOf(key) + key.Length)..].Trim().Trim('"', '\'') : "";
            if (Value("- v: ") is { Length: > 0 } v) (name, path) = (v, "");
            else if (Value(" rP: ") is { Length: > 0 } p) path = p;
            else if (Value(" s256H: ") is { Length: 64 } hash && path.StartsWith("manifests/") && !path.Contains("..")) found.Add(new(name, path, hash.ToLowerInvariant()));
        }
        return found;
    }

    private static bool IsMentioned(string version, Claims claims)
    {
        static string Trim(string v) => Zeros().Replace(v.Trim(), "");
        var digits = NotDigits().Replace(version, "");
        return claims.Versions.Any(v => v.Length > 0 && Trim(v) == Trim(version)) || digits.Length >= 2 && NotDigits().Replace(claims.FileName, "").Contains(digits);
    }

    private static string SiteIn(string details)
    {
        foreach (var key in new[] { "PackageUrl: ", "PublisherUrl: " })
            if (details.Split('\n').FirstOrDefault(l => l.StartsWith(key)) is { } line
                && Uri.TryCreate(line[key.Length..].Trim().Trim('"', '\''), UriKind.Absolute, out var url) && url.Scheme == "https" && url.IsDefaultPort && url.UserInfo.Length == 0)
                return url.AbsoluteUri;
        return "";
    }

    private async Task<byte[]?> Checked(string address, string hash, CancellationToken cancellation) =>
        await fetch(address, MaxDetails, cancellation) is { } content && Convert.ToHexString(SHA256.HashData(content)).Equals(hash, StringComparison.OrdinalIgnoreCase) ? content : null;

    private async Task<InstallerIndex?> Load(TimeSpan maxAge, CancellationToken cancellation)
    {
        await One.WaitAsync(cancellation);
        try
        {
            var old = !File.Exists(_file) || DateTime.UtcNow - File.GetLastWriteTimeUtc(_file) > maxAge;
            if (!old && _index is not null) return _index;
            if (old)
                try { await Download(cancellation); }
                catch (Exception e) when (IsExpected(e) && _index is not null) { return _index; }
                catch (Exception e) when (IsExpected(e) && File.Exists(_file) && !cancellation.IsCancellationRequested) { } // an older list is better than none
            return _index = await Task.Run(Read, cancellation);
        }
        finally { One.Release(); }
    }

    private async Task Download(CancellationToken cancellation)
    {
        if (await fetch(Index, MaxIndex, cancellation) is not { } content) throw new IOException("The list isn't there.");
        Directory.CreateDirectory(folder);
        await File.WriteAllBytesAsync(_file + ".tmp", content, cancellation);
        File.Move(_file + ".tmp", _file, true);
    }

    /// <summary>Checks the signature every time: other programs can write in this folder.</summary>
    private InstallerIndex Read()
    {
        using var file = new FileStream(_file, FileMode.Open, FileAccess.Read, FileShare.Read); // so it can't change after the check
        if (!isGenuine(_file)) { file.Dispose(); File.Delete(_file); throw new InvalidDataException("This isn't Microsoft's list."); }
        return InstallerIndex.Read(file, folder);
    }

    private static readonly Lazy<HttpClient> Client = new(() =>
    {
        var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(8), PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
            {
                BaseAddress = new("https://cdn.winget.microsoft.com/cache/"), Timeout = Timeout.InfiniteTimeSpan,
                DefaultRequestVersion = System.Net.HttpVersion.Version20, // many small questions over one connection
            };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Sniffles");
        return client;
    });

    private static async Task<byte[]?> Fetch(string address, int max, CancellationToken cancellation)
    {
        using var answer = await Client.Value.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, cancellation);
        if (answer.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        answer.EnsureSuccessStatusCode();
        using var content = await answer.Content.ReadAsStreamAsync(cancellation);
        var all = new MemoryStream();
        var part = new byte[1 << 16];
        for (int read; (read = await content.ReadAsync(part, cancellation)) > 0; all.Write(part, 0, read))
            if (all.Length + read > max) throw new InvalidDataException("That's far bigger than it should be.");
        return all.ToArray();
    }

    /// <summary>Windows' own way of packing (MSZIP), unpacked by Windows.</summary>
    internal static byte[] Unpack(byte[] packed)
    {
        if (!CreateDecompressor(2, IntPtr.Zero, out var unpacker)) throw new InvalidDataException("Can't unpack.");
        try
        {
            Decompress(unpacker, packed, packed.Length, null, 0, out var size);
            if (size is <= 0 or > MaxDetails * 4) throw new InvalidDataException("Can't unpack.");
            var content = new byte[size];
            if (!Decompress(unpacker, packed, packed.Length, content, size, out _)) throw new InvalidDataException("Can't unpack.");
            return content;
        }
        finally { CloseDecompressor(unpacker); }
    }

    [GeneratedRegex(@"InstallerSha256:\s*[""']?([0-9A-Fa-f]{64})")] private static partial Regex Fingerprints();
    [GeneratedRegex(@"(\.0+)+$")] private static partial Regex Zeros();
    [GeneratedRegex(@"\D+")] private static partial Regex NotDigits();

    private const DllImportSearchPath System32 = DllImportSearchPath.System32;
    [DllImport("cabinet.dll", SetLastError = true), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateDecompressor(int kind, IntPtr allocate, out IntPtr unpacker);
    [DllImport("cabinet.dll", SetLastError = true), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool Decompress(IntPtr unpacker, byte[] packed, nint length, byte[]? content, nint size, out nint needed);
    [DllImport("cabinet.dll"), DefaultDllImportSearchPaths(System32)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseDecompressor(IntPtr unpacker);
}
