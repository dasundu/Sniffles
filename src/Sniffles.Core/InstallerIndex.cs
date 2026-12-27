using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Sniffles.Core;

/// <param name="Details">Fingerprint of the file with this program's versions.</param>
public sealed record ListedPackage(string Id, string Name, string Moniker, string Details, IReadOnlyList<string> OtherNames, IReadOnlyList<string> Makers, IReadOnlyList<string> Commands);

/// <summary>What a file says about itself. None of it is proof; it only says where in the list to look.</summary>
public sealed record Claims(string FileName, IReadOnlyList<string> Names, string Company, IReadOnlyList<string> Versions);

/// <summary>
/// Microsoft's list of programs for its installer "winget": names and makers only. The fingerprints of the installers
/// are in small files per program, see <see cref="InstallerList"/>. Read with the SQLite that is part of Windows.
/// </summary>
public sealed partial class InstallerIndex(IReadOnlyList<ListedPackage> packages)
{
    private const long MaxSize = 200L << 20;

    public IReadOnlyList<ListedPackage> Packages => packages;

    /// <param name="folder">Where the database can be unpacked for a moment; SQLite only reads files.</param>
    public static InstallerIndex Read(Stream package, string folder)
    {
        using var zip = new ZipArchive(package, ZipArchiveMode.Read, leaveOpen: true);
        var entry = zip.GetEntry("Public/index.db") ?? throw new InvalidDataException("No list inside.");
        if (entry.Length > MaxSize) throw new InvalidDataException("The list is too big.");
        var path = Path.Combine(folder, $"list-{Guid.NewGuid():N}.tmp");
        try
        {
            // Kept open while it is read, so no other program can put something else there.
            using var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read);
            using (var content = entry.Open()) content.CopyTo(file);
            file.Flush();
            return ReadDatabase(path);
        }
        finally { try { File.Delete(path); } catch (IOException) { } }
    }

    internal static InstallerIndex ReadDatabase(string path)
    {
        using var database = new Database(path);
        Dictionary<long, List<string>> Words(string query)
        {
            var words = new Dictionary<long, List<string>>();
            database.Each(query, row => { if (!words.TryGetValue(row.Number(0), out var list)) words[row.Number(0)] = list = []; list.Add(row.Text(1)); });
            return words;
        }
        var names = Words("SELECT package, norm_name FROM norm_names2");
        var makers = Words("SELECT package, norm_publisher FROM norm_publishers2");
        var commands = Words("SELECT m.package, c.command FROM commands2_map m JOIN commands2 c ON c.rowid = m.command");
        var packages = new List<ListedPackage>();
        IReadOnlyList<string> Of(Dictionary<long, List<string>> words, long package) => words.TryGetValue(package, out var list) ? list : [];
        database.Each("SELECT rowid, id, name, moniker, hex(hash) FROM packages WHERE hash IS NOT NULL", row =>
        {
            var key = row.Number(0);
            packages.Add(new(row.Text(1), row.Text(2), row.Text(3), row.Text(4).ToLowerInvariant(), Of(names, key), Of(makers, key), Of(commands, key)));
        });
        return new InstallerIndex(packages);
    }

    /// <summary>The programs it could be, the likeliest first.</summary>
    public IReadOnlyList<(ListedPackage Package, int Score)> Candidates(Claims claims, int count = 6)
    {
        var names = claims.Names.Select(Key).Where(k => k.Length > 1).Distinct().ToList();
        var file = Key(Path.GetFileNameWithoutExtension(claims.FileName));
        var company = Maker(claims.Company);
        return packages.Select(p => (Package: p, Score: Score(p))).Where(c => c.Score > 0)
            .OrderByDescending(c => c.Score).ThenBy(c => c.Package.Id.Length).Take(count).ToList();

        int Score(ListedPackage package)
        {
            var keys = Keys(package);
            var score = names.Select(n => Alike(keys, n, 40)).DefaultIfEmpty().Max();
            if (file.Length > 1) score = Math.Max(score, Alike(keys, file, 30));
            if (file.Length > 1 && score < 20 && package.Commands.Contains(file, StringComparer.OrdinalIgnoreCase)) score = 20;
            return score > 0 && company.Length > 0 && IsMaker(package, company) ? score + 25 : score;
        }
    }

    /// <summary>The program with this name that is really made by the one who signed the file.</summary>
    public ListedPackage? MadeBy(Claims claims, string signer)
    {
        var maker = Maker(signer);
        // Without the company, so the name has to match in full.
        return maker.Length < 3 ? null : Candidates(claims with { Company = "" }, 20).Where(c => c.Score >= 30 && IsMaker(c.Package, maker)).Select(c => c.Package).FirstOrDefault();
    }

    private static bool IsMaker(ListedPackage package, string maker) => package.Makers.Any(m => Maker(m) == maker);

    private static HashSet<string> Keys(ListedPackage package)
    {
        var keys = package.OtherNames.Append(package.Name).Append(package.Moniker).Append(package.Id[(package.Id.IndexOf('.') + 1)..]).Append(package.Id[(package.Id.LastIndexOf('.') + 1)..]).Select(Key).ToHashSet();
        keys.RemoveWhere(k => k.Length < 2);
        return keys;
    }

    private static int Alike(HashSet<string> keys, string name, int full)
    {
        if (keys.Contains(name)) return full;
        if (name.Length < 4) return 0;
        // "obsstudio" and "obs", "gimp" and "gimpinstaller": the more they share, the better.
        var best = keys.Where(k => k.Length >= 3 && (k.StartsWith(name) || name.StartsWith(k))).Select(k => (double)Math.Min(k.Length, name.Length) / Math.Max(k.Length, name.Length)).DefaultIfEmpty().Max();
        return best >= 0.4 ? (int)(best * full * 0.6) : 0;
    }

    /// <summary>The bare name, without version, kind of PC and words such as "setup".</summary>
    internal static string Key(string name)
    {
        var text = Brackets().Replace(name.ToLowerInvariant().Replace("(r)", " "), " ");
        text = Numbers().Replace(Noise().Replace(text.Replace('_', ' '), " "), " "); // in this order, or the 64 of "64-bit" goes first
        return Ending().Replace(Rest().Replace(text, ""), "");
    }

    private static string Maker(string name) => Rest().Replace(Company().Replace(name.ToLowerInvariant(), " "), "");

    [GeneratedRegex(@"\([^)]*\)|\[[^\]]*\]")] private static partial Regex Brackets();
    // 8.9.9, v3.0-rc1, 2606 in 7z2606; but not the 7 of 7-Zip.
    [GeneratedRegex(@"(?<![a-z0-9.])v?\d+(\.\d+)+([-.]?(rc|beta|alpha|b)\d*)?|(?<=[a-z])\d{3,}\b|(?<=[ .+-])v?\d+(?![a-z0-9])")] private static partial Regex Numbers();
    [GeneratedRegex(@"(?<![a-z0-9])(x64|x86|x86[ -]64|ia32|amd64|arm64|aarch64|win(dows)?(32|64)?|64 ?-?bits?|32 ?-?bits?|setup|installer|install|bootstrapper|web|portable|full|offline|online|latest|stable|release|user|system|machine|multi|multilang|all|en|en-us|exe|msi|msvc|pc)(?![a-z0-9])")] private static partial Regex Noise();
    [GeneratedRegex(@"[^\p{L}\p{N}]+")] private static partial Regex Rest();
    [GeneratedRegex(@"(?<=.{2})(user)?(web)?(setup|installer|install)(x64|x86|win64|win32|64)?$")] private static partial Regex Ending();
    [GeneratedRegex(@"\b(incorporated|inc|corporation|corp|company|co|llc|ltd|limited|gmbh|ag|kg|ug|sa|sas|sarl|srl|spa|bv|ab|oy|as|aps|pty|plc|sro|s\.r\.o|sp\. z o\.o|the)\b\.?")] private static partial Regex Company();

    /// <summary>Just enough of winsqlite3.dll to read tables. No text from outside ever goes into a query.</summary>
    internal sealed class Database : IDisposable
    {
        private readonly IntPtr _handle;

        public Database(string path, bool create = false)
        {
            if (Open(path, out _handle, create ? 6 : 1, IntPtr.Zero) == 0) return;
            _ = Close(_handle);
            throw new InvalidDataException("The list can't be read.");
        }

        public void Each(string query, Action<Row> use)
        {
            if (Prepare(_handle, query, -1, out var statement, IntPtr.Zero) != 0) throw new InvalidDataException("The list has changed its form.");
            try
            {
                int step;
                while ((step = Step(statement)) == 100) use(new Row(statement));
                if (step != 101) throw new InvalidDataException("The list is damaged.");
            }
            finally { _ = Finish(statement); }
        }

        public void Dispose() => _ = Close(_handle);

        public readonly struct Row(IntPtr statement)
        {
            public long Number(int column) => ColumnNumber(statement, column);
            public string Text(int column) => Marshal.PtrToStringUTF8(ColumnText(statement, column)) ?? "";
        }

        private const string Library = "winsqlite3.dll";
        private const DllImportSearchPath System32 = DllImportSearchPath.System32;
        [DllImport(Library, EntryPoint = "sqlite3_open_v2"), DefaultDllImportSearchPaths(System32)] private static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, out IntPtr database, int how, IntPtr system);
        [DllImport(Library, EntryPoint = "sqlite3_close_v2"), DefaultDllImportSearchPaths(System32)] private static extern int Close(IntPtr database);
        [DllImport(Library, EntryPoint = "sqlite3_prepare_v2"), DefaultDllImportSearchPaths(System32)] private static extern int Prepare(IntPtr database, [MarshalAs(UnmanagedType.LPUTF8Str)] string query, int length, out IntPtr statement, IntPtr rest);
        [DllImport(Library, EntryPoint = "sqlite3_step"), DefaultDllImportSearchPaths(System32)] private static extern int Step(IntPtr statement);
        [DllImport(Library, EntryPoint = "sqlite3_finalize"), DefaultDllImportSearchPaths(System32)] private static extern int Finish(IntPtr statement);
        [DllImport(Library, EntryPoint = "sqlite3_column_int64"), DefaultDllImportSearchPaths(System32)] private static extern long ColumnNumber(IntPtr statement, int column);
        [DllImport(Library, EntryPoint = "sqlite3_column_text"), DefaultDllImportSearchPaths(System32)] private static extern IntPtr ColumnText(IntPtr statement, int column);
    }
}
