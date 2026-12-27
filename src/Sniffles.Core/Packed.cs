using System.IO.Compression;
using SharpCompress.Archives;
using SharpCompress.Common;
using SharpCompress.Readers;

namespace Sniffles.Core;

/// <summary>One file inside a zip, RAR, 7z or tar.</summary>
/// <param name="Content">Null when it has a password, is too big, or wasn't asked for.</param>
internal sealed record PackedFile(string Path, long Length, bool Locked, byte[]? Content)
{
    public string Name => System.IO.Path.GetFileName(Path);
}

/// <summary>
/// Reads packed files in memory, without unpacking anything onto the disk. The sizes inside are only claims made
/// by whoever packed it, so there are hard limits on how much is read.
/// </summary>
internal static class Packed
{
    public const int MaxEntries = 20000, MaxName = 32767;
    /// <summary>Contents are only read when everything together is smaller than this.</summary>
    public const long MaxTotal = 256L << 20;
    private static readonly HashSet<string> Kinds = new([".zip", ".rar", ".7z", ".tar"], StringComparer.OrdinalIgnoreCase);

    public static bool CanRead(string kind) => Kinds.Contains(kind);

    /// <param name="kind">The ending of its name, with the dot.</param>
    /// <param name="programs">Whether to read the programs inside too, not only the notes.</param>
    /// <exception cref="PasswordException">Even the list of names has a password.</exception>
    /// <exception cref="InvalidDataException">Damaged, one part of a set, or not really a packed file.</exception>
    public static List<PackedFile> Read(Stream file, string kind, bool programs)
    {
        bool Wanted(string name, long length) => FileInspector.IsWorthReading(name, length, programs);
        try
        {
            return kind.Equals(".zip", StringComparison.OrdinalIgnoreCase) ? ReadZip(file, Wanted, MaxTotal) : ReadOther(file, Wanted, MaxTotal);
        }
        catch (CryptographicException) { throw new PasswordException(); }
        // The file may be made to confuse whoever reads it, so any failure means the same: couldn't look inside.
        catch (Exception e) when (e is not OutOfMemoryException) { throw new InvalidDataException(e.Message, e); }
    }

    private static List<PackedFile> ReadZip(Stream file, Func<string, long, bool> wanted, long maxTotal)
    {
        using var zip = new ZipArchive(file, ZipArchiveMode.Read);
        long total = 0;
        return zip.Entries.Take(MaxEntries).Where(e => e.Name.Length > 0).Select(e => new PackedFile(e.FullName, e.Length, e.IsEncrypted,
            !e.IsEncrypted && wanted(e.Name, e.Length) && (total += e.Length) <= maxTotal ? Take(e.Open, e.Length) : null)).ToList();
    }

    private static List<PackedFile> ReadOther(Stream file, Func<string, long, bool> wanted, long maxTotal)
    {
        using var archive = ArchiveFactory.Open(file, new ReaderOptions { LeaveStreamOpen = true });
        var entries = archive.Entries.Where(e => !e.IsDirectory && e.Key is not null).Take(MaxEntries).ToList();
        if (entries.Count == 0) throw new InvalidDataException("Nothing inside, or the list can't be read.");
        var contents = new Dictionary<string, byte[]>();
        bool Want(IEntry e) => !e.IsEncrypted && wanted(System.IO.Path.GetFileName(e.Key!), e.Size);

        // In a solid archive every file depends on the ones before it, so it has to be read from start to end.
        if (entries.Any(Want) && !entries.Any(e => e.IsEncrypted) && entries.Sum(e => Math.Max(0, e.Size)) <= maxTotal)
        {
            if (archive.IsSolid || archive.Type == ArchiveType.SevenZip)
            {
                using var reader = archive.ExtractAllEntries();
                while (reader.MoveToNextEntry())
                    if (!reader.Entry.IsDirectory && reader.Entry.Key is { } key && Want(reader.Entry)) contents[key] = Take(reader.OpenEntryStream, reader.Entry.Size);
            }
            else
                foreach (var entry in entries.Where(Want)) contents[entry.Key!] = Take(entry.OpenEntryStream, entry.Size);
        }
        return entries.Select(e => new PackedFile(e.Key!, e.Size, e.IsEncrypted, contents.GetValueOrDefault(e.Key!))).ToList();
    }

    private static byte[] Take(Func<Stream> open, long length)
    {
        using var stream = open();
        var content = new byte[length];
        var read = stream.ReadAtLeast(content, content.Length, throwOnEndOfStream: false);
        return read == content.Length ? content : content[..read];
    }
}

internal sealed class PasswordException : Exception;
