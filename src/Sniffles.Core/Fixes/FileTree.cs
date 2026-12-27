namespace Sniffles.Core.Fixes;

/// <summary>Copies and deletes a file or a whole folder. Neither ever goes through a link into another folder.</summary>
internal static class FileTree
{
    private static FileSystemInfo Open(string path) => Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);

    /// <summary>
    /// Copies with everything that belongs to it, also hidden files. Links inside a folder are left out: they hold no
    /// data, and following one could copy half the PC.
    /// </summary>
    /// <param name="onlyMissing">Leaves files alone that are already there.</param>
    public static void Copy(string from, string to, bool onlyMissing = false)
    {
        var source = Open(from);
        if (source is FileInfo file)
        {
            if (!onlyMissing || !File.Exists(to)) file.CopyTo(to, false);
            return;
        }
        Directory.CreateDirectory(to);
        foreach (var entry in ((DirectoryInfo)source).EnumerateFileSystemInfos())
            if (!entry.Attributes.HasFlag(FileAttributes.ReparsePoint)) Copy(entry.FullName, Path.Combine(to, entry.Name), onlyMissing);
        File.SetAttributes(to, source.Attributes);
    }

    /// <summary>
    /// Removes links themselves and never goes through them. Directory.Delete(recursive) doesn't follow links either,
    /// but it treats every junction as a mounted drive and fails without administrator rights.
    /// </summary>
    public static void Delete(string path)
    {
        if (Path.Exists(path)) Delete(Open(path));
    }

    private static void Delete(FileSystemInfo entry)
    {
        if (entry.Attributes.HasFlag(FileAttributes.ReadOnly)) entry.Attributes &= ~FileAttributes.ReadOnly;
        if (entry is DirectoryInfo folder && !entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
            foreach (var inner in folder.EnumerateFileSystemInfos().ToList()) Delete(inner);
        entry.Delete();
    }
}
