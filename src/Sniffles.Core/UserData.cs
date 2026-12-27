namespace Sniffles.Core;

/// <summary>
/// Where this user's choices and quarantined files are kept. Debug builds use a name of their own, because a test
/// once changed the list of the real Sniffles on the same PC.
/// </summary>
public static class UserData
{
#if DEBUG
    public const string Name = "Sniffles Test";
#else
    public const string Name = "Sniffles"; // the installer knows this name too
#endif

    public static string Folder { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Name);
}
