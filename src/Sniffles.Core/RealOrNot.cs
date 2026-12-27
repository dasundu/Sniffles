using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Sniffles.Core;

/// <summary>
/// Turns "I can't tell" into an answer where possible, with Microsoft's list of programs. A file that already got a
/// "don't open this" keeps it: no list makes up for that.
/// </summary>
public static partial class RealOrNot
{
    private const long MaxSize = 4L << 30;
    private static readonly HashSet<string> Kinds = new([".exe", ".msi", ".msix", ".msixbundle", ".appx", ".appxbundle", ".zip"], StringComparer.OrdinalIgnoreCase);

    /// <param name="patience">After this the answer stays as it was, for example without internet.</param>
    public static async Task<FileVerdict> AskAsync(FileVerdict verdict, InstallerList list, TimeSpan patience)
    {
        if (verdict.Advice == Advice.Stop || !Kinds.Contains(Path.GetExtension(verdict.Path)) || !File.Exists(verdict.Path)) return verdict;
        if (verdict.Advice == Advice.Fine && verdict.Signer.Length == 0) return verdict; // nothing in it that could start
        try
        {
            using var limit = new CancellationTokenSource(patience);
            var claims = ClaimsOf(verdict.Path);
            if (verdict.Signer.Length > 0)
                return await list.MadeByAsync(claims, verdict.Signer, limit.Token) is { } made
                    ? Real(verdict, made, $"This is the real {made.Name}. {verdict.Signer} makes it and signed this file, and nobody changed it since.") : verdict;
            if (new FileInfo(verdict.Path).Length > MaxSize) return verdict;
            return Judge(verdict, await list.FindAsync(claims, await Fingerprint(verdict.Path, limit.Token), limit.Token));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or OperationCanceledException) { return verdict; }
    }

    internal static FileVerdict Judge(FileVerdict verdict, ListAnswer answer)
    {
        if (answer.Real is { } real)
            return Real(verdict, real, $"This is the real {real.Name}{(real.Version.Length > 0 ? $", version {real.Version}" : "")}. Microsoft keeps a list of known programs, and this file is exactly the one in there. Nobody changed it.");
        if (answer.CallsItself is { } twin)
            return With(verdict, $"It calls itself {twin.Name}, but it isn't one of the versions in Microsoft's list of known programs. That can be harmless, or it can be a fake. Get it from the maker's own website, and you don't have to guess.") with { CallsItself = twin };
        if (!verdict.IsUnknown) return verdict; // for the others, the list has nothing to add
        return With(verdict, answer.Reached
            ? "I also looked in Microsoft's list of known programs, and it isn't in there. Small and brand-new programs often aren't. Fakes never are."
            : "I couldn't reach Microsoft's list of known programs, so I couldn't check if it's a real one. Are you online?");
    }

    private static FileVerdict With(FileVerdict verdict, string text)
    {
        var reasons = verdict.Reasons.ToList();
        reasons.Insert(reasons.FindLastIndex(r => r.Advice == Advice.Careful) + 1, new(Advice.Careful, text));
        return verdict with { Reasons = reasons };
    }

    private static FileVerdict Real(FileVerdict verdict, KnownProgram program, string text)
    {
        var reasons = new List<Reason> { new(Advice.Fine, text) };
        // Real doesn't always mean wanted.
        if (LetsOthersIn().IsMatch(program.Name))
            reasons.Insert(0, new(Advice.Careful, "This program lets someone else see and control this PC. Did somebody on the phone, in a chat or on a website ask you to install it? Then don't, because that's a well-known scam. If it was your own idea, it's fine."));
        else if (Checks.InstalledProgramCheck.IsOftenBundled(program.Name))
            reasons.Insert(0, new(Advice.Careful, "It's real, but it's known for bringing other programs along. If you want it, read every step of the setup and say no to the extras."));
        // The line about the signature says the same, only less.
        reasons.AddRange(verdict.Reasons.Where(r => r.Advice == Advice.Fine && !(verdict.Signer.Length > 0 && r.Text.StartsWith("It's signed by"))));
        return verdict with { Reasons = reasons, Real = program };
    }

    private static Claims ClaimsOf(string path)
    {
        var name = Path.GetFileName(path);
        if (!Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase)) return new(name, [], "", []);
        var info = FileVersionInfo.GetVersionInfo(path);
        static string[] Said(params string?[] texts) => texts.Select(t => t?.Trim() ?? "").Where(t => t.Length is > 1 and < 200).Distinct().ToArray();
        return new(name, Said(info.ProductName, info.FileDescription), Said(info.CompanyName).FirstOrDefault() ?? "", Said(info.ProductVersion, info.FileVersion));
    }

    public static async Task<string> Fingerprint(string path, CancellationToken cancellation = default)
    {
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20, useAsync: true);
        return Convert.ToHexString(await SHA256.HashDataAsync(file, cancellation));
    }

    [GeneratedRegex(@"\b(anydesk|teamviewer|rustdesk|ultraviewer|supremo|aeroadmin|ammyy|screenconnect|connectwise|logmein|gotoassist|splashtop|zoho assist|remotepc|iperius remote|dwservice|dwagent|hoptodesk|getscreen|atera|netsupport|radmin|(tight|ultra|real|tiger)vnc|vnc (server|viewer|connect)|quick ?assist)", RegexOptions.IgnoreCase)] private static partial Regex LetsOthersIn();
}
