using System.Diagnostics;

namespace Sniffles.Core;

/// <summary>
/// Clues about who made an unsigned program. They are clues only: malware can copy signed files next to itself and
/// write any company name it likes, so a clue never makes a finding less serious.
/// </summary>
public static class Maker
{
    private const int MaxNeighbours = 12;
    private const long MaxSize = 100L << 20;

    public static string Hint(string file, SignatureVerifier signatures)
    {
        try
        {
            // Microsoft and other suppliers' libraries travel with all kinds of programs, so one signed file says little.
            var signer = new DirectoryInfo(Path.GetDirectoryName(file)!).EnumerateFiles()
                .Where(f => f.Extension.ToLowerInvariant() is ".exe" or ".dll" && f.Length <= MaxSize && !f.FullName.Equals(file, StringComparison.OrdinalIgnoreCase))
                .Take(MaxNeighbours).Select(f => signatures.Verify(f.FullName))
                .Where(s => s.State == SignatureState.Valid && s.Signer.Length > 0 && !s.Signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase))
                .GroupBy(s => s.Signer).Where(g => g.Count() > 1).MaxBy(g => g.Count())?.Key;
            if (signer is not null) return $"A clue: other files in the same folder are signed by {signer}, so it's probably part of their program.";

            var company = (FileVersionInfo.GetVersionInfo(file).CompanyName ?? "").Trim();
            return company.Length is 0 or > 80 ? "" : $"A clue: it says it's made by {company}. Anyone can write that, so ask yourself where you got it. From their own website? Then it's probably fine.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
    }
}
