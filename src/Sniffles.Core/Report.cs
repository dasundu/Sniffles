using System.Text;
using System.Text.RegularExpressions;

namespace Sniffles.Core;

/// <summary>A text report that is meant to be shared, so personal details are taken out first.</summary>
public static partial class Report
{
    public static string Write(IReadOnlyList<CheckResult> results, DateTime when)
    {
        var text = new StringBuilder();
        text.AppendLine($"Sniffles report, {when:yyyy-MM-dd HH:mm}");
        text.AppendLine(Scanner.IsAdministrator ? "Run as administrator" : "Run without administrator rights");
        text.AppendLine($"{Count(results, Severity.Danger)} serious, {Count(results, Severity.Review)} to review, {Count(results, Severity.Info)} notes");
        foreach (var result in results)
        {
            text.AppendLine().AppendLine($"== {result.Name}: {result.Status} ({result.ItemsChecked} checked, {result.Duration.TotalSeconds:0.0}s)");
            foreach (var limit in result.Limitations) text.AppendLine($"  not fully checked: {limit}");
            foreach (var f in result.Findings)
            {
                text.AppendLine($"  [{f.Severity}] {f.Title}").AppendLine($"      {f.Why}").AppendLine($"      {f.Location}");
                if (f.Hint.Length > 0) text.AppendLine($"      {f.Hint}");
                if (f.Detail.Length > 0 && f.Detail != f.Location) text.AppendLine($"      {f.Detail}");
            }
        }
        return Redact(text.ToString(), Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Environment.UserName, Environment.MachineName);
    }

    public static int Count(IEnumerable<CheckResult> results, Severity severity) =>
        results.Sum(r => r.Findings.Count(f => f.Severity == severity));

    public static string Redact(string text, string profile, string user, string machine)
    {
        text = text.Replace(profile, "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);
        text = Secret().Replace(text, "${name}${sep}[removed]");
        if (machine.Length > 0) text = Regex.Replace(text, $@"\b{Regex.Escape(machine)}\b", "[PC]", RegexOptions.IgnoreCase);
        // Only as a path or account part: a user called "ASUS" must not blank out the company's name.
        return user.Length == 0 ? text : Regex.Replace(text, $@"(?<=\\Users\\|\[PC\]\\){Regex.Escape(user)}\b", "[user]", RegexOptions.IgnoreCase);
    }

    // Either name=value, or a command switch followed by its value. Plain words like "password manager" stay.
    [GeneratedRegex(@"(?<name>\b[\w-]*(?:password|passwd|pwd|secret|token|api[-_]?key)\w*)(?<sep>\s*[=:]\s*)[^\s""']+|(?<name>(?<=\s)(?:--?|/)[\w-]*(?:password|passwd|pwd|secret|token|api[-_]?key)\w*)(?<sep>\s+)[^\s""']+", RegexOptions.IgnoreCase)]
    private static partial Regex Secret();
}
