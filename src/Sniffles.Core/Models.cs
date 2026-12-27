using Sniffles.Core.Fixes;

namespace Sniffles.Core;

public enum Severity { Info, Review, Danger }

/// <summary>One thing worth telling the user. Wording must say what was seen, never "virus".</summary>
public sealed record Finding(Severity Severity, string Title, string Why, string Location, string Detail = "")
{
    /// <summary>Changes the user can choose to make. Scanning never makes any.</summary>
    public IReadOnlyList<Change> Fixes { get; init; } = [];

    /// <summary>What else could help the user recognise it. Not a reason, so it isn't part of what they vouch for.</summary>
    public string Hint { get; init; } = "";

    /// <summary>A Windows page where the user can deal with it, when that is better than a fix of our own.</summary>
    public string? SettingsPage { get; init; }

    public Finding WithFix(Change? fix) => fix is null ? this : this with { Fixes = [fix, .. Fixes] };
}

public enum CheckStatus { Clean, Info, Review, Danger, Incomplete }

public sealed record CheckResult(
    string Name,
    string Description,
    int ItemsChecked,
    IReadOnlyList<Finding> Findings,
    IReadOnlyList<string> Limitations,
    TimeSpan Duration)
{
    /// <summary>A check that could not see everything is never reported as clean.</summary>
    public CheckStatus Status
    {
        get
        {
            var worst = Findings.Count == 0 ? (Severity?)null : Findings.Max(f => f.Severity);
            if (worst == Severity.Danger) return CheckStatus.Danger;
            if (worst == Severity.Review) return CheckStatus.Review;
            if (Limitations.Count > 0) return CheckStatus.Incomplete;
            return worst == Severity.Info ? CheckStatus.Info : CheckStatus.Clean;
        }
    }
}

public interface ICheck
{
    string Name { get; }
    string Description { get; }
    /// <summary>It looks at things that belong to one Windows account, not only to the PC.</summary>
    bool LooksAtUser => false;
    void Run(CheckContext context);
}

public sealed class CheckContext(SignatureVerifier signatures, CancellationToken cancellation)
{
    private readonly List<Finding> _findings = [];
    private readonly List<string> _limitations = [];

    public SignatureVerifier Signatures { get; } = signatures;
    public CancellationToken Cancellation { get; } = cancellation;
    public int ItemsChecked { get; private set; }
    public IReadOnlyList<Finding> Findings => _findings;
    public IReadOnlyList<string> Limitations => _limitations;

    public void Count(int items = 1)
    {
        Cancellation.ThrowIfCancellationRequested();
        ItemsChecked += items;
    }

    public void Add(Finding? finding)
    {
        if (finding is null) return;
        // Encoded commands can run to tens of thousands of characters and may hide personal data.
        finding = finding with { Location = Shorten(finding.Location), Detail = Shorten(finding.Detail) };
        if (!_findings.Contains(finding)) _findings.Add(finding);
    }

    private static string Shorten(string text) => text.Length <= 400 ? text : $"{text[..400]}... ({text.Length:N0} characters)";

    public void Limit(string text)
    {
        if (!_limitations.Contains(text)) _limitations.Add(text);
    }
}
