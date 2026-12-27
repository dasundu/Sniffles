using Sniffles.Core.Fixes;

namespace Sniffles.Core;

/// <summary>Judges anything Windows starts by itself: startup entries, tasks and services.</summary>
public static class AutoStart
{
    public static Finding? Evaluate(string kind, string name, string command, SignatureVerifier signatures)
    {
        var title = $"{kind}: {name}";
        var hit = CommandRules.Check(command);
        var parsed = CommandLine.Parse(command);

        if (parsed.Executable is not { } exe)
        {
            if (hit is not null) return new Finding(hit.Severity, title, $"{hit.Title}. {hit.Why}", command);
            return new Finding(Severity.Info, title,
                "It points to a file that isn't there. Usually that's the ghost of something you uninstalled. Harmless, but you can tidy it up.",
                command, parsed.BestGuess);
        }

        var file = EvaluateFile(title, exe, command, signatures);
        if (hit is null) return file;
        if (file is not null && file.Severity > hit.Severity) return file;
        return new Finding(hit.Severity, title, $"{hit.Title}. {hit.Why}", command, exe) { Fixes = file?.Fixes ?? [] };
    }

    public static Finding? EvaluateFile(string title, string file, string location, SignatureVerifier signatures)
    {
        // Store apps are checked as a whole package by Windows; the programs inside are often unsigned.
        if (PathRules.IsStorePackage(file)) return null;

        var signature = signatures.Verify(file);
        var hidden = PathRules.IsDisguised(file) || PathRules.IsTemp(file);

        return signature.State switch
        {
            SignatureState.Tampered => new Finding(Severity.Danger, title,
                "Someone changed this file after its maker signed it. That doesn't happen to healthy programs.", location, file).WithFix(QuarantineChange.For(file, false)),
            SignatureState.Unreadable => null,
            SignatureState.Valid when hidden => new Finding(Severity.Review, title,
                $"It's signed by {signature.Signer}, which is good. It runs from a temporary or Windows data folder, which is odd. Often it's just an installer or updater.", location, file),
            SignatureState.Valid => null,
            _ when hidden => new Finding(Severity.Danger, title,
                "Nobody trustworthy signed it, and it sits in a temporary or Windows data folder. Normal programs don't live there. Malware loves it.", location, file).WithFix(QuarantineChange.For(file, false)),
            _ when PathRules.IsUserWritable(file) => new Finding(Severity.Review, title,
                "It has no trusted signature, so I can't tell who made it. Plenty of small apps are like that. If you know it, relax. If you've never heard of it, look it up.", location, file) { Hint = Maker.Hint(file, signatures) },
            _ => new Finding(Severity.Info, title,
                "It has no trusted signature, but it lives in a locked folder, so somebody with administrator rights put it there. Usually fine.", location, file),
        };
    }
}
