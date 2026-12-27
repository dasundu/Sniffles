using System.Text.RegularExpressions;

namespace Sniffles.Core;

public sealed record RuleHit(Severity Severity, string Title, string Why);

/// <summary>
/// Ways malware starts itself with programs that ship with Windows. The program is genuine and signed,
/// so only the command gives it away. Rules read the whole command, because these are often nested
/// (cmd /c powershell ...).
/// </summary>
public static partial class CommandRules
{
    public static RuleHit? Check(string command)
    {
        var text = Environment.ExpandEnvironmentVariables(command);

        if (PowerShell().IsMatch(text))
        {
            if (Encoded().IsMatch(text))
                return new(Severity.Danger, "Runs a scrambled PowerShell command",
                    "It's written so that people can't read it. Honest programs rarely need to do that; malware does it all the time.");
            if (Download().IsMatch(text))
                return Execute().IsMatch(text)
                    ? new(Severity.Danger, "Downloads and runs code with PowerShell",
                        "It grabs code from the internet and runs it on the spot, no questions asked.")
                    : new(Severity.Review, "Downloads something with PowerShell",
                        "It fetches a file from the internet. Make sure you know what it belongs to.");
        }

        if (MsBuildProject().IsMatch(text))
            return new(Severity.Danger, "Starts MSBuild on a project file",
                "MSBuild is a real Microsoft tool for developers, but a project file can smuggle code inside. Starting one automatically is a known malware trick.");

        if (Mshta().IsMatch(text))
            return MshtaRemote().IsMatch(text)
                ? new(Severity.Danger, "Runs a web script with mshta", "mshta is a Windows antique that can run code straight from a web page. Malware is its biggest fan.")
                : new(Severity.Review, "Uses mshta", "mshta is a Windows antique. Hardly anything modern needs it.");

        if (ScriptletLoader().IsMatch(text))
            return new(Severity.Danger, "Loads script through a Windows helper",
                "regsvr32 or rundll32 is being used to run script or code from the internet. That's not what they're for.");

        if (Fetcher().IsMatch(text))
            return new(Severity.Danger, "Uses a Windows tool to download or decode a file",
                "certutil and bitsadmin are admin tools. Malware borrows them to fetch its files.");

        if (RemoteInstaller().IsMatch(text))
            return new(Severity.Danger, "Installs something straight from the internet",
                "msiexec is the Windows installer. Here it fetches a program from a website and installs it without showing you where it came from.");

        var script = Script().Match(text);
        if (script.Success)
        {
            var path = script.Groups[1].Value;
            if (PathRules.IsTemp(path) || PathRules.IsDisguised(path))
                return new(Severity.Danger, "Runs a script from a hiding place",
                    "The script sits in a temporary or Windows data folder. Scripts don't normally live there.");
            // Node tools all live in the user folder, so the folder says nothing about them.
            if (PathRules.IsUserWritable(path) && !Node().IsMatch(text))
                return new(Severity.Review, "Runs a script from a user folder",
                    "A script can do pretty much anything. Make sure you know what this one belongs to.");
        }
        return null;
    }

    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    [GeneratedRegex(@"\b(powershell|pwsh)(\.exe)?\b", Options)] private static partial Regex PowerShell();
    [GeneratedRegex(@"\s[-/](e|ec|en|enc\w*)\s+['""]?[A-Za-z0-9+/=]{24,}", Options)] private static partial Regex Encoded();
    [GeneratedRegex(@"downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient|start-bitstransfer", Options)] private static partial Regex Download();
    [GeneratedRegex(@"\biex\b|invoke-expression|start-process|\[scriptblock\]", Options)] private static partial Regex Execute();
    [GeneratedRegex(@"\bmsbuild(\.exe)?""?\s.*\.(\w*proj|xml|targets|sln)\b", Options)] private static partial Regex MsBuildProject();
    [GeneratedRegex(@"\bnode(\.exe)?\b", Options)] private static partial Regex Node();
    [GeneratedRegex(@"\bmshta(\.exe)?\b", Options)] private static partial Regex Mshta();
    [GeneratedRegex(@"https?:|javascript:|vbscript:", Options)] private static partial Regex MshtaRemote();
    [GeneratedRegex(@"\bregsvr32(\.exe)?\b.*(scrobj|https?:)|\brundll32(\.exe)?\b.*(javascript:|vbscript:|https?:)", Options)] private static partial Regex ScriptletLoader();
    [GeneratedRegex(@"\bcertutil(\.exe)?\b.*[-/](urlcache|decode)|\bbitsadmin(\.exe)?\b.*/(transfer|addfile)", Options)] private static partial Regex Fetcher();
    [GeneratedRegex(@"\bmsiexec(\.exe)?\b.*[-/](i|a|package|update|p)\s*[""']?https?:", Options)] private static partial Regex RemoteInstaller();
    [GeneratedRegex(@"([A-Z]:\\[^""<>|]*?\.(?:cmd|bat|vbs|vbe|js|jse|wsf|ps1|hta))(?=""|'|\s|$)", Options)] private static partial Regex Script();
}
