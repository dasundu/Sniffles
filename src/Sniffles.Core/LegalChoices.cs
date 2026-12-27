using System.Text.RegularExpressions;

namespace Sniffles.Core;

/// <summary>
/// What to use instead of a cracked copy. People don't go to pirate sites for the malware, so "don't" alone
/// doesn't help much. Names only, no links: a link that goes stale could end up at someone we wouldn't recommend.
/// </summary>
public static partial class LegalChoices
{
    private static readonly (Regex Words, string Advice)[] Choices =
    [
        (Words("robux|nitro|v ?bucks"), "Nobody gives these away. Anyone who says they do is after your account."),
        (Words("photoshop|lightroom"), "Photopea works like Photoshop, right in your browser. GIMP and Krita are free too."),
        (Words("illustrator|corel ?draw"), "Inkscape does this kind of drawing for free."),
        (Words("premiere|after effects|vegas|filmora"), "DaVinci Resolve has a free version that people make real films with."),
        (Words("acrobat|pdf"), "Your browser already opens PDFs, and LibreOffice can edit them for free."),
        (Words("office|excel|powerpoint"), "Microsoft 365 is free on the web, and LibreOffice is free on your PC."),
        (Words("windows|kms\\w*"), "Windows keeps working without activation. You mostly miss out on changing the wallpaper and get a reminder now and then."),
        (Words("autocad|solidworks|fusion"), "FreeCAD is free, and Autodesk gives students free access."),
        (Words("fl studio|ableton|cubase|kontakt"), "LMMS is a free music studio, and most paid ones have a free trial."),
        (Words("idm|internet download manager"), "Free Download Manager does the same job for free."),
        (Words("winrar|winzip"), "7-Zip does the same job for free."),
        (Words("avast|avg|kaspersky|malwarebytes|norton|eset|bitdefender|anti ?virus"), "Windows comes with a good antivirus, Microsoft Defender, and it costs nothing."),
        (Words("vpn"), "Proton VPN has an honest free plan."),
        (Words("game|repacks?|fitgirl|dodi|steamunlocked|igg|cheats?|aimbot|wallhack|mod ?menu"), "Epic gives away games all year round, Steam has lots of free ones, and in a sale big games get cheap."),
    ];

    /// <param name="name">Names with their separators already turned into spaces.</param>
    public static string For(string name) =>
        Choices.FirstOrDefault(c => c.Words.IsMatch(name)).Advice
        ?? "Most paid programs have a free trial or a good free alternative. Search for its name plus \"free alternative\".";

    private static Regex Words(string words) => new($@"\b({words})\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
}
