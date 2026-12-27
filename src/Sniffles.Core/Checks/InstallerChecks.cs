using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

/// <summary>
/// Windows keeps a copy of every installer it ran. Malware that arrives as an installer stays registered as an
/// installed program after its files are deleted, and a "repair" would put it back.
/// </summary>
public sealed partial class InstallerCheck : ICheck
{
    public string Name => "Saved installers";
    public string Description => "Old installers Windows never threw away";

    public void Run(CheckContext context)
    {
        using var users = RegistryReader.OpenMachine(context, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData");
        foreach (var user in users?.GetSubKeyNames() ?? [])
        {
            using var products = users!.TryOpen(context, $@"{user}\Products");
            foreach (var product in products?.GetSubKeyNames() ?? [])
            {
                using var key = products!.TryOpen(context, $@"{product}\InstallProperties");
                var package = key?.Text("LocalPackage") ?? "";
                if (key is null || package.Length == 0 || !File.Exists(package)) continue;
                context.Count();
                var signature = context.Signatures.Verify(package);
                if (signature.State == SignatureState.Valid) continue;
                if (signature.State == SignatureState.Unreadable) { context.Limit("I need administrator rights to read some saved installers."); continue; }

                var name = key.Text("DisplayName");
                var publisher = key.Text("Publisher");
                try
                {
                    var (files, actions) = ReadPackage(package);
                    if (Evaluate(publisher, files, actions) is { } hit)
                        context.Add(new Finding(hit.Severity, $"Installer: {name}", $"{hit.Title}. {hit.Why}", package, $"Says it was made by: {publisher}")
                            .WithFix(hit.Severity == Severity.Danger ? QuarantineChange.For(package, false) : null));
                }
                catch (COMException) { context.Limit($"I couldn't read the saved installer for {name}."); }
            }
        }
    }

    public static bool IsKnownBrand(string publisher) => KnownBrand().IsMatch(publisher);

    /// <summary>Only for installers without a trusted signature.</summary>
    public static RuleHit? Evaluate(string publisher, IReadOnlyList<string> files, IReadOnlyList<string> actions)
    {
        var bundlesMsBuild = files.Any(f => f.Equals("MSBuild.exe", StringComparison.OrdinalIgnoreCase))
            && files.Any(f => ProjectFile().IsMatch(f));
        if (bundlesMsBuild)
            return new(Severity.Danger, "Unsigned installer that carries its own copy of MSBuild and a project file",
                "The PavinLoader malware family installs itself exactly like this. Don't click Repair or Uninstall on it, because that can run its code. Quarantine it here instead.");

        var runsShell = actions.Any(a => Shell().IsMatch(a));
        if (runsShell && KnownBrand().IsMatch(publisher))
            return new(Severity.Danger, "Unsigned installer that uses a well-known company's name and runs a hidden command",
                "Big companies sign their installers. This one isn't signed, so it's probably not from them.");
        if (KnownBrand().IsMatch(publisher))
            return new(Severity.Review, "Unsigned installer that uses a well-known company's name",
                "Big companies usually sign their installers. Really old ones sometimes slipped through.");
        if (runsShell)
            return new(Severity.Review, "Unsigned installer that runs a command during setup",
                "Some small programs do this. Make sure you know this one.");
        return null;
    }

    private static (List<string> Files, List<string> Actions) ReadPackage(string path)
    {
        dynamic installer = Activator.CreateInstance(Type.GetTypeFromProgID("WindowsInstaller.Installer", true)!)!;
        dynamic? database = null;
        try
        {
            database = installer.OpenDatabase(path, 0); // 0: read-only
            // Names are stored as "short|long".
            var files = Column(database, "File", "FileName").ConvertAll((Converter<string, string>)(f => f[(f.IndexOf('|') + 1)..]));
            return (files, Column(database, "CustomAction", "Target"));
        }
        finally
        {
            if (database is not null) Marshal.FinalReleaseComObject(database);
            Marshal.FinalReleaseComObject(installer);
        }
    }

    private static List<string> Column(dynamic database, string table, string column)
    {
        var values = new List<string>();
        if ((int)database.TablePersistent[table] != 1) return values; // 1: the table exists
        dynamic view = database.OpenView($"SELECT `{column}` FROM `{table}`");
        view.Execute();
        for (dynamic? record = view.Fetch(); record is not null; record = view.Fetch()) values.Add((string)record.StringData[1]);
        view.Close();
        return values;
    }

    [GeneratedRegex(@"\.(cs|vb|fs)?proj$", RegexOptions.IgnoreCase)] private static partial Regex ProjectFile();
    [GeneratedRegex(@"\bcmd(\.exe)?\b|powershell|mshta|[wc]script(\.exe)?\b", RegexOptions.IgnoreCase)] private static partial Regex Shell();
    [GeneratedRegex(@"\b(Microsoft|Intel|NVIDIA|AMD|Advanced Micro Devices|Corsair|VIA Technologies|Realtek|Logitech|Razer|ASUS|Dell|HP|Lenovo|Google|Adobe|Apple|Oracle)\b", RegexOptions.IgnoreCase)] private static partial Regex KnownBrand();
}

public sealed partial class InstalledProgramCheck : ICheck
{
    public string Name => "Unwanted programs";
    public string Description => "Freeloaders that came along with something else";

    public void Run(CheckContext context)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, view, label) in RegistryReader.Places)
        {
            using var root = RegistryReader.Open(context, hive, view, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            foreach (var id in root?.GetSubKeyNames() ?? [])
            {
                using var key = root!.TryOpen(context, id);
                var name = key?.Text("DisplayName") ?? "";
                if (name.Length == 0 || !seen.Add(name)) continue;
                context.Count();
                if (IsOftenBundled(name))
                    context.Add(new Finding(Severity.Review, name,
                        "It often sneaks in with other downloads. If you never invited it, show it the door in Settings > Apps.", "Installed apps",
                        key!.Text("Publisher")) { SettingsPage = "ms-settings:appsfeatures" });
            }
        }
    }

    public static bool IsOftenBundled(string name) => Bundled().IsMatch(name);

    [GeneratedRegex(@"^(RAV (Endpoint|Network|VPN|Antivirus)|ReasonLabs|Safer Web|UrbanVPN|Urban VPN|[µu]Torrent|BitTorrent|Web Companion|WebAdvisor by McAfee)", RegexOptions.IgnoreCase)]
    private static partial Regex Bundled();
}
