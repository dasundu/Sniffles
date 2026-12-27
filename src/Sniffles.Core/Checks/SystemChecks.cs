using System.Management;
using Microsoft.Win32;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

internal static class Wmi
{
    public static List<ManagementBaseObject> Query(string scope, string query)
    {
        using var searcher = new ManagementObjectSearcher(scope, query);
        using var results = searcher.Get();
        return results.Cast<ManagementBaseObject>().ToList();
    }

    public static string Text(this ManagementBaseObject item, string name) => item[name]?.ToString() ?? "";
}

public sealed class ProtectionCheck : ICheck
{
    public string Name => "Windows protection";
    public string Description => "Is anyone guarding the door?";

    public void Run(CheckContext context)
    {
        context.Count();
        var antivirus = Wmi.Query(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct")
            .Select(p => (Name: p.Text("displayName"), State: Convert.ToUInt32(p["productState"]))).ToList();
        var active = antivirus.Where(p => IsOn(p.State)).ToList();
        if (active.Count == 0)
            context.Add(new Finding(Severity.Danger, "No antivirus is active",
                WhyUnguarded(antivirus.Select(p => p.Name)), "Windows Security",
                string.Join(", ", antivirus.Select(p => $"{p.Name}: off"))) { SettingsPage = "windowsdefender:" });
        foreach (var product in active.Where(p => IsOutdated(p.State)))
            context.Add(new Finding(Severity.Review, $"{product.Name} is out of date",
                "It's working from old wanted posters. Let it update, or it may miss new threats.", "Windows Security") { SettingsPage = "windowsdefender:" });

        context.Count();
        var otherFirewall = Wmi.Query(@"root\SecurityCenter2", "SELECT displayName, productState FROM FirewallProduct")
            .Any(p => IsOn(Convert.ToUInt32(p["productState"])));
        foreach (var (profile, label) in new[] { ("StandardProfile", "private"), ("PublicProfile", "public") })
        {
            using var key = RegistryReader.OpenMachine(context, $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}");
            if (key?.GetValue("EnableFirewall") is 0 && !otherFirewall)
                context.Add(new Finding(Severity.Review, $"The firewall is off for {label} networks",
                    "The firewall keeps other devices from wandering into your PC. Turn it back on.", "Windows Security") { SettingsPage = "windowsdefender:" });
        }

        context.Count();
        using (var system = RegistryReader.OpenMachine(context, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"))
            if (system?.GetValue("EnableLUA") is 0)
                context.Add(new Finding(Severity.Review, "Admin prompts are turned off",
                    "Programs can change Windows without asking you first. That \"Do you want to allow this?\" box is annoying, but it earns its keep.", "User Account Control"));

        context.Count();
        if (ShowEndingsChange.AreHidden())
            context.Add(new Finding(Severity.Info, "Windows hides the endings of file names",
                "So \"movie.mp4.exe\" looks like \"movie.mp4\", and that's exactly how pirate sites sneak programs past people. Showing the endings makes the trick useless.",
                "File Explorer").WithFix(new ShowEndingsChange()));

        context.Count();
        using (var policy = RegistryReader.OpenMachine(context, @"SOFTWARE\Policies\Microsoft\Windows\System"))
        using (var explorer = RegistryReader.OpenMachine(context, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"))
            if (policy?.GetValue("EnableSmartScreen") is 0 || explorer?.Text("SmartScreenEnabled").Equals("Off", StringComparison.OrdinalIgnoreCase) == true)
                context.Add(new Finding(Severity.Review, "SmartScreen is switched off",
                    "SmartScreen is the blue \"Windows protected your PC\" box. It stops you before you run a program nobody knows. Switch it on in Windows Security > App & browser control.",
                    "Windows Security") { SettingsPage = "windowsdefender://appbrowser" });

        context.Count();
        using (var blocklist = RegistryReader.OpenMachine(context, @"SYSTEM\CurrentControlSet\Control\CI\Config"))
        {
            var (possible, running) = MemoryIntegrity();
            context.Add(EvaluateDrivers(blocklist?.GetValue("VulnerableDriverBlocklistEnable") as int?, possible, running));
        }

        context.Count();
        if (WatchGuard.Explain(WatchGuard.Now()) is var (title, text))
            context.Add(new Finding(Severity.Review, title, $"{text} If it wasn't you, open \"Keep watch\" and switch it back on.", "Keep watch"));

        context.Count();
        if (LastUpdate() is { } updated && DateTime.UtcNow - updated > TimeSpan.FromDays(45))
            context.Add(new Finding(Severity.Review, $"Windows was last updated {(int)(DateTime.UtcNow - updated).TotalDays} days ago",
                "Updates close the holes that malware climbs through. Yes, the restart is annoying. Do it anyway.", "Windows Update") { SettingsPage = "ms-settings:windowsupdate" });

        context.Count();
        if (!Scanner.IsAdministrator)
        {
            context.Limit("I need administrator rights to see which folders Microsoft Defender skips.");
            return;
        }
        foreach (var kind in Enum.GetValues<ExceptionKind>())
        {
            foreach (var item in DefenderExceptions.Saved(kind))
                context.Add(EvaluateException(item, kind, active.Any(p => IsDefender(p.Name)), IsGone(item)));
        }
    }

    /// <param name="defenderOn">If not, another antivirus is on guard and the exception does no harm for now.</param>
    public static Finding EvaluateException(string item, ExceptionKind kind, bool defenderOn, bool isGone)
    {
        // Windows leaves its own page empty while another antivirus is in charge, which looks as if there is nothing to remove.
        var hint = defenderOn ? "" : "Another antivirus is on guard, so this does no harm right now. Windows Security doesn't show it either.";
        return (kind == ExceptionKind.Path && PathRules.IsWholeArea(item)
            ? new Finding(defenderOn ? Severity.Danger : Severity.Review, $"Microsoft Defender skips everything in {item}",
                $"That's not a small exception, that's most of the places malware lives. Defender won't look at anything in there. Unless you're very sure, remove it.", "Defender exclusions")
            : new Finding(Severity.Review, $"Microsoft Defender skips: {item}", isGone
                ? $"There is nothing there any more, so the exception is useless to you. But if malware ever moves in, Defender won't look. Nothing breaks if you remove it."
                : $"Malware likes to put itself on this list so nobody looks at it. If you added it yourself, carry on. If not, remove it.", "Defender exclusions"))
            with { Hint = hint, Fixes = [new DefenderExceptionChange(kind, item)] };
    }

    /// <summary>Only when it is certain. A drive that isn't plugged in, a pattern or a bare name says nothing.</summary>
    internal static bool IsGone(string item)
    {
        item = Environment.ExpandEnvironmentVariables(item);
        return item.Length > 3 && char.IsAsciiLetter(item[0]) && item[1..3] == @":\" && item.IndexOfAny(['*', '?', '%']) < 0
            && Directory.Exists(item[..3]) && !Path.Exists(item);
    }

    /// <summary>
    /// Attackers bring along a genuine driver with a known hole, because a driver can switch off an antivirus. Windows
    /// has a list of such drivers and refuses them, unless that was turned off. Memory integrity includes the list.
    /// </summary>
    public static Finding? EvaluateDrivers(int? blocklist, bool integrityPossible, bool integrityRunning) =>
        integrityRunning ? null
        : blocklist == 0 ? new Finding(Severity.Review, "Windows lets known bad drivers in",
            "Some drivers have holes that malware uses to switch off your antivirus. Windows keeps a list of them and blocks them, but that's turned off here. Turn on \"Microsoft vulnerable driver blocklist\" in Windows Security > Device security > Core isolation.",
            "Windows Security") { SettingsPage = "windowsdefender://coreisolation" }
        : integrityPossible ? new Finding(Severity.Info, "Memory integrity is off",
            "It stops malware from sneaking into the core of Windows. Your PC can do it, so it's worth switching on in Windows Security > Device security > Core isolation. Some old drivers don't get along with it, and a few games run a little slower.",
            "Windows Security") { SettingsPage = "windowsdefender://coreisolation" }
        : null;

    private static (bool Possible, bool Running) MemoryIntegrity()
    {
        try
        {
            var guard = Wmi.Query(@"root\Microsoft\Windows\DeviceGuard", "SELECT * FROM Win32_DeviceGuard").FirstOrDefault();
            bool Has(string name, uint value) => guard?[name] is uint[] values && values.Contains(value);
            return (Has("AvailableSecurityProperties", 1), Has("SecurityServicesRunning", 2)); // 1: virtualisation, 2: memory integrity
        }
        catch (ManagementException) { return (false, false); } // not in every edition of Windows
    }

    /// <summary>Whether any antivirus is switched on, and the one to name if not. Null when Windows doesn't say.</summary>
    public static (bool? Guarded, string Name) Guard()
    {
        try
        {
            var all = Wmi.Query(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct")
                .Select(p => (Name: p.Text("displayName"), On: IsOn(Convert.ToUInt32(p["productState"])))).ToList();
            return (all.Count == 0 ? null : all.Any(p => p.On), all.Select(p => p.Name).FirstOrDefault(n => !IsDefender(n)) ?? "Microsoft Defender");
        }
        catch (Exception e) when (e is ManagementException or System.Runtime.InteropServices.COMException) { return (null, ""); }
    }

    /// <summary>The names of the antiviruses that are switched on.</summary>
    public static IReadOnlyList<string> ActiveAntivirus()
    {
        try
        {
            return Wmi.Query(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct")
                .Where(p => IsOn(Convert.ToUInt32(p["productState"]))).Select(p => p.Text("displayName")).Order().ToList();
        }
        catch (ManagementException) { return []; }
    }

    private static DateTime? LastUpdate()
    {
        try
        {
            dynamic updates = Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.AutoUpdate", true)!)!;
            return (DateTime?)updates.Results.LastInstallationSuccessDate;
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or InvalidCastException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException) { return null; } // switched off, or never updated
    }

    private static bool IsDefender(string name) => name.Contains("Defender", StringComparison.OrdinalIgnoreCase);

    public static string WhyUnguarded(IEnumerable<string> installed) =>
        installed.FirstOrDefault(n => !IsDefender(n)) is { } other
            ? $"Nobody is on guard. {other} is installed, but it's switched off. Open it and switch it back on."
            : "Nobody is on guard. Turn on Microsoft Defender in Windows Security: it's free and already on your PC.";

    // Windows packs three states into one number: product type, on/off, definitions age.
    public static bool IsOn(uint state) => ((state >> 12) & 0xF) == 1;
    public static bool IsOutdated(uint state) => ((state >> 4) & 0xF) == 1;
}

public sealed class ProcessCheck : ICheck
{
    public string Name => "Running programs";
    public string Description => "Who's in the house right now?";

    private static readonly HashSet<string> SystemNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe", "explorer.exe",
        "taskhostw.exe", "dwm.exe", "spoolsv.exe", "conhost.exe", "RuntimeBroker.exe", "dllhost.exe", "sihost.exe", "ctfmon.exe",
    };

    public void Run(CheckContext context)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hidden = 0;
        foreach (var process in Wmi.Query(@"root\cimv2", "SELECT Name, ExecutablePath, CommandLine, ProcessId FROM Win32_Process"))
        {
            context.Count();
            var name = process.Text("Name");
            var path = process.Text("ExecutablePath");
            var command = process.Text("CommandLine");
            if (path.Length == 0) { hidden++; continue; }

            if (CommandRules.Check(command) is { } hit && !IsNormalMsBuild(path) && seen.Add(hit.Title + path))
                // Developer tools and installers also use these commands while you work, so running is not proof.
                context.Add(new Finding(Severity.Review, $"Running: {name}", $"{hit.Title}. {hit.Why}", command, path));

            if (!seen.Add(path) || path.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) continue;
            context.Add(IsImpostor(name, path)
                ? new Finding(Severity.Danger, $"{name} is running from the wrong folder",
                    "It uses the name of a Windows program, but the real one lives in the Windows folder. This one is wearing a fake moustache.", path).WithFix(QuarantineChange.For(path, false))
                : AutoStart.EvaluateFile($"Running: {name}", path, path, context.Signatures));
        }
        if (hidden > 0 && !Scanner.IsAdministrator)
            context.Limit($"{hidden} system programs wouldn't talk to me without administrator rights.");
    }

    public static bool IsImpostor(string name, string path) => SystemNames.Contains(name) && !PathRules.IsWindows(path);

    private static bool IsNormalMsBuild(string path) =>
        Path.GetFileName(path).Equals("MSBuild.exe", StringComparison.OrdinalIgnoreCase)
        && (PathRules.IsProgramFiles(path) || PathRules.IsWindows(path));
}

public sealed class WmiCheck : ICheck
{
    public string Name => "Hidden event triggers";
    public string Description => "Sneaky \"when this happens, run that\" rules";

    public void Run(CheckContext context)
    {
        foreach (var consumer in Wmi.Query(@"root\subscription", "SELECT * FROM __EventConsumer"))
        {
            context.Count();
            var kind = consumer.ClassPath.ClassName;
            if (kind is not ("CommandLineEventConsumer" or "ActiveScriptEventConsumer")) continue;
            var command = kind == "CommandLineEventConsumer"
                ? $"{consumer.Text("ExecutablePath")} {consumer.Text("CommandLineTemplate")}".Trim()
                : $"{consumer.Text("ScriptFileName")} {consumer.Text("ScriptText")}".Trim();
            context.Add(new Finding(Severity.Danger, $"Hidden trigger: {consumer.Text("Name")}",
                "It quietly runs a command and never shows up in Task Manager's startup list. Company IT tools sometimes do this. On a home PC it's strange.",
                kind, command).WithFix(WmiTriggerChange.For(consumer)));
        }
        if (!Scanner.IsAdministrator) context.Limit("Some triggers only show themselves to an administrator.");
    }
}

public sealed class BrowserPolicyCheck : ICheck
{
    public string Name => "Forced browser extensions";
    public string Description => "Add-ons you never got to say no to";

    public void Run(CheckContext context)
    {
        foreach (var (browser, path) in new[]
        {
            ("Chrome", @"SOFTWARE\Policies\Google\Chrome"),
            ("Edge", @"SOFTWARE\Policies\Microsoft\Edge"),
            ("Brave", @"SOFTWARE\Policies\BraveSoftware\Brave"),
        })
            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            {
                context.Count();
                using var key = RegistryReader.Open(context, hive, RegistryView.Registry64, $@"{path}\ExtensionInstallForcelist");
                foreach (var name in key?.GetValueNames() ?? [])
                    context.Add(new Finding(Severity.Review, $"{browser} is forced to install an extension",
                        "The browser won't let you remove it. Normal on a work or school PC. On your own PC, not so much.",
                        $@"{path}\ExtensionInstallForcelist", key!.Text(name)));
            }
    }
}
