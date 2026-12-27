using System.Collections;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

public sealed class StartupCheck : ICheck
{
    public string Name => "Startup programs";
    public string Description => "Who shows up uninvited when you sign in?";
    public bool LooksAtUser => true;

    public void Run(CheckContext context)
    {
        foreach (var (kind, name, command, fix) in Entries(context))
        {
            context.Count();
            context.Add(AutoStart.Evaluate(kind == "Startup folder" ? kind : "Startup entry", name, command, context.Signatures)?.WithFix(fix()));
        }
    }

    internal static IEnumerable<(string Kind, string Name, string Command, Func<Change?> Fix)> Entries(CheckContext context)
    {
        foreach (var (hive, view, _) in RegistryReader.Places)
            foreach (var (run, kind) in new[] { ("Run", "Startup entry"), ("RunOnce", "Run once") })
            {
                var path = $@"SOFTWARE\Microsoft\Windows\CurrentVersion\{run}";
                using var key = RegistryReader.Open(context, hive, view, path);
                foreach (var value in key?.GetValueNames() ?? [])
                    if (key!.Text(value) is { Length: > 0 } command)
                        yield return (kind, value, command, () => RegistryValueChange.For(hive, view, path, key!, value));
            }

        foreach (var folder in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
        {
            var path = Environment.GetFolderPath(folder);
            if (!Directory.Exists(path)) continue;
            foreach (var file in Directory.EnumerateFiles(path).Where(f => Path.GetFileName(f) != "desktop.ini"))
                yield return ("Startup folder", Path.GetFileName(file),
                    file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? ShortcutTarget(file) : $"\"{file}\"", () => QuarantineChange.For(file, false));
        }
    }

    private static string ShortcutTarget(string file)
    {
        var shortcut = Shortcut.Read(file);
        return $"\"{shortcut.Target}\" {shortcut.Arguments}";
    }
}

public sealed class ScheduledTaskCheck : ICheck
{
    public string Name => "Scheduled tasks";
    public string Description => "What does Windows do when you're not looking?";

    public void Run(CheckContext context)
    {
        var tasks = new HashSet<string>();
        foreach (var (path, command) in Entries(context))
        {
            if (tasks.Add(path)) context.Count();
            context.Add(AutoStart.Evaluate("Scheduled task", path, command, context.Signatures)?.WithFix(new TaskChange(path)));
        }
        if (!Scanner.IsAdministrator) context.Limit("Some tasks only show themselves to an administrator.");
    }

    /// <summary>Every program that an enabled task starts.</summary>
    internal static List<(string Path, string Command)> Entries(CheckContext context)
    {
        var found = new List<(string, string)>();
        dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true)!)!;
        service.Connect();
        Walk(context, service.GetFolder("\\"), found);
        return found;
    }

    private static void Walk(CheckContext context, dynamic folder, List<(string, string)> found)
    {
        foreach (dynamic task in (IEnumerable)folder.GetTasks(1)) // 1: include hidden tasks
        {
            string path = task.Path;
            try
            {
                if (!(bool)task.Enabled) continue;
                dynamic definition = task.Definition;
                foreach (dynamic action in (IEnumerable)definition.Actions)
                {
                    if ((int)action.Type != 0) continue; // 0: starts a program
                    string program = Environment.ExpandEnvironmentVariables((string?)action.Path ?? "").Trim('"');
                    found.Add((path, $"\"{program}\" {(string?)action.Arguments}".Trim()));
                }
            }
            catch (COMException) { context.Limit($"I couldn't read the task {path}."); }
        }
        foreach (dynamic child in (IEnumerable)folder.GetFolders(0)) Walk(context, child, found);
    }
}

public sealed class ServiceCheck : ICheck
{
    public string Name => "Services";
    public string Description => "The background workers you never see";

    public void Run(CheckContext context)
    {
        using var root = RegistryReader.OpenMachine(context, @"SYSTEM\CurrentControlSet\Services");
        if (root is null) { context.Limit("I couldn't read the list of services."); return; }

        foreach (var name in root.GetSubKeyNames())
        {
            using var key = root.TryOpen(context, name);
            if (key?.GetValue("Type") is not int type || (type & 0x30) == 0) continue; // programs, not drivers
            if (key.GetValue("Start") is 4) continue; // disabled
            var command = key.Text("ImagePath");
            if (command.Length == 0) continue;
            context.Count();
            var finding = AutoStart.Evaluate("Service", name, command, context.Signatures);
            // A working service in Program Files is only mentioned; switching off your database helps nobody.
            var worthTurningOff = finding?.Severity >= Severity.Review || CommandLine.Parse(command).Executable is null;
            context.Add(worthTurningOff ? finding?.WithFix(ServiceChange.For(name, key.GetValue("Start"))) : finding);

            // svchost is always genuine; the library it loads is what matters.
            using var parameters = key.TryOpen(context, "Parameters");
            var library = Environment.ExpandEnvironmentVariables(parameters?.Text("ServiceDll") ?? "");
            if (library.Length == 0 || !File.Exists(library)) continue;
            var loaded = AutoStart.EvaluateFile($"Service library: {name}", library, library, context.Signatures);
            context.Add(loaded?.Severity >= Severity.Review ? loaded.WithFix(ServiceChange.For(name, key.GetValue("Start"))) : loaded);
        }
    }
}

public sealed class LogonHijackCheck : ICheck
{
    public string Name => "Sign-in and program hijacks";
    public string Description => "Is anything pretending to be something else?";

    private const string NT = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    public void Run(CheckContext context)
    {
        using (var winlogon = RegistryReader.OpenMachine(context, $@"{NT}\Winlogon"))
        {
            context.Count();
            var shell = winlogon?.Text("Shell") ?? "";
            var userinit = winlogon?.Text("Userinit") ?? "";
            // A missing value is normal: then Windows uses its own.
            if (shell.Length > 0 && !IsDefaultShell(shell))
                context.Add(new Finding(Severity.Danger, "Something replaced the Windows desktop",
                    "Windows should start explorer.exe here. Whatever this is, it runs every time you sign in instead.", $@"HKLM\{NT}\Winlogon", $"Shell = {shell}")
                    .WithFix(HijackChange.For(RegistryHive.LocalMachine, RegistryView.Registry64, $@"{NT}\Winlogon", winlogon, "Shell", "explorer.exe",
                        "Windows will start its own desktop again when you sign in, and nothing else.")));
            if (userinit.Length > 0 && !IsDefaultUserinit(userinit))
                context.Add(new Finding(Severity.Danger, "An extra program runs at sign-in",
                    "Windows should start only userinit.exe here. Something has tagged along.", $@"HKLM\{NT}\Winlogon", $"Userinit = {userinit}")
                    .WithFix(HijackChange.For(RegistryHive.LocalMachine, RegistryView.Registry64, $@"{NT}\Winlogon", winlogon, "Userinit", $@"{Environment.SystemDirectory}\userinit.exe,",
                        "Windows will start only its own program at sign-in, and not the one that tagged along.")));
        }

        using (var user = RegistryReader.Open(context, RegistryHive.CurrentUser, RegistryView.Registry64, $@"{NT}\Winlogon"))
        {
            context.Count();
            if (user?.Text("Shell") is { Length: > 0 } shell && !IsDefaultShell(shell))
                context.Add(new Finding(Severity.Danger, "Something replaced your desktop",
                    "This setting is normally empty. Whatever is in it runs every time you sign in.", $@"HKCU\{NT}\Winlogon", $"Shell = {shell}")
                    .WithFix(HijackChange.For(RegistryHive.CurrentUser, RegistryView.Registry64, $@"{NT}\Winlogon", user, "Shell", null,
                        "You get the normal Windows desktop again when you sign in, and nothing else.")));
        }

        foreach (var (hive, view, label) in RegistryReader.Places.Where(p => p.Hive == RegistryHive.LocalMachine))
        {
            using (var windows = RegistryReader.Open(context, hive, view, $@"{NT}\Windows"))
            {
                context.Count();
                if (windows?.Text("AppInit_DLLs").Trim() is { Length: > 0 } dlls && windows.GetValue("LoadAppInit_DLLs") is 1)
                    context.Add(new Finding(Severity.Review, "A library is loaded into every program",
                        "It's an old Windows feature that modern software hardly ever uses.", $@"{label}\{NT}\Windows", dlls)
                        .WithFix(HijackChange.For(hive, view, $@"{NT}\Windows", windows, "AppInit_DLLs", "", "Windows will stop loading this library into every program.")));
            }

            using var options = RegistryReader.Open(context, hive, view, $@"{NT}\Image File Execution Options");
            foreach (var program in options?.GetSubKeyNames() ?? [])
            {
                context.Count();
                using var key = options!.TryOpen(context, program);
                if (key?.Text("Debugger") is { Length: > 0 } debugger)
                    context.Add(new Finding(IsDebugger(program, debugger, context.Signatures) ? Severity.Review : Severity.Danger, $"{program} is redirected to another program",
                        "You open one thing and Windows starts another. Developers do this on purpose. Malware does it to take over programs or block them.",
                        $@"{label}\...\Image File Execution Options\{program}", debugger)
                        .WithFix(HijackChange.For(hive, view, $@"{NT}\Image File Execution Options\{program}", key, "Debugger", null, $"When you open {program}, you'll get {program} again.")));
            }

            using var exits = RegistryReader.Open(context, hive, view, $@"{NT}\SilentProcessExit");
            foreach (var program in exits?.GetSubKeyNames() ?? [])
            {
                context.Count();
                using var key = exits!.TryOpen(context, program);
                if (key?.Text("MonitorProcess") is { Length: > 0 } monitor)
                    context.Add(new Finding(Severity.Review, $"Closing {program} starts another program",
                        "It's a debugging feature that very few programs use.", $@"{label}\...\SilentProcessExit\{program}", monitor)
                        .WithFix(HijackChange.For(hive, view, $@"{NT}\SilentProcessExit\{program}", key, "MonitorProcess", null, $"Closing {program} will no longer start anything.")));
            }
        }
    }

    // Anyone can start these from the locked screen, so replacing one opens the PC without a password.
    private static readonly HashSet<string> OnLockedScreen = new(StringComparer.OrdinalIgnoreCase)
        { "sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe", "atbroker.exe" };

    /// <summary>
    /// Some good tools do this too, such as Process Explorer when it replaces Task Manager. A signed program from its
    /// own folder is probably one of those. A tool of Windows itself isn't: that is the usual way to block a program.
    /// </summary>
    public static bool IsDebugger(string program, string command, SignatureVerifier signatures) =>
        !OnLockedScreen.Contains(program) && CommandRules.Check(command) is null
        && CommandLine.Parse(command).Executable is { } exe && !PathRules.IsWindows(exe) && !PathRules.IsTemp(exe) && !PathRules.IsDisguised(exe)
        && signatures.Verify(exe).State == SignatureState.Valid;

    public static bool IsDefaultShell(string value) => value.Trim().Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);

    public static bool IsDefaultUserinit(string value)
    {
        var parts = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length == 1 && (parts[0].Equals("userinit.exe", StringComparison.OrdinalIgnoreCase)
            || parts[0].EndsWith(@":\Windows\system32\userinit.exe", StringComparison.OrdinalIgnoreCase));
    }
}
