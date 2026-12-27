using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;
using Sniffles.Core.Checks;

namespace Sniffles.Core;

/// <summary>Runs every check. Nothing here, or in any check, may change the PC; only <see cref="Fixes.Vault"/> does that.</summary>
public sealed class Scanner
{
    public static IReadOnlyList<ICheck> AllChecks { get; } =
    [
        new ProtectionCheck(),
        new StartupCheck(),
        new ScheduledTaskCheck(),
        new ServiceCheck(),
        new ProcessCheck(),
        new PastedCommandCheck(),
        new PayloadFolderCheck(),
        new InstallerCheck(),
        new InstalledProgramCheck(),
        new LogonHijackCheck(),
        new WmiCheck(),
        new SecondOpinionCheck(),
        new BrowserCheck(),
        new DiscordCheck(),
        new HostsCheck(),
        new NetworkSettingsCheck(),
        new BrowserPolicyCheck(),
        new TempFilesCheck(),
    ];

    public static bool IsAdministrator
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public Task<IReadOnlyList<CheckResult>> RunAsync(
        IProgress<(ICheck Check, CheckResult? Result)>? progress = null, CancellationToken cancellation = default) =>
        Task.Run<IReadOnlyList<CheckResult>>(() =>
        {
            var signatures = new SignatureVerifier();
            var results = new CheckResult[AllChecks.Count];
            // Most of the time goes on reading files, so a few checks at once is much faster without tying up the PC.
            // The long ones go first: started last, they would keep the user waiting alone.
            var order = Enumerable.Range(0, AllChecks.Count).OrderByDescending(i => AllChecks[i] is SecondOpinionCheck or PayloadFolderCheck);
            Parallel.ForEach(Partitioner.Create(order, EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = cancellation }, i =>
            {
                progress?.Report((AllChecks[i], null));
                results[i] = RunOne(AllChecks[i], signatures, cancellation);
                progress?.Report((AllChecks[i], results[i]));
            });
            return results;
        }, cancellation);

    public static CheckResult RunOne(ICheck check, SignatureVerifier signatures, CancellationToken cancellation, bool? someoneElse = null)
    {
        var context = new CheckContext(signatures, cancellation);
        var watch = Stopwatch.StartNew();
        try
        {
            check.Run(context);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // One broken check must not stop the scan, and must not look like a pass.
            context.Limit($"I had to stop this one early: {e.Message}");
        }
        if (check.LooksAtUser && (someoneElse ?? Accounts.IsSomeoneElse))
            context.Limit("I'm running as another Windows account than the one you signed in with, so I looked at that one here. Open me the normal way to check yours.");
        return new CheckResult(check.Name, check.Description, context.ItemsChecked,
            context.Findings.OrderByDescending(f => f.Severity).ToList(), context.Limitations.ToList(), watch.Elapsed);
    }
}
