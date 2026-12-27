using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Sniffles.Core.Fixes;

namespace Sniffles.Core.Checks;

public sealed partial class HostsCheck : ICheck
{
    public string Name => "Website redirects";
    public string Description => "Is anything sending you to the wrong site?";

    public void Run(CheckContext context)
    {
        var path = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
        if (!File.Exists(path)) return;
        var lines = File.ReadAllLines(path);
        foreach (var _ in Entries(lines)) context.Count();
        foreach (var finding in Evaluate(lines, path)) context.Add(finding);
    }

    public static IEnumerable<Finding> Evaluate(IEnumerable<string> lines, string path)
    {
        var entries = Entries(lines).ToList();

        var blocked = entries.Where(e => IsBlackhole(e.Address) && Protective().IsMatch(e.Host)).ToList();
        if (blocked.Count > 0)
            yield return new Finding(Severity.Danger, $"{blocked.Count} security or update sites are blocked",
                "Malware does this so your antivirus and Windows can't call for help.", path, List(blocked)).WithFix(new HostsChange(path, blocked.Select(ToEntry).ToList()));

        foreach (var group in entries.Where(e => !IsBlackhole(e.Address) && !IsPrivate(e.Address)).GroupBy(e => e.Address))
        {
            var hosts = group.ToList();
            yield return new Finding(Severity.Danger, $"{hosts.Count} website names are redirected to {group.Key}",
                "You type the right address and end up in the wrong place. Only fine if you set this up yourself.", path, List(hosts)).WithFix(new HostsChange(path, hosts.Select(ToEntry).ToList()));
        }
    }

    private static HostsEntry ToEntry((IPAddress Address, string Text, string Host) entry) => new(entry.Text, entry.Host);

    private static string List(List<(IPAddress Address, string Text, string Host)> hosts) =>
        string.Join(", ", hosts.Take(5).Select(h => h.Host)) + (hosts.Count > 5 ? $" and {hosts.Count - 5} more" : "");

    private static IEnumerable<(IPAddress Address, string Text, string Host)> Entries(IEnumerable<string> lines)
    {
        foreach (var line in lines)
        {
            var parts = line.Split('#')[0].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !IPAddress.TryParse(parts[0], out var address)) continue;
            foreach (var host in parts.Skip(1)) yield return (address, parts[0], host);
        }
    }

    private static bool IsBlackhole(IPAddress address) =>
        IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);

    internal static bool IsPrivate(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast;
        var b = address.GetAddressBytes();
        return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] is >= 64 and <= 127) || b[0] >= 224;
    }

    [GeneratedRegex(@"(^|\.)(windowsupdate\.com|update\.microsoft\.com|defender\.microsoft\.com|wdcp\.microsoft\.com|malwarebytes\.com|mbamupdates\.com|avast\.com|avg\.com|kaspersky\.com|bitdefender\.com|eset\.com|norton\.com|mcafee\.com|sophos\.com|virustotal\.com)$", RegexOptions.IgnoreCase)]
    private static partial Regex Protective();
}

public sealed class NetworkSettingsCheck : ICheck
{
    public string Name => "Internet settings";
    public string Description => "Who handles your internet traffic?";
    public bool LooksAtUser => true;

    private static readonly HashSet<string> PublicDns =
    [
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
    ];

    public void Run(CheckContext context)
    {
        context.Count();
        using (var key = RegistryReader.Open(context, RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"))
        {
            if (key?.GetValue("ProxyEnable") is 1)
                context.Add(new Finding(Severity.Review, "Your traffic goes through a proxy",
                    "A middleman sees which sites you visit. Normal at some workplaces and with some VPN or developer tools.", "Windows proxy settings", key.Text("ProxyServer")) { SettingsPage = "ms-settings:network-proxy" });
            if (key?.Text("AutoConfigURL") is { Length: > 0 } script)
                context.Add(new Finding(Severity.Review, "A script controls your proxy",
                    "A script decides where your traffic goes. Normal at some workplaces, unusual at home.", "Windows proxy settings", script) { SettingsPage = "ms-settings:network-proxy" });
        }

        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces().Where(a => a.OperationalStatus == OperationalStatus.Up))
            foreach (var server in adapter.GetIPProperties().DnsAddresses)
            {
                context.Count();
                if (!HostsCheck.IsPrivate(server) && !IPAddress.IsLoopback(server) && !PublicDns.Contains(server.ToString()))
                    context.Add(new Finding(Severity.Info, $"{adapter.Name} uses the DNS server {server}",
                        "DNS is the internet's phone book. This one isn't a famous one, so it's probably just your internet provider's.", "Network settings"));
            }
    }
}
