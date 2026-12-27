using System.Management;

namespace Sniffles.Core.Fixes;

/// <summary>Turns a service off. It stays installed, so undo only has to turn it on again.</summary>
public sealed record ServiceChange(string Name, string StartMode) : Change
{
    public override string Label => "Turn off service";
    public override string Explanation => $"The service \"{Name}\" will stop and won't start again by itself. It isn't deleted.";
    public override bool NeedsAdministrator => true;

    /// <param name="start">The number Windows keeps in the registry. Drivers that load at boot are never offered.</param>
    public static ServiceChange? For(string name, object? start) => start switch
    {
        2 => new ServiceChange(name, "Automatic"),
        3 => new ServiceChange(name, "Manual"),
        _ => null,
    };

    public override bool IsSettled() => IsOff();

    public override void Check()
    {
        if (IsOff()) throw new FixException("This service is already turned off. Scan again first.");
    }

    public override void Apply(string storage)
    {
        Call("ChangeStartMode", "Disabled");
        try { Call("StopService"); }
        catch (FixException) { } // not running, or needed by another program until the next restart
    }

    public override void Undo(string storage)
    {
        if (IsOff()) Call("ChangeStartMode", StartMode);
    }

    public bool IsOff()
    {
        using var service = Open();
        return service["StartMode"] as string == "Disabled";
    }

    private void Call(string method, params object[] arguments)
    {
        using var service = Open();
        switch (Convert.ToUInt32(service.InvokeMethod(method, arguments)))
        {
            case 0: return;
            case 2: throw new UnauthorizedAccessException();
            case var code: throw new FixException($"Windows could not change this service (code {code}).");
        }
    }

    private ManagementObject Open()
    {
        var service = new ManagementObject(@"root\cimv2", $"Win32_Service.Name=\"{Name.Replace(@"\", @"\\").Replace("\"", "\\\"")}\"", null);
        try { service.Get(); return service; }
        catch (ManagementException e) when (e.ErrorCode == ManagementStatus.NotFound)
        {
            service.Dispose();
            throw new FixException("This service no longer exists.", e);
        }
    }
}
