using System.Globalization;
using System.Management;
using Sniffles.Core.Checks;

namespace Sniffles.Core.Fixes;

/// <summary>
/// Removes what a hidden trigger does, and the links that connect it to its event. The event itself stays: on its own
/// it does nothing, and another program may use it too.
/// </summary>
/// <param name="Values">Every setting of the trigger, to make the same one again on undo.</param>
/// <param name="Links">The settings of each link.</param>
public sealed record WmiTriggerChange(string Class, string Name, Dictionary<string, string> Values, List<Dictionary<string, string>> Links) : Change
{
    internal const string Scope = @"root\subscription", LinkClass = "__FilterToConsumerBinding";

    public override string Label => "Remove trigger";
    public override string Explanation => $"The hidden trigger \"{Name}\" will be removed, so Windows stops running its command. Files it used stay on your PC.";
    public override string UndoWarning => "This puts back a hidden trigger I marked as serious. Only do it if you know what it's for.";
    public override bool NeedsAdministrator => true;

    public static WmiTriggerChange For(ManagementBaseObject trigger)
    {
        var name = trigger.Text("Name");
        return new WmiTriggerChange(trigger.ClassPath.ClassName, name, Read(trigger), LinksTo(trigger.ClassPath.ClassName, name).Select(Read).ToList());
    }

    /// <summary>Lists, which are only used for the security number of whoever made it, are filled in by Windows itself.</summary>
    internal static Dictionary<string, string> Read(ManagementBaseObject item) =>
        item.Properties.Cast<PropertyData>().Where(p => p.Value is not null && !p.IsArray)
            .ToDictionary(p => p.Name, p => Convert.ToString(p.Value, CultureInfo.InvariantCulture)!);

    internal static void Fill(ManagementBaseObject item, Dictionary<string, string> values)
    {
        foreach (var (name, value) in values) item[name] = value; // turned into the right type by its own definition
    }

    // Searched here rather than in the question to Windows, so a name with quotes in it can't change the question.
    private ManagementObject? Find() => (ManagementObject?)Wmi.Query(Scope, $"SELECT * FROM {Class}").FirstOrDefault(t => t.Text("Name") == Name);

    private static IEnumerable<ManagementBaseObject> LinksTo(string type, string name) =>
        Wmi.Query(Scope, $"SELECT * FROM {LinkClass}").Where(l => IsLinkTo(l.Text("Consumer"), type, name));

    internal static bool IsLinkTo(string reference, string type, string name)
    {
        var path = reference.StartsWith(@"\\") ? reference[(reference.IndexOf(':') + 1)..] : reference; // with or without the PC and scope in front
        return path.Equals($"{type}.Name=\"{name.Replace(@"\", @"\\").Replace("\"", "\\\"")}\"", StringComparison.OrdinalIgnoreCase);
    }

    private static bool Same(Dictionary<string, string> a, Dictionary<string, string> b) =>
        a.Count == b.Count && a.All(p => b.TryGetValue(p.Key, out var value) && value == p.Value);

    public override bool IsSettled() => Find() is null;

    public override void Check()
    {
        if (Find() is not { } now || !Same(Read(now), Values)) throw new FixException("This trigger has changed since the scan. Scan again first.");
    }

    public override void Apply(string storage)
    {
        foreach (var link in LinksTo(Class, Name).Cast<ManagementObject>()) link.Delete();
        Find()?.Delete();
    }

    public override void Undo(string storage)
    {
        if (Find() is not { } now) Make(Class, Values);
        else if (!Same(Read(now), Values)) throw new FixException($"There is a newer trigger called \"{Name}\", so the old one wasn't put back.");
        var there = LinksTo(Class, Name).Select(l => l.Text("Filter")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var link in Links.Where(l => !there.Contains(l["Filter"]))) Make(LinkClass, link);
    }

    private static void Make(string type, Dictionary<string, string> values)
    {
        using var definition = new ManagementClass(Scope, type, null);
        using var item = definition.CreateInstance();
        Fill(item, values);
        item.Put();
    }
}
