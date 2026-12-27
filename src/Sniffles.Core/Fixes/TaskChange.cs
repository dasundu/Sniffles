using System.Runtime.InteropServices;

namespace Sniffles.Core.Fixes;

/// <summary>Turns a scheduled task off. The task stays in Windows, so undo only has to turn it on again.</summary>
public sealed record TaskChange(string Path) : Change
{
    public override string Label => "Turn off task";
    public override string Explanation => $"The scheduled task \"{Path}\" will stop running. It isn't deleted.";
    // Your own tasks don't need it, others do. Windows decides, and the refusal is explained then.
    public override bool NeedsAdministrator => false;

    public override bool IsSettled() => !IsEnabled();

    public override void Check()
    {
        if (!IsEnabled()) throw new FixException("This task is already turned off. Scan again first.");
    }

    public override void Apply(string storage) => Set(false);
    public override void Undo(string storage)
    {
        if (!IsEnabled()) Set(true);
    }

    public bool IsEnabled() => With(task => (bool)task.Enabled);

    private void Set(bool enabled) => With(task => { task.Enabled = enabled; return true; });

    private T With<T>(Func<dynamic, T> use)
    {
        dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true)!)!;
        try
        {
            service.Connect();
            return use(service.GetFolder("\\").GetTask(Path));
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new FixException("This task no longer exists.", e);
        }
        finally { Marshal.FinalReleaseComObject(service); }
    }
}
