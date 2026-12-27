namespace Sniffles.Core.Checks;

public sealed class PastedCommandCheck : ICheck
{
    public string Name => "Pasted commands";
    public string Description => "Did a website talk you into pasting something nasty?";
    public bool LooksAtUser => true;

    public void Run(CheckContext context)
    {
        foreach (var pasted in PastedCommands.Recent(context))
        {
            context.Count();
            context.Add(PastedCommands.Evaluate(pasted));
        }
    }
}
