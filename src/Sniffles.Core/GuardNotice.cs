namespace Sniffles.Core;

/// <summary>Decides when to say that the antivirus is off. A short pause, for an update or an installer, is nobody's business.</summary>
public sealed class GuardNotice
{
    private int _off;

    /// <param name="guarded">Null when Windows didn't say, which proves nothing either way.</param>
    /// <returns>True the second time in a row that it is off, and then not again until it has been on.</returns>
    public bool Look(bool? guarded)
    {
        if (guarded == true) _off = 0;
        return guarded == false && ++_off == 2;
    }
}
