using System.Runtime.CompilerServices;
using Sniffles.Core;

namespace Sniffles.App;

internal static class Program
{
    [STAThread]
    private static int Main(string[] arguments)
    {
        if (arguments is [PackedReader.Argument, _, _, _]) return PackedReader.Serve(arguments);
        PackedReader.Program = Environment.ProcessPath;
        return Start();
    }

    // On its own, so the reader starts without loading everything a window needs.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int Start()
    {
        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}
