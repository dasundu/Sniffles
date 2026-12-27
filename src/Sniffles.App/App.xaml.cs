using System.IO;
using System.Windows;
using Sniffles.Core;

namespace Sniffles.App;

public partial class App : Application
{
    /// <summary>For automatic tests: windows open where nobody sees them and never take the keyboard.</summary>
    private static bool Offscreen { get; set; }

    public static void KeepAway(Window window)
    {
        if (!Offscreen) return;
        (window.WindowStartupLocation, window.Left, window.Top) = (WindowStartupLocation.Manual, -20000, 0);
        window.ShowActivated = window.ShowInTaskbar = false;
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is ["--report", var path])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                var results = await new Scanner().RunAsync();
                await File.WriteAllTextAsync(path, Report.Write(results, DateTime.Now));
                Shutdown(0);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                Shutdown(1);
            }
            return;
        }
        // For checking both looks without changing the whole PC.
        if (e.Args.Contains("--light")) ThemeMode = ThemeMode.Light;
        if (e.Args.Contains("--dark")) ThemeMode = ThemeMode.Dark;
        Offscreen = e.Args.Contains("--offscreen");
        Palette.Start(this);
        string? After(string name) => Array.IndexOf(e.Args, name) is >= 0 and var i && i + 1 < e.Args.Length ? e.Args[i + 1] : null;
#if DEBUG
        Watch.Only = After("--only"); // so a test doesn't meet the Sniffles that guards the real folders
#endif
        if (e.Args.Contains("--watch") || e.Args.Contains("--resume-watch"))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            // The installer always sends --resume-watch; it only means something if the user had switched it on.
            if (e.Args.Contains("--resume-watch") && !Watch.IsOn || !Watch.Run(this, e.Args.Contains("--hurry"))) Shutdown();
            return;
        }
        var window = new MainWindow { ScanOnOpen = e.Args.Contains("--scan"), CleanOnOpen = e.Args.Contains("--clean"), CheckOnOpen = After("--check"), PageOnOpen = After("--page") };
        KeepAway(window);
        window.Show();
    }
}
