using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace Sniffles.App;

/// <summary>
/// The app's own colours, built around the mascot. Windows' accent colour is left out on purpose: the user may have
/// picked red, and here red means trouble. High contrast themes replace everything.
/// </summary>
internal static class Palette
{
    // Text colours reach at least 4.5:1 on every surface they are used on.
    private static readonly (string Key, uint Light, uint Dark)[] Colors =
    [
        ("Base", 0xE9EFF1, 0x0B131B), ("Sheet", 0xFAFCFC, 0x111B25), ("CardFill", 0xFFFFFF, 0x182430), ("CardHover", 0xF2F6F8, 0x1E2C3A),
        ("Line", 0xDDE5E9, 0x263644), ("Ink", 0x13202C, 0xEEF4F8), ("Muted", 0x52636F, 0xA3B4C1), ("Selected", 0xFFFFFF, 0x1B2A38),
        ("Button", 0xEFF3F5, 0x22313F), ("ButtonHover", 0xE2E9ED, 0x2C3E4E),
        ("Accent", 0x0A736E, 0x3FD0C4), ("AccentHover", 0x08625E, 0x62DED4), ("AccentPress", 0x07524F, 0x33B5AA), ("OnAccent", 0xFFFFFF, 0x04201E),
        ("Good", 0x187443, 0x4CC98A), ("Warn", 0x8F5406, 0xF0B14B), ("Bad", 0xBF2C34, 0xFF8585), ("Info", 0x1D66AE, 0x6DB3F5),
        ("AccentSoft", 0xDDF1EF, 0x133134), ("GoodSoft", 0xE2F4EA, 0x15302A), ("WarnSoft", 0xFBEFD9, 0x33291A), ("BadSoft", 0xFCE8E8, 0x3A2127),
        ("InfoSoft", 0xE4EFFA, 0x182E43), ("MutedSoft", 0xEFF3F5, 0x22313F),
    ];

    private static bool IsDark => Application.Current.ThemeMode == ThemeMode.Dark || Application.Current.ThemeMode != ThemeMode.Light
        && Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0;

    public static void Start(Application app)
    {
        Apply(app);
        SystemEvents.UserPreferenceChanged += (_, e) =>
        {
            if (e.Category is UserPreferenceCategory.General or UserPreferenceCategory.Accessibility or UserPreferenceCategory.Color) app.Dispatcher.BeginInvoke(() => Apply(app));
        };
    }

    private static void Apply(Application app)
    {
        foreach (var (key, light, dark) in Colors)
        {
            var brush = new SolidColorBrush(SystemParameters.HighContrast ? HighContrast(key) : FromHex(IsDark ? dark : light));
            brush.Freeze();
            app.Resources[key] = brush;
        }
        foreach (Window window in app.Windows) PaintTitleBar(window);
    }

    private static Color HighContrast(string key) => key switch
    {
        "Accent" or "AccentHover" or "AccentPress" => SystemColors.HighlightColor,
        "OnAccent" => SystemColors.HighlightTextColor,
        "Line" or "Ink" or "Muted" or "Good" or "Warn" or "Bad" or "Info" => SystemColors.WindowTextColor,
        _ => SystemColors.WindowColor,
    };

    private static Color FromHex(uint rgb) => Color.FromRgb((byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb);

    /// <summary>Makes the title bar part of the window instead of a grey strip on top. Windows 10 ignores this.</summary>
    public static void Dress(Window window)
    {
        window.SetResourceReference(Window.BackgroundProperty, "Base");
        window.SetResourceReference(Window.ForegroundProperty, "Ink");
        window.SourceInitialized += (_, _) => PaintTitleBar(window);
    }

    private static void PaintTitleBar(Window window)
    {
        if (new WindowInteropHelper(window).Handle is var handle && handle == IntPtr.Zero) return;
        var color = ((SolidColorBrush)Application.Current.Resources["Base"]).Color;
        var bgr = SystemParameters.HighContrast ? -1 : color.R | color.G << 8 | color.B << 16; // -1: whatever Windows uses
        _ = DwmSetWindowAttribute(handle, 35, ref bgr, 4);
    }

    public static void RoundCorners(Window window) => window.SourceInitialized += (_, _) =>
    {
        var round = 2;
        _ = DwmSetWindowAttribute(new WindowInteropHelper(window).Handle, 33, ref round, 4);
    };

    [DllImport("dwmapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] private static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
}

/// <summary>Lets a list item name its colour ("Good", "Bad") and still follow a change between light and dark.</summary>
public static class Tone
{
    public static readonly DependencyProperty TextProperty = DependencyProperty.RegisterAttached("Text", typeof(string), typeof(Tone),
        new PropertyMetadata(null, (d, e) => { if (e.NewValue is string tone) ((TextBlock)d).SetResourceReference(TextBlock.ForegroundProperty, tone); }));
    public static readonly DependencyProperty FillProperty = DependencyProperty.RegisterAttached("Fill", typeof(string), typeof(Tone),
        new PropertyMetadata(null, (d, e) => { if (e.NewValue is string tone) ((Border)d).SetResourceReference(Border.BackgroundProperty, tone + "Soft"); }));

    public static string? GetText(DependencyObject d) => (string?)d.GetValue(TextProperty);
    public static void SetText(DependencyObject d, string? value) => d.SetValue(TextProperty, value);
    public static string? GetFill(DependencyObject d) => (string?)d.GetValue(FillProperty);
    public static void SetFill(DependencyObject d, string? value) => d.SetValue(FillProperty, value);
}
