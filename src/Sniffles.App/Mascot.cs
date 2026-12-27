using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace Sniffles.App;

public enum Mood { Idle, Scanning, Happy, Suspicious, Sick }

/// <summary>
/// Sniffles itself: a small PC whose face shows how the scan went. Everything is drawn on a 100 x 100 grid, so
/// the window and the app icon (tools/IconMaker) use the same drawing.
/// </summary>
public sealed class Mascot : FrameworkElement
{
    public static readonly DependencyProperty MoodProperty = DependencyProperty.Register(nameof(Mood), typeof(Mood), typeof(Mascot),
        new FrameworkPropertyMetadata(Mood.Idle, FrameworkPropertyMetadataOptions.AffectsRender, (d, _) => ((Mascot)d).OnMood()));

    /// <summary>Where the eyes look, from -1 (left) to 1 (right).</summary>
    private static readonly DependencyProperty GazeProperty = DependencyProperty.Register("Gaze", typeof(double), typeof(Mascot),
        new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));

    /// <summary>How far the eyes are open, from 0 to 1.</summary>
    private static readonly DependencyProperty EyesProperty = DependencyProperty.Register("Eyes", typeof(double), typeof(Mascot),
        new FrameworkPropertyMetadata(1.0, FrameworkPropertyMetadataOptions.AffectsRender));

    private static readonly Brush Screen = Fade(0x1B, 0x2C, 0x3D, 0x0E, 0x18, 0x23), Shine = Fade(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x1C, 0x00), Face = Solid(0xEC, 0xF7, 0xF4), Nose = Solid(0xFF, 0x8A, 0x8A),
        Glass = Solid(0xF4, 0xF7, 0xFA), Mercury = Solid(0xE5, 0x39, 0x46);

    public Mood Mood { get => (Mood)GetValue(MoodProperty); set => SetValue(MoodProperty, value); }

    private readonly DispatcherTimer _blink = new() { Interval = TimeSpan.FromSeconds(4.5) };

    public Mascot()
    {
        RenderTransformOrigin = new Point(0.5, 0.9);
        // A timer and not an endless animation: that would keep the graphics card awake for a blink.
        _blink.Tick += (_, _) =>
        {
            if (IsVisible) BeginAnimation(EyesProperty, new DoubleAnimation(1, 0.08, TimeSpan.FromMilliseconds(80)) { AutoReverse = true });
        };
        Loaded += (_, _) => Animate();
        Unloaded += (_, _) => _blink.Stop();
    }

    private void OnMood()
    {
        Animate();
        if (!IsLoaded || !SystemParameters.ClientAreaAnimation) return;
        var scale = new ScaleTransform();
        RenderTransform = scale;
        var pop = new DoubleAnimation(0.9, 1, TimeSpan.FromMilliseconds(420)) { EasingFunction = new BackEase { Amplitude = 0.5, EasingMode = EasingMode.EaseOut } };
        scale.BeginAnimation(ScaleTransform.ScaleXProperty, pop);
        scale.BeginAnimation(ScaleTransform.ScaleYProperty, pop);
    }

    private void Animate()
    {
        _blink.IsEnabled = Mood == Mood.Idle && IsLoaded && SystemParameters.ClientAreaAnimation;
        if (Mood != Mood.Scanning || !IsLoaded || !SystemParameters.ClientAreaAnimation)
        {
            BeginAnimation(GazeProperty, null);
            return;
        }
        var look = new DoubleAnimation(-1, 1, TimeSpan.FromSeconds(0.9))
        {
            AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut },
        };
        Timeline.SetDesiredFrameRate(look, 30);
        BeginAnimation(GazeProperty, look);
    }

    protected override void OnRender(DrawingContext dc)
    {
        var scale = Math.Min(ActualWidth, ActualHeight) / 100;
        if (scale <= 0) return;
        dc.PushTransform(new ScaleTransform(scale, scale));
        Draw(dc, Mood, (double)GetValue(GazeProperty), thermometer: Mood == Mood.Sick, eyes: (double)GetValue(EyesProperty));
        dc.Pop();
    }

    // Decoration: the headline next to it already says the same in words.
    protected override AutomationPeer? OnCreateAutomationPeer() => null;

    public static Color ColorOf(Mood mood) => mood switch
    {
        Mood.Happy => Color.FromRgb(0x2E, 0x9E, 0x5B),
        Mood.Suspicious => Color.FromRgb(0xE0, 0x93, 0x1F),
        Mood.Sick => Color.FromRgb(0xDA, 0x3B, 0x3B),
        _ => Color.FromRgb(0x12, 0x9C, 0x96),
    };

    /// <param name="bold">Fewer, thicker shapes for icons too small to show the normal face.</param>
    public static void Draw(DrawingContext dc, Mood mood, double gaze, bool thermometer, bool bold = false, double eyes = 1)
    {
        var color = ColorOf(mood);
        byte Lift(byte c) => (byte)(c + (255 - c) * 0.24);
        byte Drop(byte c) => (byte)(c * 0.86);
        var body = Fade(Lift(color.R), Lift(color.G), Lift(color.B), Drop(color.R), Drop(color.G), Drop(color.B));
        if (bold)
        {
            dc.DrawRoundedRectangle(body, null, new Rect(2, 6, 96, 76), 16, 16);
            dc.DrawRoundedRectangle(Screen, null, new Rect(14, 18, 72, 52), 7, 7);
            dc.DrawRoundedRectangle(body, null, new Rect(28, 86, 44, 10), 4, 4);
            dc.DrawEllipse(Face, null, new Point(35, 38), 8, 9);
            dc.DrawEllipse(Face, null, new Point(65, 38), 8, 9);
            dc.DrawEllipse(Mercury, null, new Point(50, 56), 9, 8);
            return;
        }

        dc.DrawRectangle(body, null, new Rect(42, 78, 16, 12));
        dc.DrawRoundedRectangle(body, null, new Rect(28, 88, 44, 7), 3.5, 3.5);
        dc.DrawRoundedRectangle(body, null, new Rect(6, 8, 88, 73), 13, 13);
        dc.DrawRoundedRectangle(Screen, null, new Rect(14, 16, 72, 57), 7, 7);
        dc.PushClip(new RectangleGeometry(new Rect(14, 16, 72, 57), 7, 7));
        dc.DrawGeometry(Shine, null, Geometry.Parse("M 14,16 L 62,16 L 34,73 L 14,73 Z"));
        dc.Pop();

        var line = Line(Face, 4);
        switch (mood)
        {
            case Mood.Happy:
                dc.DrawGeometry(null, line, Geometry.Parse("M 28,43 Q 35,33 42,43"));
                dc.DrawGeometry(null, line, Geometry.Parse("M 58,43 Q 65,33 72,43"));
                dc.DrawGeometry(Face, line, Geometry.Parse("M 38,56 Q 50,70 62,56 Z"));
                break;
            case Mood.Suspicious:
                dc.DrawEllipse(Face, null, new Point(35, 42), 5.5, 5.5);
                dc.DrawGeometry(null, line, Geometry.Parse("M 27,30 Q 35,24 43,29"));
                dc.DrawGeometry(Face, null, Geometry.Parse("M 59.5,42 A 5.5,5.5 0 0 0 70.5,42 Z"));
                dc.DrawGeometry(null, line, Geometry.Parse("M 57,40 L 73,40"));
                dc.DrawGeometry(null, line, Geometry.Parse("M 42,62 L 59,58"));
                break;
            case Mood.Sick:
                dc.DrawGeometry(null, line, Geometry.Parse("M 30,34 L 40,44 M 40,34 L 30,44"));
                dc.DrawGeometry(null, line, Geometry.Parse("M 60,34 L 70,44 M 70,34 L 60,44"));
                dc.DrawGeometry(null, line, Geometry.Parse("M 36,62 Q 40,56 44,61 T 52,61 T 60,61"));
                break;
            default:
                dc.DrawEllipse(Face, null, new Point(35 + gaze * 5, 39), 6, 7 * eyes);
                dc.DrawEllipse(Face, null, new Point(65 + gaze * 5, 39), 6, 7 * eyes);
                if (mood == Mood.Scanning) dc.DrawEllipse(null, Line(Face, 3.5), new Point(50 + gaze * 2, 62), 4, 4);
                else dc.DrawGeometry(null, line, Geometry.Parse("M 40,58 Q 50,67 60,58"));
                break;
        }
        // The nose of someone who has been sneezing all morning.
        dc.DrawEllipse(Nose, null, new Point(50 + gaze * 3, 50), 4, 3.4);

        if (!thermometer) return;
        dc.PushTransform(new RotateTransform(32, 58, 60));
        dc.DrawRoundedRectangle(Glass, Line(Solid(0x13, 0x20, 0x2E), 2), new Rect(53, 55.5, 41, 9), 4.5, 4.5);
        dc.DrawRoundedRectangle(Mercury, null, new Rect(58, 58.5, 23, 3), 1.5, 1.5);
        dc.DrawEllipse(Mercury, null, new Point(88, 60), 4, 4);
        dc.Pop();
    }

    private static Pen Line(Brush brush, double width) =>
        new(brush, width) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round };

    private static LinearGradientBrush Fade(byte r1, byte g1, byte b1, byte r2, byte g2, byte b2, byte a1 = 255, byte a2 = 255)
    {
        var brush = new LinearGradientBrush(Color.FromArgb(a1, r1, g1, b1), Color.FromArgb(a2, r2, g2, b2), 90);
        brush.Freeze();
        return brush;
    }

    private static SolidColorBrush Solid(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}
