using System.Windows;
using System.Windows.Threading;

namespace Sniffles.App;

/// <summary>A small message in the corner. It never takes the keyboard away from what the user is doing.</summary>
public partial class NudgeWindow : Window
{
    private readonly Action _more;

    /// <param name="stay">Serious messages stay until they are answered; others leave by themselves.</param>
    public NudgeWindow(Mood mood, string heading, string body, bool stay, Action more, string moreText = "Tell me more")
    {
        InitializeComponent();
        Palette.Dress(this);
        SetResourceReference(BackgroundProperty, "CardFill");
        Palette.RoundCorners(this);
        _more = more;
        (Face.Mood, Heading.Text, Body.Text, MoreButton.Content) = (mood, heading, body, moreText);
        App.KeepAway(this);
        if (double.IsNaN(Left)) SizeChanged += (_, _) => Place();
        if (stay) return;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(20) };
        timer.Tick += (_, _) => { if (!IsMouseOver) { timer.Stop(); Close(); } };
        timer.Start();
    }

    private void Place()
    {
        var area = SystemParameters.WorkArea;
        var below = Application.Current.Windows.OfType<NudgeWindow>().TakeWhile(w => w != this).Sum(w => w.ActualHeight + 10);
        Left = area.Right - ActualWidth - 16;
        Top = Math.Max(area.Top, area.Bottom - ActualHeight - 16 - below);
    }

    private void OnMore(object sender, RoutedEventArgs e) { _more(); Close(); }
    private void OnOk(object sender, RoutedEventArgs e) => Close();
}
