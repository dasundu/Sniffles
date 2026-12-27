using System.Windows;

namespace Sniffles.App;

/// <summary>A line in the list under a question.</summary>
public sealed record AskLine(string Label, string Text);

/// <summary>A question with buttons that say what they do. Closing it or pressing Esc always means no.</summary>
public partial class AskWindow : Window
{
    private AskWindow(Window owner, Mood mood, string heading, string body, string? yes, string no, bool careful, IReadOnlyList<AskLine>? list = null)
    {
        InitializeComponent();
        Palette.Dress(this);
        Owner = owner;
        Face.Mood = mood;
        Heading.Text = heading;
        Body.Text = body;
        YesButton.Content = yes;
        NoButton.Content = no;
        List.ItemsSource = list;
        if (list is not null) ListArea.Visibility = Visibility.Visible;
        if (yes is null) YesButton.Visibility = Visibility.Collapsed;
        // Where a careless Enter would hurt, Enter means no.
        var usual = yes is null || careful ? NoButton : YesButton;
        usual.IsDefault = true;
        usual.SetResourceReference(StyleProperty, "Primary");
        App.KeepAway(this);
        Loaded += (_, _) => usual.Focus();
    }

    public static bool Ask(Window owner, string heading, string body, string yes, string no = "Leave it alone", bool careful = false, IReadOnlyList<AskLine>? list = null) =>
        new AskWindow(owner, careful ? Mood.Suspicious : Mood.Idle, heading, body, yes, no, careful, list).ShowDialog() == true;

    public static void Tell(Window owner, string heading, string body, IReadOnlyList<AskLine>? list = null) =>
        new AskWindow(owner, Mood.Suspicious, heading, body, null, "Got it", false, list).ShowDialog();

    private void OnYes(object sender, RoutedEventArgs e) => DialogResult = true;
}
