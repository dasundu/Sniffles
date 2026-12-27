using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Microsoft.Win32;
using Sniffles.Core;
using Sniffles.Core.Checks;
using Sniffles.Core.Fixes;

namespace Sniffles.App;

public partial class MainWindow : Window
{
    private const string More = "Odds and ends";
    private readonly CheckRow _overview = new(null, "Checkup", "Not done yet", "\uE95E");
    private readonly CheckRow _file = new(null, "Check a file", "Before you open it", "\uE8A5");
    private readonly CheckRow _help = new(null, "I opened something bad", "Don't panic, start here", "\uE897");
    private readonly CheckRow _watch = new(null, "Keep watch", "", "\uE7B3");
    private readonly CheckRow _changes = new(null, "Changes made", "", Look.Undo.Icon, More);
    private readonly CheckRow _known = new(null, "Things you vouched for", "", Look.Known.Icon, More);
    private readonly CheckRow _all = new(null, "What I check", $"{Scanner.AllChecks.Count} places", "\uE9D5", More);
    private readonly List<CheckRow> _checks = [.. Scanner.AllChecks.Select(c => new CheckRow(c, c.Name, "Not checked yet"))];
    private readonly CancellationTokenSource _closing = new();
    private IReadOnlyList<CheckResult> _results = [];
    private IReadOnlyList<FileVerdict> _verdicts = [];
    private (Mood Mood, string Headline, string Subline) _checkup = (Mood.Idle, "How's your PC feeling?", "I'll have a good look around. No touching, I promise. It takes about half a minute.");
    private CheckRow? _openCheck;
    private bool _acting, _scanning, _inspecting;
    private IReadOnlyList<CleanUpOutcome> _cleaned = [];
    private IReadOnlyList<Finding> _cameBack = [];
    private HashSet<string> _waiting = [];
    private readonly HashSet<int> _doneSteps = [];
    private readonly DispatcherTimer _toast = new() { Interval = TimeSpan.FromSeconds(7) };

    /// <summary>What to do as soon as Microsoft Defender is awake. Forgotten when the window closes.</summary>
    private readonly List<(Change Change, string Title, Action Work, string Done)> _forDefender = [];
    private bool _defenderAsleep, _waitingForDefender;

    public bool ScanOnOpen { get; init; }
    /// <summary>Does a checkup and then asks the clean-up question. It never cleans up without that answer.</summary>
    public bool CleanOnOpen { get; init; }
    public string? CheckOnOpen { get; init; }
    public string? PageOnOpen { get; init; }

    /// <summary>The results without what the user has vouched for. Reports still list everything.</summary>
    private IReadOnlyList<CheckResult> Shown =>
        _results.Select(r => r with { Findings = r.Findings.Where(f => !IgnoreList.Current.Hides(f)).ToList() }).ToList();

    public MainWindow()
    {
        InitializeComponent();
        Palette.Dress(this);
        VersionText.Text = $"Version {typeof(MainWindow).Assembly.GetName().Version?.ToString(3)}";
        _toast.Tick += (_, _) => { _toast.Stop(); ToastArea.Visibility = Visibility.Collapsed; };
        var view = new ListCollectionView(new[] { _overview, _file, _help, _watch, _changes, _known, _all });
        view.GroupDescriptions.Add(new PropertyGroupDescription(nameof(CheckRow.Group)));
        PageList.ItemsSource = view;
        CheckList.ItemsSource = _checks;
        PageList.SelectedIndex = 0;
        ShowResults();
        Loaded += async (_, _) =>
        {
            Watch.Wake();
            if (CheckOnOpen is { } path) await CheckFiles([path]);
            else if (PageOnOpen == "startup") { ScanFor("Startup programs"); }
            else if (PageOnOpen == "file") PageList.SelectedItem = _file;
            else if (PageOnOpen == "help") PageList.SelectedItem = _help;
            else if (PageOnOpen == "watch") PageList.SelectedItem = _watch;
            else if (PageOnOpen == "changes") PageList.SelectedItem = _changes;
            else if (CleanOnOpen)
            {
                if (await Scan()) await OnlyOne(CleanEverything);
            }
            else if (ScanOnOpen) OnScan(this, new RoutedEventArgs());
        };
        Closed += (_, _) => _closing.Cancel();
    }

    private void Greet(Mood mood, string headline, string subline)
    {
        _checkup = (mood, headline, subline);
        ShowHero();
    }

    /// <summary>The big face shows the checkup, except on the file page, where it answers for the file.</summary>
    private void ShowHero()
    {
        var onFile = PageList.SelectedItem == _file;
        var (mood, headline, subline) = !onFile ? _checkup
            : _inspecting ? (Mood.Scanning, "Having a sniff", "Looking, not opening.")
            : _verdicts.Count == 0 ? (Mood.Idle, "Not sure about a file?", "Show it to me before you open it. That one second can save you a very bad week.")
            : _verdicts.Max(v => v.Advice) switch
            {
                Advice.Stop => (Mood.Sick, "Don't open this", "If you already did, don't panic. Go to \"I opened something bad\"."),
                Advice.Careful when _verdicts is [{ CallsItself: { } twin }] => (Mood.Suspicious, $"Is this the real {twin.Name}?", "I can't confirm it, so don't open it. Get it from the maker's own website instead."),
                Advice.Careful when _verdicts is [{ Real: { } real }] => (Mood.Suspicious, $"It's the real {real.Name}, but...", "Read this before you open it."),
                Advice.Careful when _verdicts.Any(v => v.IsUnknown) => (Mood.Suspicious, "I don't know this one", "Don't open it, unless you know who made it and got it from their own website."),
                Advice.Careful => (Mood.Suspicious, "Careful with this one", "The reason is below. If you're not sure, leave it closed."),
                _ when _verdicts is [{ Real: { } real }] => (Mood.Happy, $"Good, it's the real {real.Name}", "Nobody tampered with it. You can open it."),
                _ when _verdicts.All(v => v.Real is not null) => (Mood.Happy, "Good, they're all the real thing", "Nobody tampered with them. You can open them."),
                _ => (Mood.Happy, "Nothing wrong that I can see", "That's good news, not a guarantee. If a stranger sent it, stay careful."),
            };
        (Face.Mood, SmallFace.Mood) = (mood, _checkup.Mood);
        var tint = Mascot.ColorOf(mood);
        Glow.Background = new LinearGradientBrush(Color.FromArgb(0x30, tint.R, tint.G, tint.B), Color.FromArgb(0, tint.R, tint.G, tint.B), 90);
        (Headline.Text, Subline.Text) = (headline, subline);
        Progress.Visibility = If(_scanning && !onFile);
        ScanButtons.Visibility = If(!_scanning && !onFile);
        var cleaning = CleanUp.Plan(Shown).Any(s => !IsWaiting(s.Finding));
        CleanButton.Visibility = If(cleaning);
        ScanButton.SetResourceReference(StyleProperty, cleaning ? "Quiet" : "Primary"); // one button stands out, never two
        FileButtons.Visibility = If(onFile && !_inspecting && _verdicts.Count > 0);
        Glow.Visibility = Hero.Visibility = If(onFile || PageList.SelectedItem == _overview);
    }

    private static Visibility If(bool shown) => shown ? Visibility.Visible : Visibility.Collapsed;

    /// <summary>Says what just happened, wherever the user is, and also to screen readers.</summary>
    private void Say(string text)
    {
        Toast.Text = text;
        ToastArea.Visibility = Visibility.Visible;
        (UIElementAutomationPeer.FromElement(Toast) ?? UIElementAutomationPeer.CreatePeerForElement(Toast)).RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        _toast.Stop();
        _toast.Start();
    }

    private void ScanFor(string check)
    {
        OnScan(this, new RoutedEventArgs());
        (PageList.SelectedItem, _openCheck) = (_all, _checks.First(c => c.Name == check));
        ShowDetails();
    }

    private async void OnScan(object sender, RoutedEventArgs e)
    {
        _cleaned = [];
        await Scan();
    }

    /// <summary>False when the window was closed halfway.</summary>
    private async Task<bool> Scan()
    {
        ScanButton.IsEnabled = SaveButton.IsEnabled = false;
        foreach (var row in _checks) row.Reset();
        _overview.Say("Sniffing around", $"0 of {_checks.Count}");
        _results = [];
        _scanning = true;
        Progress.Maximum = Scanner.AllChecks.Count;
        Progress.Value = 0;
        Greet(Mood.Scanning, "Having a poke around", "");
        PageList.SelectedIndex = 0;
        ShowDetails();

        var progress = new Progress<(ICheck Check, CheckResult? Result)>(p =>
        {
            var row = _checks.First(r => r.Check == p.Check);
            if (p.Result is null) { row.Start(); Greet(Mood.Scanning, "Having a poke around", p.Check.Description); return; }
            row.Finish(p.Result with { Findings = p.Result.Findings.Where(f => !IgnoreList.Current.Hides(f)).ToList() });
            Progress.Value++;
            _overview.Say("Sniffing around", $"{Progress.Value} of {_checks.Count}");
        });

        try
        {
            _results = await new Scanner().RunAsync(progress, _closing.Token);
        }
        catch (OperationCanceledException) { return false; } // the window was closed

        _scanning = false;
        AppState.Current.LastCheckup = DateTime.Now;
        SecondLook();
        ShowResults();
        SaveButton.Visibility = Visibility.Visible;
        ScanButton.Content = "Check again";
        ScanButton.IsEnabled = SaveButton.IsEnabled = true;
        return true;
    }

    /// <summary>After a clean-up: is any of it there again?</summary>
    private void SecondLook()
    {
        _cameBack = [];
        if (AppState.Current.CleanedUp is not { } last) return;
        var due = last.IsDue(DateTime.Now, CleanedUp.WindowsStarted);
        if (last.NeedsRestart && !due) return; // what waits for the restart is still there, of course
        _cameBack = CleanUp.CameBack(last.Keys, _results);
        if (due || _cameBack.Count > 0) AppState.Current.CleanedUp = null; // the user hears about it now
        if (due && _cameBack.Count == 0) Say("Nothing I cleaned up has come back. Good riddance.");
    }

    /// <summary>It is still there, but Windows moves it at the next restart.</summary>
    private bool IsWaiting(Finding finding) => _waiting.Contains(CleanUp.Key(finding));

    private async void OnCleanUp(object sender, RoutedEventArgs e) => await OnlyOne(CleanEverything);

    private async Task CleanEverything()
    {
        var steps = CleanUp.Plan(Shown).Where(s => !IsWaiting(s.Finding)).ToList();
        if (steps.Count == 0) return;
        if (steps.Any(s => s.Change.NeedsAdministrator) && !Scanner.IsAdministrator)
        {
            if (AskWindow.Ask(this, "I need the big keys for this",
                "Only an administrator can change some of these. I can restart as administrator and check again. Then I'll show you the list, and nothing happens until you say yes.",
                "Restart as administrator", "Not now")) RestartAsAdministrator("--clean");
            return;
        }
        if (!AskWindow.Ask(this, "Clean all this up?",
            "I'll close these programs, stop them from starting and lock their files away. Unsaved work in them is lost. Nothing is deleted, and you can undo each step under \"Changes made\".",
            "Clean up", list: steps.Select(s => new AskLine($"{s.Change.Label}: {s.Finding.Title}", s.Change is QuarantineChange q ? q.Path : s.Finding.Detail is { Length: > 0 } detail ? detail : s.Finding.Location)).ToList())) return;

        _scanning = true;
        (Progress.Maximum, Progress.Value) = (steps.Count, 0);
        PageList.SelectedIndex = 0;
        Greet(Mood.Scanning, "Cleaning up", "");
        ShowDetails();
        _cleaned = await Task.Run(() => CleanUp.Run(Vault.Current, steps, step => Dispatcher.BeginInvoke(() =>
        {
            Progress.Value++;
            Greet(Mood.Scanning, "Cleaning up", $"{step.Change.Label}: {step.Finding.Title}");
        })));
        var problems = _cleaned.Where(o => o.Problem is not null).ToList();
        var gone = _cleaned.Except(problems).Select(o => CleanUp.Key(o.Step.Finding)).Except(problems.Select(o => CleanUp.Key(o.Step.Finding))).ToList();
        if (gone.Count > 0) AppState.Current.CleanedUp = new CleanedUp(DateTime.Now, _cleaned.Any(o => o.State == ChangeState.Waiting), gone);

        if (!await Scan()) return;
        if (problems.Count > 0)
            AskWindow.Tell(this, problems.Count == 1 ? "One thing didn't work" : $"{problems.Count} things didn't work", "The rest is done. These are still as they were:",
                problems.Select(o => new AskLine($"{o.Step.Change.Label}: {o.Step.Finding.Title}", o.Step.Change is QuarantineChange q ? $"{q.Path}\n{o.Problem}" : o.Problem!)).ToList());
    }

    private void ShowResults()
    {
        _changes.FinishList(Vault.Current.List().Count, "Nothing to undo", "you can undo");
        var watch = WatchGuard.Now();
        _watch.Say(watch switch { WatchState.On => "On duty", WatchState.Off => "Off", _ => "Needs a look" }, watch switch { WatchState.On => "On", WatchState.Off => "Off", _ => "!" });
        _known.FinishList(IgnoreList.Current.Items.Count, "Nobody yet", "on the guest list");
        if (_results.Count > 0)
        {
            var shown = Shown;
            _waiting = shown.SelectMany(r => r.Findings).Where(f => f.Fixes.OfType<QuarantineChange>().Any(q => Vault.Current.IsWaiting(q.Path))).Select(CleanUp.Key).ToHashSet();
            foreach (var result in shown) _checks.First(r => r.Name == result.Name).Finish(result);
            _overview.FinishOverview(shown);
            ShowVerdict(shown);
        }
        ShowDetails();
    }

    private bool _locked;

    private void ShowVerdict(IReadOnlyList<CheckResult> shown)
    {
        var danger = shown.Sum(r => r.Findings.Count(f => f.Severity == Severity.Danger && !IsWaiting(f)));
        var waiting = _waiting.Count;
        var back = _cameBack.Where(f => shown.Any(r => r.Findings.Contains(f))).ToList();
        var review = Report.Count(shown, Severity.Review);
        var locked = !Scanner.IsAdministrator && shown.Any(r => r.Limitations.Count > 0);
        _locked = locked;

        // The serious one is deliberately not funny.
        if (back.Count > 0)
            Greet(Mood.Sick, back.Count == 1 ? "It came back" : $"{back.Count} things came back",
                $"I cleaned this up, and it's there again: {back[0].Title}. So something on this PC keeps putting it back. Go offline and run a full scan with your antivirus. If it still returns after that, ask someone who knows PCs, or reset Windows.");
        else if (danger > 0)
            Greet(Mood.Sick, $"{danger} serious {(danger == 1 ? "problem" : "problems")} found",
                CleanUp.Plan(shown).Count > 0
                    ? "Don't panic. Press \"Clean up\" and I'll show you exactly what I'd do before I touch anything. Or go through the list yourself."
                    : "Don't panic. Start at the top of the list: each card says what I found and what you can do about it.");
        else if (waiting > 0)
            Greet(Mood.Suspicious, "Nearly there. Restart your PC",
                $"{(waiting == 1 ? "One item wouldn't let go" : $"{waiting} items wouldn't let go")}, so Windows moves {(waiting == 1 ? "it" : "them")} while it restarts. Pick Restart, not Shut down. Then open me and check again.");
        else if (_cleaned.Any(o => o.Problem is null))
            Greet(Mood.Happy, "All cleaned up",
                "I looked again straight away and it's gone. One more thing: it may have seen your passwords. \"I opened something bad\" tells you what to change first.");
        else if (review > 0)
            Greet(Mood.Suspicious, $"Nothing scary, but {review} {(review == 1 ? "thing looks" : "things look")} a bit odd",
                "Odd isn't the same as bad. Have a look and tell me which ones you know.");
        else if (shown.Any(r => r.Limitations.Count > 0))
            Greet(Mood.Happy, "Looking good so far", Accounts.IsSomeoneElse
                ? "But I'm running as another Windows account than the one you signed in with. Close me and open me the normal way too, or I'll miss things that are only in yours."
                : "Nothing suspicious in the places I could get into.");
        else
            Greet(Mood.Happy, "Fit as a fiddle", "I found nothing suspicious. Keep your antivirus on though: I look for warning signs, I don't stand guard.");
    }

    private void OnPageSelected(object sender, SelectionChangedEventArgs e)
    {
        _openCheck = null;
        _changes.FinishList(Vault.Current.List().Count, "Nothing to undo", "you can undo"); // Keep watch can add to it
        DetailScroll.ScrollToTop();
        ShowDetails();
        Arrive();
    }

    /// <summary>A short glide that shows the page has changed.</summary>
    private void Arrive()
    {
        if (!IsLoaded || !SystemParameters.ClientAreaAnimation) return;
        var glide = new TranslateTransform();
        PageBody.RenderTransform = glide;
        var ease = new QuinticEase { EasingMode = EasingMode.EaseOut };
        glide.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(14, 0, TimeSpan.FromMilliseconds(260)) { EasingFunction = ease });
        PageBody.BeginAnimation(OpacityProperty, new DoubleAnimation(0.35, 1, TimeSpan.FromMilliseconds(200)) { EasingFunction = ease });
    }

    // Clicking the page you're already on changes no selection, but people expect it to go back to the top of that page.
    private void OnPageClicked(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (_openCheck is not null && ItemsControl.ContainerFromElement(PageList, (DependencyObject)e.OriginalSource) is ListBoxItem) OnBack(sender, e);
    }

    private void OnCheckSelected(object sender, SelectionChangedEventArgs e)
    {
        if (CheckList.SelectedItem is not CheckRow row) return;
        CheckList.SelectedItem = null; // so the same check can be opened again after going back
        (PageList.SelectedItem, _openCheck) = (_all, row);
        DetailScroll.ScrollToTop();
        ShowDetails();
        Arrive();
    }

    private void OnBack(object sender, RoutedEventArgs e)
    {
        _openCheck = null;
        ShowDetails();
    }

    // The list doesn't scroll itself, but would still swallow the wheel.
    private void OnListWheel(object sender, System.Windows.Input.MouseWheelEventArgs e)
    {
        e.Handled = true;
        DetailScroll.ScrollToVerticalOffset(DetailScroll.VerticalOffset - e.Delta);
    }

    private void ShowDetails()
    {
        if (PageList.SelectedItem is not CheckRow selected) return;
        ShowHero();
        var page = _openCheck is { Check: { } check } open ? CheckPage(check, open.Result)
            : selected == _file ? FilePage()
            : selected == _help ? HelpPage()
            : selected == _watch ? WatchPage()
            : selected == _changes ? ChangesPage()
            : selected == _known ? KnownPage()
            : selected == _all ? new Page(_all.Name, "Every place I look. Pick one to see the details.")
            : _scanning ? new Page("", "If anything smells funny, I'll tell you when I'm done.")
            : _results.Count > 0 ? AttentionPage()
            : WelcomePage();

        (DetailTitle.Text, DetailText.Text, EmptyText.Text) = (page.Title, page.Text, page.Empty);
        DetailTitle.FontSize = Hero.Visibility == Visibility.Visible ? 20 : 30;
        DetailTitle.Visibility = If(page.Title.Length > 0);
        DetailText.Visibility = If(page.Text.Length > 0);
        var (cards, rows) = (page.Cards?.ToList() ?? [], page.Rows?.ToList() ?? []);
        if (_defenderAsleep && _forDefender.Count > 0 && !_scanning && (selected == _overview || selected == _all || selected == _changes)) cards.Insert(0, WakeDefenderCard());
        (Cards.ItemsSource, Rows.ItemsSource) = (cards, rows);
        RowArea.Visibility = If(rows.Count > 0);
        EmptyArea.Visibility = If(page.Empty.Length > 0 && cards.Count == 0);
        Promise.Visibility = If(selected == _overview && !_scanning && _results.Count == 0);
        BackButton.Visibility = If(_openCheck is not null);
        CheckArea.Visibility = If(_openCheck is null && (selected == _all || selected == _overview && _scanning));
        DropArea.Visibility = If(selected == _file && !_inspecting && _verdicts.Count == 0);
        LockedBanner.Visibility = If(_locked && !_scanning && (selected == _overview || selected == _all));
    }

    private Task Go(CheckRow page)
    {
        PageList.SelectedItem = page;
        return Task.CompletedTask;
    }

    private Page WelcomePage()
    {
        var rows = new List<object>
        {
            new Choice("\uE8A5", "Check a download before you open it", "Drop a file anywhere on this window and I'll tell you what I think.", () => Go(_file)),
            new Choice("\uE897", "Already opened something bad?", "It happens to the best of us. I'll walk you through it, in the right order.", () => Go(_help)),
        };
        if (AppState.Current.CleanedUp is { } last)
            rows.Insert(0, new Choice("\uE72C", "See if anything came back", last.IsDue(DateTime.Now, CleanedUp.WindowsStarted) || !last.NeedsRestart
                ? "I cleaned something up for you. A second look makes sure it's really gone." : "Restart your PC first, so Windows can move what wouldn't let go. Then press this.",
                () => { OnScan(this, new RoutedEventArgs()); return Task.CompletedTask; }));
        var watch = WatchGuard.Now();
        if (WatchGuard.Explain(watch) is var (title, _)) rows.Insert(0, new Choice("\uE7BA", title, "If that wasn't you, have a look at this first.", () => Go(_watch)));
        else if (watch == WatchState.Off) rows.Add(new Choice("\uE7B3", "Want me to keep watch?", "I'll look at new downloads as they arrive and speak up before you open a bad one.", () => Go(_watch)));
        return new Page("Or pick what you need", "", Rows: rows);
    }

    private async void OnChoice(object sender, RoutedEventArgs e) => await ((Choice)((FrameworkElement)sender).DataContext).Run();

    private Page FilePage()
    {
        DropText.Text = Scanner.IsAdministrator ? "Pick something for me to look at" : "Drop a file or folder here"; // Windows blocks dropping onto administrator windows
        return new Page("", "", _verdicts.Select(ToCard),
            _verdicts.Count == 0 && !_inspecting ? [LookUpChoice()]
            : _verdicts.Select(v => v.Instead).OfType<string>().Distinct().Select(choice => new Fact("\uE82F", "Good", "There's a free, legal way", choice)));
    }

    private Choice LookUpChoice()
    {
        var on = !AppState.Current.StayOffline;
        return new Choice("\uE774", on ? "I check if a program is the real one" : "Want me to check if a program is the real one?",
            "For that I use Microsoft's list of known programs. Only a program's name goes out, never your file. " + (on ? "Click here if you'd rather keep me offline." : "Click here to switch it on."),
            () => Run(() => AppState.Current.StayOffline = on, on ? "Fine, I stay offline. I'll have to say \"I don't know\" more often." : "Good. Now I can tell you more often if a program is real."));
    }

    private async Task AskOthers(FileVerdict verdict)
    {
        if (!AskWindow.Ask(this, "See what other antivirus programs say?",
            "I'll open VirusTotal in your browser. It's a free website that knows what about 70 antivirus programs say about a file. Only the file's fingerprint goes there, not the file itself.\n\n"
            + "Nobody has anything against it: a good sign.\nOne or two do: often a mistake, but be careful.\nMore than that: don't open it.\nIt isn't found: nobody has looked at it yet, so don't open it.",
            "Open VirusTotal", "Not now")) return;
        try { await Open($"https://www.virustotal.com/gui/file/{(await RealOrNot.Fingerprint(verdict.Path)).ToLowerInvariant()}"); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { AskWindow.Tell(this, "I couldn't read that file", error.Message); }
    }

    private Card ToCard(FileVerdict verdict)
    {
        var (icon, color) = Look.For(verdict.Advice switch { Advice.Stop => CheckStatus.Danger, Advice.Careful => CheckStatus.Review, _ => CheckStatus.Clean });
        var name = Path.GetFileName(verdict.Path);
        var actions = new List<CardAction>();
        if (verdict.Advice == Advice.Stop)
        {
            if (QuarantineChange.For(verdict.Path, Directory.Exists(verdict.Path)) is { } fix)
                actions.Add(new(fix.Label, $"{fix.Label}: {name}", () => Quarantine(verdict, fix), Primary: true));
            actions.Add(new("I already opened it", $"I already opened {name}", () => Go(_help)));
        }
        // A browser started from here would get administrator rights too.
        if (verdict.Advice == Advice.Careful && verdict.Real is null && File.Exists(verdict.Path) && !Scanner.IsAdministrator)
        {
            if (verdict.CallsItself is { Site.Length: > 0 } twin)
                actions.Add(new($"Go to {new Uri(twin.Site).Host}", $"Go to the website of {twin.Name}", () => Open(twin.Site), Primary: true));
            actions.Add(new("Ask 70 antivirus programs", $"Ask 70 antivirus programs about {name}", () => AskOthers(verdict)));
        }
        if (LocalFile.IsLocal(verdict.Path)) actions.Add(new("Show in folder", $"Show in folder: {name}", () => Open("explorer.exe", $"/select,\"{verdict.Path}\"")));
        return new Card(icon, color, verdict.Advice switch { Advice.Stop => "Don't open", Advice.Careful => "Careful", _ => verdict.Real is null ? "Looks fine" : "Good" }, name,
            string.Join("\n\n", verdict.Reasons.Select(r => r.Text)), verdict.Path, actions) { Hint = verdict.From is { } site ? $"Downloaded from {site}" : "" };
    }

    private async Task Quarantine(FileVerdict verdict, QuarantineChange change)
    {
        if (!await Fix(Path.GetFileName(verdict.Path), change) || Path.Exists(verdict.Path)) return; // still there when it waits for a restart
        _verdicts = _verdicts.Where(v => v != verdict).ToList();
        ShowDetails();
        (Face.Mood, Headline.Text, Subline.Text) = (Mood.Happy, "Locked away", "It can't start from there. It's under \"Changes made\" if you want to delete it for good.");
    }

    private Page HelpPage()
    {
        Card Step(int number, string title, string text, params CardAction[] actions)
        {
            var done = _doneSteps.Contains(number);
            var tick = new CardAction(done ? "Not done yet" : "Done", $"{(done ? "Not done yet" : "Done")}: {title}", () =>
            {
                if (!_doneSteps.Remove(number)) _doneSteps.Add(number);
                ShowDetails();
                return Task.CompletedTask;
            });
            return new Card(done ? "\uE73E" : "", done ? "Good" : "Accent", done ? "Done" : "", title, text, "", [.. actions, tick]) { Number = $"{number}" };
        }
        CardAction Settings(string label, string page) => new(label, label, () => Open(page));
        return new Page(_help.Name, "Take a breath. Do these in order. The first three matter most.",
        [
            Step(1, "Pull the plug on the internet", "Switch off Wi-Fi or take out the cable. What can't phone home can't send your things anywhere.", Settings("Open network settings", "ms-settings:network")),
            Step(2, "Don't type any passwords on this PC", "Not until it's clean. Something may be reading along."),
            Step(3, "Take your phone and change your passwords", "Start with your email, because whoever has that can reset all the others. Then your bank, Discord, Steam and socials. In each one, also choose \"sign out of all devices\". That part is important: thieves often steal the sign-in itself, and then a new password alone doesn't kick them out."),
            Step(4, "Let me have a look", "I'll check the places malware hides so it can start again. No internet needed.", new CardAction("Check my PC", "Check my PC", () => { OnScan(this, new RoutedEventArgs()); return Task.CompletedTask; })),
            Step(5, "Run a full scan with your antivirus", "Go back online for this so it can update first. A full scan takes a while. Go and make a cup of tea.", Settings("Open Windows Security", "windowsdefender:")),
            Step(6, "Warn your friends", "If your account sends them \"try my game\" or \"is this you in this video?\", it isn't you. Tell them not to click."),
            Step(7, "Did it involve money?", "If you use banking or crypto on this PC, call your bank now, using the number on your card. They have heard it before and they won't laugh."),
            Step(8, "Still acting weird? Start fresh", "If things keep coming back, a clean Windows is the only sure cure. Copy your photos and documents first, but not programs or downloads.", Settings("Open recovery settings", "ms-settings:recovery")),
        ]);
    }

    private Page WatchPage()
    {
        var state = WatchGuard.Now();
        var on = state == WatchState.On;
        var trouble = WatchGuard.Explain(state);
        CardAction Start(string label) => new(label, label, () => Run(Watch.TurnOn, "On duty! I'll be quiet unless something smells funny."), Primary: true);
        CardAction Stop(string label) => new(label, label, () => Run(Watch.TurnOff, "Off duty. I'm going for a nap."));
        CardAction[] toggle = Scanner.IsAdministrator ? []
            : trouble is not null ? [Start("Switch it back on"), Stop("Leave it off")]
            : [on ? Stop("Stop keeping watch") : Start("Start keeping watch")];
        return new Page(_watch.Name, "I stay in the background and only speak up when something smells funny.",
        [
            new(on ? "\uE73E" : trouble is null ? "\uE7B3" : "\uE7BA", on ? "Good" : trouble is null ? "Accent" : "Warn", on ? "On" : trouble is null ? "Off" : "Worth a look",
                on ? "I'm on duty" : trouble?.Title ?? "I'm off duty",
                (trouble is var (_, text) ? $"{text} If it wasn't you, switch me back on and do a checkup." : on ? "I start with Windows and sit quietly in the background." : "Switch me on and I'll start with Windows. You can switch me off here any time.")
                + (Scanner.IsAdministrator ? " To change this, open me the normal way, not as administrator." : ""), "", toggle),
            HoldCard(on),
        ],
        [
            new Fact("\uE896", "Accent", "New downloads", "When a program or zip lands on your desktop or in a folder your browsers download to, I look at it straight away and speak up before you open it. I also look inside a folder you unpack there."),
            new Fact("\uE7E8", "Accent", "New things that start with Windows", "Malware wants to survive a restart. If something new adds itself, you'll hear about it."),
            new Fact("\uE756", "Accent", "Commands a website made you paste", "\"Press Windows+R and paste this to prove you're not a robot\" is a trap. If you fall for it, I'll tell you what to do straight away."),
            new Fact("\uE83D", "Accent", "Your antivirus", "If it's off for more than a few minutes, I'll say so. Malware likes to switch it off, and people forget to switch it back on."),
            new Fact("\uE787", "Accent", "A checkup every week", "If all is well, I won't say a word. After a clean-up I also look again to see if anything came back."),
            new Fact("\uE946", "Info", "What I can't do", "I can warn you, but I can't grab your hand. Stopping a program while it starts is your antivirus's job, so keep that switched on."),
        ]);
    }

    private Card HoldCard(bool watching)
    {
        var on = AppState.Current.HoldDownloads;
        CardAction[] toggle = Scanner.IsAdministrator || !watching && !on ? []
            : on ? [new("Only warn me", "Only warn me about bad downloads", () => Run(() => AppState.Current.HoldDownloads = false, "Fine. From now on I only warn you."))]
            : [new("Hold bad downloads", "Hold bad downloads", async () =>
            {
                if (AskWindow.Ask(this, "Hold bad downloads?",
                    "When a download looks dangerous, I'll lock it away straight away, without asking first. If it's already open, I'll close it, and unsaved work in it is lost. While I'm looking, a new program can't start.\n\nI can be wrong about a file. Nothing is deleted, and you can put it back under \"Changes made\".",
                    "Hold them", "Not now")) await Run(() => AppState.Current.HoldDownloads = true, "Got it. Bad downloads go straight into the cupboard.");
            })];
        return new Card("\uE72E", on && watching ? "Good" : "Accent", on && watching ? "On" : "Off", on ? "I lock bad downloads away" : "Want me to lock bad downloads away?",
            "That way nobody opens one by accident. I only do this with files I'd tell you not to open. If I'm just not sure, I'll warn you and leave the file alone. While I'm looking, Windows won't start a new program, so you can't be too quick. Scripts and unpacked folders don't have that, so give me a moment with those."
            + (watching ? "" : on ? " It works again when I keep watch." : " Start Keep watch first."), "", toggle);
    }

    private void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void OnDrop(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] paths) await CheckFiles(paths);
    }

    private async void OnPickFile(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Multiselect = true, DereferenceLinks = false, InitialDirectory = SecondOpinionCheck.Downloads(), Title = "Which file should I look at?" };
        if (dialog.ShowDialog(this) == true) await CheckFiles(dialog.FileNames);
    }

    private async void OnPickFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { InitialDirectory = SecondOpinionCheck.Downloads(), Title = "Which folder should I look at?" };
        if (dialog.ShowDialog(this) == true) await CheckFiles([dialog.FolderName]);
    }

    private async Task CheckFiles(IReadOnlyList<string> paths)
    {
        if (_inspecting) return;
        (_inspecting, _verdicts) = (true, []);
        PageList.SelectedItem = _file;
        ShowDetails();
        var verdicts = await Task.Run(() => paths.Where(Path.Exists).Take(20).Select(Watch.Inspect).OrderByDescending(v => v.Advice).ToList());
        if (!AppState.Current.StayOffline)
        {
            var list = InstallerList.Create();
            verdicts = [.. (await Task.WhenAll(verdicts.Select(v => Task.Run(() => RealOrNot.AskAsync(v, list, TimeSpan.FromSeconds(20)))))).OrderByDescending(v => v.Advice)];
        }
        (_inspecting, _verdicts) = (false, verdicts);
        ShowDetails();
    }

    private Page AttentionPage()
    {
        var top = Shown.SelectMany(r => r.Findings).Where(f => f.Severity != Severity.Info).OrderByDescending(f => f.Severity).ToList();
        return top.Count == 0
            ? new Page("", "", Rows: [new Choice(_all.Icon, "Everywhere I looked", $"All {_checks.Count} places, with a few notes for the curious.", () => Go(_all))])
            : new Page("What I found", top[0].Severity == Severity.Danger ? "Deal with the red ones first. The rest are reasons to look, not proof of malware."
                : "These are reasons to look, not proof of malware. If you know the program, it's probably fine.", top.Select(ToCard));
    }

    private Page CheckPage(ICheck check, CheckResult? result) => result is null
        ? new Page(check.Name, check.Description)
        : new Page(check.Name, string.Join("\n", result.Limitations.Prepend($"{check.Description}\n{result.ItemsChecked:N0} checked.")), result.Findings.Select(ToCard),
            Empty: result.Limitations.Count == 0 ? "Nothing odd in here." : "");

    private Page ChangesPage() => new(_changes.Name,
        "Everything here can go back to how it was. " + (Scanner.IsAdministrator
            ? "Changes made without administrator rights are listed when you open me the normal way."
            : "Changes made as administrator are listed when you run me as administrator."),
        Vault.Current.List().Select(ToCard), Empty: "Nothing to undo. Clean hands!");

    private Page KnownPage() => new(_known.Name,
        "You said these are friends of yours, so I keep quiet about them. If one starts to look suspicious in a new way, I'll speak up again.",
        IgnoreList.Current.Items.Select(i => new Card(Look.Known.Icon, Look.Known.Tone, "", i.Title, i.Why, i.Location,
            [new CardAction("Show again", $"Show again: {i.Title}", () => Run(() => IgnoreList.Current.Remove(i), "It's back on the list. No hard feelings."))])),
        Empty: "Nobody here yet. When you know something, press \"I know this one\" and I'll stop going on about it.");

    private Card ToCard(Finding finding)
    {
        var (icon, color) = Look.For(finding.Severity switch
        {
            Severity.Danger => CheckStatus.Danger, Severity.Review => CheckStatus.Review, _ => CheckStatus.Info,
        });
        var waiting = IsWaiting(finding);
        var actions = (waiting ? [] : finding.Fixes).Select((f, i) => new CardAction(f.Label, $"{f.Label}: {finding.Title}", () => Fix(finding, f),
            Primary: i == 0 && finding.Severity == Severity.Danger)).ToList();
        if (finding.SettingsPage is { } page)
            actions.Add(new CardAction("Open Settings", $"Open Settings: {finding.Title}", () => Open(page)));
        var hint = waiting ? "Windows moves this when you restart your PC." : finding.Hint;
        if (_forDefender.FirstOrDefault(j => finding.Fixes.Contains(j.Change)) is { Change: { } queued })
        {
            hint = "I'll remove this as soon as Defender is awake.";
            actions = [new CardAction("Don't remove it", $"Don't remove it: {finding.Title}", () => ForgetDefender(queued))];
        }
        if (LocalFile.Find(finding) is { } file)
        {
            actions.Add(new CardAction("Show in folder", $"Show in folder: {finding.Title}", () => Open("explorer.exe", $"/select,\"{file}\"")));
            // The full path is behind "Details", so two findings of the same kind need something to tell them apart.
            if (hint.Length == 0 && !finding.Title.Contains(Path.GetFileName(file), StringComparison.OrdinalIgnoreCase)) hint = $"{(Directory.Exists(file) ? "Folder" : "File")}: {Path.GetFileName(file)}";
        }
        if (IgnoreList.CanIgnore(finding))
            actions.Add(new CardAction("I know this one", $"I know this one: {finding.Title}", () => Run(() => IgnoreList.Current.Add(finding),
                "Any friend of yours is a friend of mine. It moved to \"Things you vouched for\".")));

        var technical = finding.Detail.Length > 0 && finding.Detail != finding.Location ? $"{finding.Location}\n{finding.Detail}" : finding.Location;
        return new Card(icon, color, finding.Severity switch { Severity.Danger => "Serious", Severity.Review => "Worth a look", _ => "Note" },
            finding.Title, finding.Why, technical, actions) { Hint = hint };
    }

    private Card ToCard(ChangeRecord record)
    {
        var state = Vault.Current.StateOf(record);
        var actions = new List<CardAction> { state switch
        {
            ChangeState.Waiting => new("Don't move it", $"Don't move it: {record.Title}", () => Run(() => Vault.Current.Undo(record), "Fine, it stays where it is.")),
            ChangeState.Missing => new("Take it off this list", $"Take it off this list: {record.Title}", () => Run(() => Vault.Current.Undo(record), "Off the list.")),
            _ => new("Undo", $"Undo: {record.Title}", () => Undo(record)),
        } };
        if (Vault.CanDelete(record) && state == ChangeState.Done) actions.Add(new CardAction("Delete for good", $"Delete for good: {record.Title}", () => Delete(record)));
        return new Card(Look.Undo.Icon, Look.Undo.Tone, record.When.ToString("g"), record.Title,
            state == ChangeState.Waiting ? "It wouldn't let go, so Windows moves it while your PC restarts. Pick Restart, not Shut down."
            : state == ChangeState.Missing ? "It isn't in here. Either Windows couldn't move it at the restart, or your antivirus took it away. Check again to be sure."
            : record.Reason.Length > 0 ? $"I locked this away when it arrived, because you asked me to hold bad downloads. {record.Reason}"
            : Vault.CanDelete(record) ? "Locked away where it can't start. I did it because you said so." : "I did this because you said so.",
            record.Change switch
            {
                RegistryValueChange c => c.Value,
                QuarantineChange c => c.Path,
                TaskChange c => c.Path,
                ServiceChange c => c.Name,
                DefenderExceptionChange c => c.Item,
                DiscordChange c => c.Path,
                HijackChange c => $"{c.Key}\n{c.Name} = {c.Value}",
                WmiTriggerChange c => string.Join("\n", c.Values.Select(v => $"{v.Key} = {v.Value}")),
                ShortcutChange c => $"{c.Path}\n{c.Arguments}",
                HostsChange c => string.Join("\n", c.Entries.Take(5).Select(h => $"{h.Address} {h.Host}")),
                _ => "",
            }, actions)
        { Hint = record.Change is QuarantineChange item && !record.Title.Contains(Path.GetFileName(item.Path), StringComparison.OrdinalIgnoreCase) ? $"{(item.IsFolder ? "Folder" : "File")}: {Path.GetFileName(item.Path)}" : "" };
    }

    private async void OnAction(object sender, RoutedEventArgs e)
    {
        if (((FrameworkElement)sender).DataContext is CardAction action) await OnlyOne(action.Run);
    }

    /// <summary>Screen readers and other automation can press a button again while its question is still open.</summary>
    private async Task OnlyOne(Func<Task> action)
    {
        if (_acting) return;
        _acting = true;
        try { await action(); }
        finally { _acting = false; }
    }

    private Task Fix(Finding finding, Change change) => Fix(finding.Title, change, () =>
        _results = _results.Select(r => r with { Findings = r.Findings.Select(f => f == finding ? Without(f, change) : f).OfType<Finding>().ToList() }).ToList());

    /// <summary>Asks first. True when the change was made.</summary>
    private async Task<bool> Fix(string title, Change change, Action? after = null)
    {
        if (change.NeedsAdministrator && !Scanner.IsAdministrator)
        {
            if (AskWindow.Ask(this, "I need the big keys for this",
                "Only an administrator can change this. I can restart as administrator and check again, and then you press this button once more.",
                "Restart as administrator", "Not now")) RestartAsAdministrator();
            return false;
        }
        if (!AskWindow.Ask(this, $"{change.Label}?", $"{change.Explanation}\n\nChanged your mind later? You can undo it under \"Changes made\".", change.Label)) return false;
        if (change is DefenderExceptionChange)
        {
            WhenDefenderIsAwake(change, title, () =>
            {
                Vault.Current.Apply($"{change.Label}: {title}", change);
                after?.Invoke();
            }, "Done. Microsoft Defender will look there again.");
            return false;
        }
        var state = ChangeState.Done;
        var done = await Run(() =>
        {
            state = Vault.Current.StateOf(Vault.Current.Apply($"{change.Label}: {title}", change));
            after?.Invoke();
        }, "Done. If you miss it, it's under \"Changes made\".");
        if (done && state == ChangeState.Waiting)
            AskWindow.Tell(this, "It moves when you restart", "Something is still using it and won't let go. Windows will move it while your PC restarts, before anything can start. Pick Restart, not Shut down, and do it soon.");
        return done;
    }

    private async Task Undo(ChangeRecord record)
    {
        if (!AskWindow.Ask(this, "Put it back?", $"{record.Title}\n\n{record.Change.UndoWarning ?? "It will be exactly how it was before."}",
            "Put it back", careful: record.Change.UndoWarning is not null)) return;
        const string done = "Put back, as if nothing happened. Check again to see how things look now.";
        if (record.Change is DefenderExceptionChange) WhenDefenderIsAwake(record.Change, record.Title, () => Vault.Current.Undo(record), done);
        else await Run(() => new Holding(Vault.Current, AppState.Current).PutBack(record), done);
    }

    private async Task Delete(ChangeRecord record)
    {
        if (!AskWindow.Ask(this, "Delete it for good?",
            $"{record.Title}\n\nThis one really is final. It won't be in the Recycle Bin, and I can't bring it back.", "Delete for good", "Keep it", careful: true)) return;
        await Run(() => Vault.Current.DeleteForGood(record), "Gone. We shall never speak of it again.");
    }

    /// <summary>Does one thing in the background, then shows the new state, or says what went wrong.</summary>
    private async Task<bool> Run(Action work, string done)
    {
        IsEnabled = false; // one change at a time
        try
        {
            await Task.Run(work);
            ShowResults();
            Say(done);
            return true;
        }
        catch (Exception error) when (error is FixException or IOException or UnauthorizedAccessException or Win32Exception)
        {
            IsEnabled = true;
            AskWindow.Tell(this, "Well, that didn't work", error.Message);
            ShowResults();
            return false;
        }
        finally { IsEnabled = true; }
    }

    private Card WakeDefenderCard() => new("\uE7E8", "Accent", "Your turn", "Wake up Microsoft Defender for a moment",
        "Only Defender can change this list, and it's asleep because another antivirus is in charge. Open Windows Security and scroll down to \"Microsoft Defender Antivirus options\". Switch \"Periodic scanning\" on. Is it on already? Switch it off, wait five seconds and switch it on again.\n\nLeave me open while you do that. A few seconds are enough, and I'll do the rest.",
        string.Join("\n", _forDefender.Select(j => j.Title)),
        [
            new CardAction("Open Windows Security", "Open Windows Security", () => Open("windowsdefender://threat"), Primary: true),
            new CardAction("Never mind", "Never mind, change nothing", () => ForgetDefender(null)),
        ]);

    private Task ForgetDefender(Change? change)
    {
        _forDefender.RemoveAll(j => change is null || j.Change == change);
        ShowDetails();
        return Task.CompletedTask;
    }

    private async void WhenDefenderIsAwake(Change change, string title, Action work, string done)
    {
        if (_forDefender.All(j => j.Change != change)) _forDefender.Add((change, title, work, done));
        if (_waitingForDefender) { ShowDetails(); return; }
        _waitingForDefender = true;
        try
        {
            while (_forDefender.Count > 0 && !_closing.IsCancellationRequested)
            {
                if (await Task.Run(DefenderExceptions.IsAwake)) await DoWhileAwake();
                else if (!_defenderAsleep) { _defenderAsleep = true; ShowDetails(); DetailScroll.ScrollToTop(); }
                await Task.Delay(400);
            }
        }
        finally { _waitingForDefender = _defenderAsleep = false; }
        if (!_closing.IsCancellationRequested) ShowDetails();
    }

    /// <summary>All of it in one go: Defender may be asleep again in five seconds.</summary>
    private async Task DoWhileAwake()
    {
        var said = "";
        var problems = new List<AskLine>();
        foreach (var job in _forDefender.ToList())
        {
            if (!_forDefender.Contains(job)) continue; // called off meanwhile
            try
            {
                await Task.Run(job.Work);
                said = job.Done;
            }
            catch (FixException error) when (error.IsTemporary) { break; }
            catch (Exception error) when (error is FixException or IOException or UnauthorizedAccessException) { problems.Add(new AskLine(job.Title, error.Message)); }
            _forDefender.Remove(job);
        }
        if (said.Length == 0 && problems.Count == 0) return;
        ShowResults();
        if (said.Length > 0) Say(said);
        if (problems.Count > 0) AskWindow.Tell(this, "Well, that didn't work", "Defender's list is as it was for:", problems);
    }

    /// <summary>A finding is settled once nothing is left to do about it; until then it keeps its other buttons.</summary>
    private static Finding? Without(Finding finding, Change done)
    {
        var left = finding.Fixes.Where(f => f != done).ToList();
        return left.Count == 0 ? null : finding with { Fixes = left };
    }

    private Task Open(string target, string arguments = "")
    {
        try { Process.Start(new ProcessStartInfo(target, arguments) { UseShellExecute = true })?.Dispose(); }
        catch (Win32Exception error) { AskWindow.Tell(this, "Windows wouldn't open that", error.Message); }
        return Task.CompletedTask;
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog { FileName = $"Sniffles {DateTime.Now:yyyy-MM-dd}.txt", Filter = "Text file|*.txt" };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllText(dialog.FileName, Report.Write(_results, DateTime.Now));
            Say("Saved. I left out your name and any passwords I noticed, but read it before you send it to anyone.");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            AskWindow.Tell(this, "I couldn't save the report", error.Message);
        }
    }

    private void OnAdmin(object sender, RoutedEventArgs e) => RestartAsAdministrator();

    private void RestartAsAdministrator(string argument = "--scan")
    {
        if (Accounts.IsStandard && !AskWindow.Ask(this, "That needs somebody else's password",
            "Your Windows account isn't an administrator. If someone types their password here, I'll run as them. I can then look at the whole PC, but at their startup programs and browsers, not yours. So do the checkup the normal way too.",
            "Go on", "Not now")) return;
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!, argument) { UseShellExecute = true, Verb = "runas" });
            Close();
        }
        catch (Win32Exception) { } // the user said no to the admin prompt
    }
}
