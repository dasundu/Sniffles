using System.Diagnostics;
using Sniffles.Core;
using Sniffles.Core.Fixes;

namespace Sniffles.Tests;

/// <summary>With plain text files and made-up verdicts, so no antivirus has a reason to join in.</summary>
public sealed class HoldingTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-hold").FullName;
    private readonly Vault _vault;
    private readonly AppState _state;
    private readonly Holding _holding;

    public HoldingTests() =>
        _holding = new Holding(_vault = new Vault(Path.Combine(_root, "vault")), _state = new AppState(Path.Combine(_root, "state.json")));

    public void Dispose() => Directory.Delete(_root, true);

    private string NewFile(string name, string text = "hello")
    {
        var path = Path.Combine(_root, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static FileVerdict Verdict(string path, Advice advice = Advice.Stop) =>
        new(path, [new(Advice.Fine, "Fine so far."), new(advice, "The reason.")], null);

    [Fact]
    public void A_dangerous_download_is_locked_away_with_the_reason_and_can_come_back()
    {
        var path = NewFile("a.txt");
        var held = _holding.Take(Verdict(path))!;
        Assert.False(File.Exists(path));
        Assert.False(held.WasOpen);

        var record = Assert.Single(new Vault(Path.Combine(_root, "vault")).List()); // from disk, as the window reads it
        Assert.Equal("The reason.", record.Reason);
        Assert.Contains("a.txt", record.Title);
        _holding.PutBack(record);
        Assert.Equal("hello", File.ReadAllText(path));
        Assert.Empty(_vault.List());
    }

    [Theory]
    [InlineData(Advice.Careful)]
    [InlineData(Advice.Fine)]
    public void Anything_less_than_dangerous_is_left_alone(Advice advice)
    {
        var path = NewFile("a.txt");
        Assert.Null(_holding.Take(Verdict(path, advice)));
        Assert.True(File.Exists(path));
        Assert.Empty(_vault.List());
    }

    [Fact]
    public void What_the_user_put_back_is_left_alone_but_a_changed_file_is_not()
    {
        var path = NewFile("a.txt");
        Assert.False(_holding.IsLetGo(path));
        _holding.PutBack(_holding.Take(Verdict(path))!.Record);

        var watcher = new Holding(_vault, new AppState(Path.Combine(_root, "state.json"))); // another program
        Assert.True(watcher.IsLetGo(path));
        File.WriteAllText(path, "jello"); // the same size
        Assert.False(watcher.IsLetGo(path));
        File.WriteAllText(path, "something longer");
        Assert.False(watcher.IsLetGo(path));
        Assert.False(watcher.IsLetGo(Path.Combine(_root, "gone.txt")));
    }

    [Fact]
    public void Remembers_a_limited_number_and_the_rest_of_the_state()
    {
        _state.HoldDownloads = true;
        _state.LetGo = Enumerable.Range(0, 100).Select(i => $"1:{i}").ToList();
        _holding.PutBack(_holding.Take(Verdict(NewFile("a.txt")))!.Record);
        Assert.Equal(100, _state.LetGo!.Count);
        Assert.DoesNotContain("1:0", _state.LetGo);
        Assert.True(_state.HoldDownloads);
    }

    [Fact]
    public void Is_off_until_the_user_switches_it_on() => Assert.False(_state.HoldDownloads);

    [Fact]
    public void A_file_in_use_stays_and_leaves_no_record()
    {
        var path = NewFile("a.txt");
        using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.Throws<FixException>(() => _holding.Take(Verdict(path)));
        Assert.Equal("hello", File.ReadAllText(path));
        Assert.Empty(_vault.List());
        Assert.NotNull(_holding.Take(Verdict(path))); // and works once it is free
    }

    [Fact]
    public void A_program_that_was_already_open_is_closed_and_said_so()
    {
        // A copy of a small Windows program, so only our own copy is closed.
        var path = Path.Combine(_root, "wait.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), path);
        using var running = Process.Start(new ProcessStartInfo(path, "-n 60 127.0.0.1") { CreateNoWindow = true })!;
        try
        {
            Assert.True(_holding.Take(Verdict(path))!.WasOpen);
            Assert.True(running.WaitForExit(3000));
            Assert.False(File.Exists(path));
        }
        finally { if (!running.HasExited) running.Kill(); }
    }

    [Fact]
    public void Never_takes_folders_or_what_must_not_be_moved()
    {
        Assert.Null(_holding.Take(Verdict(_root)));
        Assert.Null(_holding.Take(Verdict(Path.Combine(Environment.SystemDirectory, "notepad.exe"))));
        Assert.Null(_holding.Take(Verdict(Path.Combine(_root, "gone.txt"))));
    }

    [Fact]
    public void Records_of_older_versions_can_still_be_read()
    {
        _holding.Take(Verdict(NewFile("a.txt")));
        var file = Assert.Single(Directory.GetFiles(Path.Combine(_root, "vault"), "*.json"));
        var old = System.Text.RegularExpressions.Regex.Replace(File.ReadAllText(file), @",\s*""Reason"": ""[^""]*""", "");
        Assert.DoesNotContain("Reason", old);
        File.WriteAllText(file, old);
        Assert.Equal("", Assert.Single(_vault.List()).Reason);
    }
}
