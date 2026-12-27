using Sniffles.Core;

namespace Sniffles.Tests;

/// <summary>
/// Small real archives made with WinRAR and Windows' own tar. Their "setup.exe" is one letter, and their README
/// says "Turn off your antivirus before you install".
/// </summary>
public sealed class PackedTests : IDisposable
{
    private const string Good = "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgACZiY6ZIwIDC4MABIMAIKhDXp6AAAAHY2F0LmpwZwoDAkq6u4zlld0BY2F0HXdWUQMFBAA=", Bad = "UmFyIRoHAQAgtvoRCgEFBgQFAQGAgAA93dhDJgIDC7AABKoAIDXjSoCAGwAKUkVBRE1FLnR4dAoDAkq6u4zlld0BxLMtJQUi+FBTxXuUWAtEggig+EVv/zY9z85tGLhg5mPPcAmpOJFyM7N43/QjTRKo9tzWPyUCAwuEAASBACCDFtyMwBsACXNldHVwLmV4ZQoDAh6Tu4zlld0BRB8B6Bgkhw8jAgMLhQAEgwAgqENensAbAAdjYXQuanBnCgMCSrq7jOWV3QFEHALRUB13VlEDBQQA", Password = "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgADy5QfRVgIDPJAABIEAIJBRQJuAAwAJc2V0dXAuZXhlMAEAAw95fAjVdGixJFLZUDbatFKOe5ad/UaEkMGoiDw3ieZ2WZc0IK51bTJSNgObGgoDAh6Tu4zlld0BfjjCjVpVMERxhJrSZo12zf3fj8NUAgM8kAAEgwAgmiwIpoADAAdjYXQuanBnMAEAAw95fAjVdGixJFLZUDbatFKOyLO3QxSC777cab7nM7pSNZc0IK51bTJSNgObGgoDAkq6u4zlld0BxMFYF/JLZtS4ksnaFKKAuh13VlEDBQQA",
        HiddenNames = "UmFyIRoHAQDpESPcIQQAAAEPUR8G7w3lCWa6OoShoP6xvIf2k+RdOB/zHDMqACojFeT7C9uvGIdngpgQkeSPEcVpsVyyOTU4R499Ofkuz2bSmhH/Ad5oON80tHoAN5jjYmcz4bmpMt5ay7jPp/z55h8WhFOMzX5mJyqsyp9BNUovROP3nl+CuPHJPFCXn9eQF6VL9uoFkO0CiqZUaX//1Yx2VPGOoxn8qmoG3oz2TRWOljEZzC1iF+alhH6wy42gclHrPin8DE2ppi/pL6h43qci1JEufRtA4395lg/5N7a9ye1hOLrHRwK9AuArog==",
        SevenZip = "N3q8ryccAANBTz5y0gAAAAAAAAAiAAAAAAAAAO0/ynsAKh1KRv2P3LcdbihN0jH8GDe71hQQt297fvEUg5Vtv8ENVp/kWSOQ8j5b6ptP2v/+DnQAAACBMweuD9E9XiygkKB3sP6Th+GqHydqLUxZRfPbr/A6CCEDeFAQXT/URsUaVsoAUFhDud9ea36q31QY9xlolERxLfewd9OzkEZqeji1Tx8DnPVrVYiNul/db84sK8PfB3386m13bVHbcH+28x57u2RxiyXEvM6pWql0/FMgPy0RYj87SVMke7d06dy5z9qb5RebnuXXrYf//ym+AAAXBjQBCYCeAAcLAQABIwMBAQVdAACAAAyA1QoBiLZBfQAA";

    public static readonly (string Name, string Content)[] Samples = [("good.rar", Good), ("bad.rar", Bad), ("password.rar", Password), ("hidden.rar", HiddenNames), ("app.7z", SevenZip)];

    private readonly string _root = Directory.CreateTempSubdirectory("sniffles-packed").FullName;
    public void Dispose() => Directory.Delete(_root, true);

    private FileVerdict Inspect(string name, string content, Func<byte[], string, bool?>? ask = null)
    {
        var path = Path.Combine(_root, name);
        File.WriteAllBytes(path, Convert.FromBase64String(content));
        return new FileInspector(new SignatureVerifier(), ask ?? ((_, _) => false)).Inspect(path);
    }

    [Theory]
    [InlineData("photos.rar", Good, Advice.Fine, "no programs inside")]
    [InlineData("app.rar", Bad, Advice.Stop, "README.txt tells you to switch off your antivirus")]
    [InlineData("app.7z", SevenZip, Advice.Stop, "README.txt tells you to switch off your antivirus")]
    [InlineData("app.rar", Password, Advice.Careful, "has a password")]
    [InlineData("app.rar", HiddenNames, Advice.Careful, "even the names")]
    [InlineData("Game Repack.rar", HiddenNames, Advice.Stop, "pirated copy")]
    [InlineData("broken.7z", "AAAA", Advice.Careful, "couldn't look inside")]
    [InlineData("game.cab", "AAAA", Advice.Careful, "couldn't look inside")]
    public void Looks_inside(string name, string content, Advice advice, string says)
    {
        var verdict = Inspect(name, content);
        Assert.Equal(advice, verdict.Advice);
        Assert.Contains(verdict.Reasons, r => r.Text.Contains(says));
    }

    [Theory]
    [InlineData("a.rar", Bad)]
    [InlineData("a.7z", SevenZip)]
    public void Shows_the_programs_inside_to_the_antivirus(string name, string content)
    {
        var shown = new List<string>();
        var verdict = Inspect(name, content, (bytes, file) => { shown.Add($"{file} {bytes.Length}"); return true; });
        Assert.Contains("setup.exe 1", shown);
        Assert.Contains(verdict.Reasons, r => r.Advice == Advice.Stop && r.Text.StartsWith("I showed setup.exe"));
    }

    [Fact]
    public void A_damaged_archive_never_breaks_the_check()
    {
        foreach (var content in new[] { Bad, SevenZip, Password, HiddenNames })
        {
            var bytes = Convert.FromBase64String(content);
            var random = new Random(1);
            for (var i = 0; i < 150; i++)
            {
                var broken = (byte[])bytes.Clone();
                for (var hit = 0; hit < 3; hit++) broken[random.Next(8, broken.Length)] = (byte)random.Next(256);
                Inspect(content == SevenZip ? "x.7z" : "x.rar", Convert.ToBase64String(i % 3 == 0 ? broken[..random.Next(8, broken.Length)] : broken));
            }
        }
    }

    [Theory]
    [InlineData("Photoshop 2026 crack.exe", "Photopea")]
    [InlineData("FitGirl-Repack.exe", "Epic")]
    [InlineData("KMSpico.exe", "without activation")]
    [InlineData("free-robux-generator.exe", "after your account")]
    [InlineData("SomeTool_keygen.exe", "free alternative")]
    public void Cracks_come_with_a_legal_choice(string name, string choice) => Assert.Contains(choice, Inspect(name, "AAAA").Instead);

    [Fact]
    public void Ordinary_files_dont() => Assert.Null(Inspect("photoshop-notes.exe", "AAAA").Instead);

    [Fact]
    public void Hints_say_who_probably_made_an_unsigned_program()
    {
        var file = Path.Combine(_root, "helper.exe");
        File.WriteAllText(file, "MZ");
        Assert.Equal("", Maker.Hint(file, new SignatureVerifier()));
        // Signed files from Microsoft say nothing: they travel with everything.
        foreach (var name in new[] { "notepad.exe", "where.exe" }) File.Copy(Path.Combine(Environment.SystemDirectory, name), Path.Combine(_root, name));
        Assert.Equal("", Maker.Hint(file, new SignatureVerifier()));
    }
}
