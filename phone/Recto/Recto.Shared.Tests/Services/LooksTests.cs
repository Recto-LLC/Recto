using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>Hard rule 15.ac: a look changes values, never a card.</summary>
public sealed class LooksTests
{
    private static readonly string Shared = Path.GetFullPath(Path.Combine(Here(), "..", "..", "Recto.Shared"));

    private static readonly string[] Names = [.. Enum.GetValues<Look>().Select(Appearance.NameOf)];

    [Fact]
    public void ALookSetsOnlyTheNamedValues_AndNothingElse()
    {
        var css = Css("wwwroot/themes.css");
        var known = Tokens("slate");
        var blocks = Regex.Matches(css, @"([^{}]+)\{([^{}]*)\}");
        Assert.Equal(Names.Skip(1).Select(n => $"[data-look=\"{n}\"]"), blocks.Select(b => b.Groups[1].Value.Trim()));
        Assert.Equal("", Regex.Replace(css, @"[^{}]+\{[^{}]*\}", "").Trim());
        foreach (Match block in blocks)
        {
            foreach (var line in block.Groups[2].Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var (name, value) = (line[..line.IndexOf(':')].Trim(), line[(line.IndexOf(':') + 1)..].Trim());
                if (name == "color-scheme") { Assert.Equal("light", value); continue; }
                Assert.True(known.ContainsKey(name), $"{name} is no name app.css declares");
                // An opaque colour, a length, or a list of typefaces by name.
                Assert.Matches(name.Contains("-font-") ? @"^[A-Za-z"", -]+(sans-)?serif$" : @"^(#[0-9a-f]{6}|\d+(\.\d+)?rem)$", value);
                Assert.Equal(known[name][0] == '#', value[0] == '#');
            }
        }
    }

    [Theory]
    [InlineData("slate")]
    [InlineData("night")]
    [InlineData("paper")]
    public void EveryLook_IsReadable_AndItsButtonsAreFullSize(string look)
    {
        var t = Tokens(look);
        string[] words = ["text", "text-muted", "text-dim", "accent", "success", "warning", "danger", "info"];
        string[] grounds = ["bg", "surface", "surface-lo", "card"];
        var pairs = words.SelectMany(w => grounds.Select(g => (w, g))).Concat(
        [
            ("text", "success-bg"), ("text", "warning-bg"), ("text", "danger-bg"), ("text", "info-bg"), ("text", "surface-hi"),
            ("text-muted", "success-bg"), ("text-muted", "warning-bg"), ("text-muted", "danger-bg"), ("text-muted", "info-bg"),
            ("warning", "warning-bg"), ("text", "topbar"), ("text-muted", "topbar"),
            ("on-success", "success"), ("on-warning", "warning"), ("bg-deep", "accent"),
        ]);
        var weak = pairs.Select(p => (p, Ratio: Contrast(t["--rec-" + p.Item1], t["--rec-" + p.Item2]))).Where(p => p.Ratio < 4.5)
            .Select(p => $"{p.p.Item1} on {p.p.Item2} {p.Ratio:0.00}").ToList();
        if (Contrast("#ffffff", t["--rec-danger-fill"]) < 4.5) weak.Add("white on danger-fill");
        if (Contrast("#ffffff", t["--rec-statusbar"]) < 4.5) weak.Add("the phone's white clock on statusbar");
        Assert.True(weak.Count == 0, string.Join("; ", weak));
        // Two waiting cards stand apart, so an Approve is plainly its own card's.
        Assert.True(Contrast(t["--rec-card-line"], t["--rec-bg"]) >= 1.3 && Rem(t["--rec-card-pad"]) >= 0.75, "a card has an edge");
        Assert.True(Rem(t["--rec-ask-size"]) >= 1.2, "what is asked is the largest line on its card");
        Assert.True(Rem(t["--rec-ask-size"]) <= 2 && Rem(t["--rec-btn-height"]) <= 4 && Rem(t["--rec-card-pad"]) <= 1.5
            && Rem(t["--rec-radius"]) <= 1.25, "no size crowds a card off the screen");
        Assert.True(Contrast(t["--rec-border-hi"], t["--rec-card"]) >= 1.8, "a value's own box is seen");
        Assert.True(Rem(t["--rec-btn-height"]) >= 3, "48 px, over both platforms' least touch size");
    }

    [Fact]
    public void NoRule_IsWrittenForOneLook()
    {
        foreach (var file in Files("*.css").Where(f => !f.EndsWith("themes.css", StringComparison.Ordinal)))
        {
            var css = Regex.Replace(File.ReadAllText(file), @"/\*.*?\*/", "", RegexOptions.Singleline);
            Assert.Equal(file.EndsWith("app.css", StringComparison.Ordinal) ? 1 : 0, Regex.Matches(css, "data-look").Count);
        }
    }

    [Fact]
    public void NothingButTheShellAndSettings_KnowsTheLook()
    {
        // No page that draws a card can ask which look is on, and nothing that hears a server can pick one.
        var knows = Files("*.razor").Concat(Files("*.cs")).Where(f => Regex.IsMatch(File.ReadAllText(f), @"\bAppearance\b|data-look"))
            .Select(Path.GetFileName).Order();
        Assert.Equal(["Appearance.cs", "MainLayout.razor", "Settings.razor"], knows);
    }

    [Fact]
    public void ApproveAndDeny_DifferInColourAlone()
    {
        var css = Css("wwwroot/app.css");
        foreach (var name in new[] { "approve", "deny" })
        {
            var rule = Assert.Single(Regex.Matches(css, $@"\.rec-btn-{name}\s*\{{([^}}]*)\}}"));
            Assert.Equal(["background", "border-color", "color"],
                rule.Groups[1].Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(d => d[..d.IndexOf(':')]).Order());
        }
    }

    [Fact]
    public void NoWordOnACard_IsCutShort()
    {
        foreach (var file in new[] { "Pages/Home.razor.css", "Pages/UserVaultCardView.razor.css" })
            Assert.DoesNotMatch(@"text-overflow|line-clamp|white-space:\s*nowrap", Css(file));
        var rules = Regex.Matches(Css("wwwroot/app.css"), @"([^{}]*\.rec-(?:ask|kv|k|v)\b[^{}]*)\{([^{}]*)\}");
        Assert.True(rules.Count >= 6);
        foreach (Match rule in rules)
            Assert.DoesNotMatch(@"text-overflow|line-clamp|nowrap|overflow:\s*(hidden|clip)|(?<![\w-])height|max-height|display:\s*none|visibility|opacity", rule.Groups[2].Value);
    }

    [Fact]
    public void EachSignedValueInAList_HasItsOwnBoxAndLine()
    {
        var home = File.ReadAllText(Path.Combine(Shared, "Pages", "Home.razor"));
        foreach (var value in new[] { "audItem", "glance", "scopeValue" })
            Assert.Contains($"<div style=\"overflow-wrap: anywhere;\"><code dir=\"auto\">@{value}</code></div>", home);
        var box = Assert.Single(Regex.Matches(Css("wwwroot/app.css"), @"\.rec-v > div > code\s*\{([^}]*)\}")).Groups[1].Value;
        Assert.Contains("display: inline-block", box);
        Assert.Contains("border: 1px solid var(--rec-border-hi)", box);
        Assert.Contains("({scopeRow.Values.Count})", home);
    }

    [Fact]
    public void TheHostApp_AddsNoStyleOfItsOwnToALook()
    {
        var host = Path.GetFullPath(Path.Combine(Shared, "..", "Recto"));
        Assert.DoesNotMatch(@"--rec-|data-look|\.rec-", File.ReadAllText(Path.Combine(host, "wwwroot", "app.css")).Replace(".rec-topbar rule", ""));
    }

    [Fact]
    public void ThePickedLook_IsKept_AndAnythingElseStoredIsTheFirst()
    {
        var store = new Store();
        var appearance = new Appearance(store);
        var redraws = 0;
        appearance.Changed += () => redraws++;
        Assert.Equal("slate", appearance.Name);
        appearance.Pick(Look.Paper);
        appearance.Pick(Look.Paper);
        appearance.Pick((Look)9);
        Assert.Equal(("paper", 1), (appearance.Name, redraws));
        Assert.Equal("paper", new Appearance(store).Name);
        foreach (var other in new[] { null, "", "Paper", "paper\" onclick=\"x", "1" })
            Assert.Equal("slate", new Appearance(new Store { Kept = other }).Name);
    }

    [Fact]
    public void WhatWaits_IsAboveTheServicesAndThePairing()
    {
        var home = File.ReadAllText(Path.Combine(Shared, "Pages", "Home.razor"));
        int At(string text) { var i = home.IndexOf(text, StringComparison.Ordinal); Assert.True(i > 0, text); return i; }
        Assert.True(At(">Waiting for you<") < At(">Connected Services<"));
        Assert.True(At(">Connected Services<") < At(">Pairing details<"));
    }

    [Fact]
    public void AddAService_OpenedAboveTheCards_IsPutBack_AndItsMovesHoldThem()
    {
        var home = File.ReadAllText(Path.Combine(Shared, "Pages", "Home.razor")).Replace("\r\n", "\n");
        Assert.Contains("@if (_pairServiceOpen)\n        {\n            @addService\n        }\n        <div class=\"rec-paired\">", home);
        Assert.Single(Regex.Matches(home, @"@if \(!_pairServiceOpen\)\s*\{\s*@addService\s*\}"));
        Assert.Contains("<summary class=\"rec-pairing-summary\" @onclick=\"PutAddServiceBack\" @onclick:preventDefault=\"_pairServiceBusy\">", home);
        Assert.Contains("DismissPairServiceSuccess(); PutAddServiceBack();", home);
        Assert.Contains("if (!_pairServiceBusy) _pairServiceOpen = false;", home);
        Assert.Contains("_pairServiceOpen ? $\"", home[home.IndexOf("private void HoldAsPanelsMove", StringComparison.Ordinal)..]);
    }

    private sealed class Store : ILookStore
    {
        public string? Kept { get; set; }
        public string? Read() => Kept;
        public void Write(string look) => Kept = look;
    }

    private static Dictionary<string, string> Tokens(string look)
    {
        static Dictionary<string, string> Of(string body) => Regex.Matches(body, @"(--rec-[\w-]+):\s*([^;]+);")
            .ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value.Trim());
        var tokens = Of(Regex.Match(Css("wwwroot/app.css"), @"\[data-look=""slate""\]\s*\{([^}]*)\}").Groups[1].Value);
        Assert.NotEmpty(tokens);
        if (look != "slate")
        {
            var own = Of(Regex.Match(Css("wwwroot/themes.css"), $@"\[data-look=""{look}""\]\s*\{{([^}}]*)\}}").Groups[1].Value);
            Assert.NotEmpty(own);
            foreach (var (name, value) in own) tokens[name] = value;
        }
        return tokens;
    }

    private static double Rem(string value) => double.Parse(value.Replace("rem", ""), CultureInfo.InvariantCulture);

    private static double Contrast(string a, string b)
    {
        static double Light(string hex)
        {
            double Part(int at)
            {
                var c = Convert.ToInt32(hex.Substring(at, 2), 16) / 255.0;
                return c <= 0.04045 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
            }
            return 0.2126 * Part(1) + 0.7152 * Part(3) + 0.0722 * Part(5);
        }
        var (x, y) = (Light(a), Light(b));
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    private static string Css(string path)
        => Regex.Replace(File.ReadAllText(Path.Combine(Shared, path)), @"/\*.*?\*/", "", RegexOptions.Singleline);

    private static IEnumerable<string> Files(string pattern) => Directory.EnumerateFiles(Shared, pattern, SearchOption.AllDirectories)
        .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")
            && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"));

    private static string Here([CallerFilePath] string path = "") => Path.GetDirectoryName(path)!;
}
