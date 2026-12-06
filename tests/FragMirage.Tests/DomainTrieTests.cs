using FragMirage.Contracts.Rules;
using FragMirage.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class DomainTrieTests
{
    private static RuleDocument CreateRule(string id, int priority, bool enabled, params string[] domains)
        => new()
        {
            Id = id,
            Priority = priority,
            Enabled = enabled,
            Match = new RuleMatch { Domains = domains }
        };

    [Fact]
    public void ExactMatch_IsCaseInsensitive_AndHandlesTrailingDot()
    {
        var rule = CreateRule("rule_0001", 100, true, "steamcommunity.com");
        var trie = DomainTrie.Build([rule]);

        Assert.True(trie.TryMatch("steamcommunity.com", out var matched1));
        Assert.Equal("rule_0001", matched1.Id);

        Assert.True(trie.TryMatch("SteamCommunity.COM.", out var matched2));
        Assert.Equal("rule_0001", matched2.Id);

        Assert.False(trie.TryMatch("media.steamcommunity.com", out _));
        Assert.False(trie.TryMatch("notsteamcommunity.com", out _));
    }

    [Fact]
    public void WildcardMatch_MatchesSubdomains_ButNotApexOrSuffixCollision()
    {
        var rule = CreateRule("rule_0002", 100, true, "*.example.com");
        var trie = DomainTrie.Build([rule]);

        Assert.True(trie.TryMatch("api.example.com", out var m1));
        Assert.Equal("rule_0002", m1.Id);

        Assert.True(trie.TryMatch("a.b.c.example.com", out var m2));
        Assert.Equal("rule_0002", m2.Id);

        // Wildcard *.example.com MUST NOT match bare apex or suffix collision
        Assert.False(trie.TryMatch("example.com", out _));
        Assert.False(trie.TryMatch("notexample.com", out _));
        Assert.False(trie.TryMatch("bad-example.com", out _));
    }

    [Fact]
    public void EqualPriority_MoreSpecificMatchWins()
    {
        var shallowWildcard = CreateRule("rule_shallow", 100, true, "*.example.com");
        var deepWildcard = CreateRule("rule_deep", 100, true, "*.cdn.example.com");
        var exact = CreateRule("rule_exact", 100, true, "img.cdn.example.com");

        var trie = DomainTrie.Build([shallowWildcard, deepWildcard, exact]);

        Assert.True(trie.TryMatch("img.cdn.example.com", out var m1));
        Assert.Equal("rule_exact", m1.Id);

        Assert.True(trie.TryMatch("video.cdn.example.com", out var m2));
        Assert.Equal("rule_deep", m2.Id);

        Assert.True(trie.TryMatch("other.example.com", out var m3));
        Assert.Equal("rule_shallow", m3.Id);
    }

    [Fact]
    public void HigherPriority_WildcardOverridesLowerPriorityExact()
    {
        var exactLow = CreateRule("rule_exact_low", 100, true, "api.github.com");
        var wildcardHigh = CreateRule("rule_wild_high", 200, true, "*.github.com");

        var trie = DomainTrie.Build([exactLow, wildcardHigh]);

        Assert.True(trie.TryMatch("api.github.com", out var matched));
        Assert.Equal("rule_wild_high", matched.Id);
    }

    [Fact]
    public void DisabledRules_AreIgnoredByTrie()
    {
        var disabledRule = CreateRule("rule_disabled", 500, false, "github.com", "*.github.com");
        var enabledRule = CreateRule("rule_enabled", 100, true, "*.github.com");

        var trie = DomainTrie.Build([disabledRule, enabledRule]);

        Assert.False(trie.TryMatch("github.com", out _));
        Assert.True(trie.TryMatch("api.github.com", out var matched));
        Assert.Equal("rule_enabled", matched.Id);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData(".example.com")]
    [InlineData("a..example.com")]
    public void MalformedDomains_ReturnFalse(string domain)
    {
        var rule = CreateRule("rule_0001", 100, true, "*.example.com", "example.com");
        var trie = DomainTrie.Build([rule]);

        Assert.False(trie.TryMatch(domain, out _));
    }
}
