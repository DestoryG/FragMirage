using System.Diagnostics.CodeAnalysis;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Rules;

namespace FragMirage.Rules;

public sealed class RuleSnapshot : IRuleSnapshot
{
    private readonly DomainTrie _trie;
    private readonly Dictionary<string, RuleDocument> _rulesById;

    public static RuleSnapshot Empty { get; } = new(0, DateTimeOffset.UtcNow, Array.Empty<RuleDocument>(), DomainTrie.Empty);

    public long Version { get; }
    public DateTimeOffset LoadedAt { get; }
    public IReadOnlyList<RuleDocument> Rules { get; }
    public int EnabledRuleCount { get; }

    public RuleSnapshot(long version, DateTimeOffset loadedAt, IReadOnlyList<RuleDocument> rules, DomainTrie trie)
    {
        Version = version;
        LoadedAt = loadedAt;
        Rules = rules;
        _trie = trie;

        var enabledCount = 0;
        var map = new Dictionary<string, RuleDocument>(rules.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules)
        {
            if (rule.Enabled)
            {
                enabledCount++;
            }

            map[rule.Id] = rule;
        }

        EnabledRuleCount = enabledCount;
        _rulesById = map;
    }

    public bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? rule)
        => _trie.TryMatch(domain, out rule);

    public RuleDocument? GetRuleById(string id)
        => string.IsNullOrWhiteSpace(id) ? null : _rulesById.GetValueOrDefault(id);
}
