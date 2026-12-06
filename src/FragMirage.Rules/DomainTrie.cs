using System.Diagnostics.CodeAnalysis;
using FragMirage.Contracts.Rules;

namespace FragMirage.Rules;

/// <summary>
/// Immutable, zero-allocation-lookup reverse-label domain trie supporting exact domains,
/// "*.example.com" wildcards, and priority arbitration.
/// </summary>
public sealed class DomainTrie
{
    private readonly TrieNode _root;

    public static DomainTrie Empty { get; } = new(new TrieNode(Array.Empty<ChildEntry>(), null, null));

    private DomainTrie(TrieNode root)
    {
        _root = root;
    }

    public static DomainTrie Build(
        IEnumerable<RuleDocument> rules,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? geositePatterns = null)
    {
        ArgumentNullException.ThrowIfNull(rules);

        var rootBuilder = new MutableNode();

        foreach (var rule in rules)
        {
            var domains = rule.Match?.Domains;
            var geositeCodes = rule.Match?.GeositeCodes;
            var hasDomains = domains is { Count: > 0 };
            var hasGeosites = geositeCodes is { Length: > 0 };

            if (!rule.Enabled || (!hasDomains && !hasGeosites))
            {
                continue;
            }

            if (hasDomains)
            {
                InsertPatterns(rootBuilder, domains!, rule);
            }

            if (geositePatterns is not null && hasGeosites)
            {
                foreach (var code in geositeCodes!)
                {
                    if (!string.IsNullOrWhiteSpace(code) &&
                        geositePatterns.TryGetValue(code.Trim(), out var resolved) &&
                        resolved.Count > 0)
                    {
                        InsertPatterns(rootBuilder, resolved, rule);
                    }
                }
            }
        }

        return new DomainTrie(rootBuilder.Freeze());
    }

    private static void InsertPatterns(MutableNode rootBuilder, IReadOnlyList<string> patterns, RuleDocument rule)
    {
        foreach (var rawPattern in patterns)
        {
            if (string.IsNullOrWhiteSpace(rawPattern))
            {
                continue;
            }

            var span = rawPattern.AsSpan().Trim().TrimEnd('.');
            if (span.IsEmpty)
            {
                continue;
            }

            var isWildcard = false;
            if (span.StartsWith("*."))
            {
                isWildcard = true;
                span = span[2..];
                if (span.IsEmpty)
                {
                    continue;
                }
            }

            InsertPattern(rootBuilder, span, isWildcard, rule);
        }
    }

    public bool TryMatch(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? matchedRule)
    {
        matchedRule = null;

        domain = domain.Trim().TrimEnd('.');
        if (domain.IsEmpty)
        {
            return false;
        }

        var current = _root;
        RuleDocument? bestRule = null;
        var bestSpecificity = -1; // depth * 2 + (exact ? 1 : 0)
        var depth = 0;
        var end = domain.Length;

        while (end > 0)
        {
            var dotIndex = domain[..end].LastIndexOf('.');
            var labelStart = dotIndex + 1;
            var label = domain[labelStart..end];

            if (label.IsEmpty)
            {
                // Consecutive dots or leading dot -> invalid domain
                return false;
            }

            if (!current.TryGetChild(label, out var next))
            {
                break;
            }

            current = next;
            depth++;

            var hasMoreLabels = dotIndex > 0;
            if (dotIndex == 0)
            {
                // Leading dot like ".example.com" -> invalid domain
                return false;
            }

            if (hasMoreLabels)
            {
                if (current.WildcardRule is not null)
                {
                    var specificity = depth * 2;
                    ConsiderCandidate(current.WildcardRule, specificity, ref bestRule, ref bestSpecificity);
                }
            }
            else
            {
                // Final label reached: exact match applies here (wildcard "*.a.b" does NOT match "a.b").
                if (current.ExactRule is not null)
                {
                    var specificity = depth * 2 + 1;
                    ConsiderCandidate(current.ExactRule, specificity, ref bestRule, ref bestSpecificity);
                }
            }

            end = dotIndex;
        }

        if (bestRule is null)
        {
            return false;
        }

        matchedRule = bestRule;
        return true;
    }

    private static void ConsiderCandidate(
        RuleDocument candidate,
        int candidateSpecificity,
        ref RuleDocument? bestRule,
        ref int bestSpecificity)
    {
        if (bestRule is null)
        {
            bestRule = candidate;
            bestSpecificity = candidateSpecificity;
            return;
        }

        if (candidate.Priority > bestRule.Priority)
        {
            bestRule = candidate;
            bestSpecificity = candidateSpecificity;
            return;
        }

        if (candidate.Priority == bestRule.Priority)
        {
            if (candidateSpecificity > bestSpecificity ||
                (candidateSpecificity == bestSpecificity &&
                 StringComparer.Ordinal.Compare(candidate.Id, bestRule.Id) < 0))
            {
                bestRule = candidate;
                bestSpecificity = candidateSpecificity;
            }
        }
    }

    private static void InsertPattern(MutableNode root, ReadOnlySpan<char> pattern, bool isWildcard, RuleDocument rule)
    {
        var current = root;
        var end = pattern.Length;

        while (end > 0)
        {
            var dotIndex = pattern[..end].LastIndexOf('.');
            var labelStart = dotIndex + 1;
            var labelSpan = pattern[labelStart..end];

            if (labelSpan.IsEmpty || dotIndex == 0)
            {
                return;
            }

            var label = labelSpan.ToString().ToLowerInvariant();
            if (!current.Children.TryGetValue(label, out var next))
            {
                next = new MutableNode();
                current.Children[label] = next;
            }

            current = next;
            end = dotIndex;
        }

        if (isWildcard)
        {
            current.WildcardRule = PickPreferredRule(current.WildcardRule, rule);
        }
        else
        {
            current.ExactRule = PickPreferredRule(current.ExactRule, rule);
        }
    }

    private static RuleDocument PickPreferredRule(RuleDocument? existing, RuleDocument incoming)
    {
        if (existing is null)
        {
            return incoming;
        }

        if (incoming.Priority > existing.Priority)
        {
            return incoming;
        }

        if (incoming.Priority == existing.Priority &&
            StringComparer.Ordinal.Compare(incoming.Id, existing.Id) < 0)
        {
            return incoming;
        }

        return existing;
    }

    private readonly struct ChildEntry(string label, TrieNode node)
    {
        public string Label { get; } = label;
        public TrieNode Node { get; } = node;
    }

    private sealed class TrieNode(ChildEntry[] children, RuleDocument? exactRule, RuleDocument? wildcardRule)
    {
        private readonly ChildEntry[] _children = children;

        public RuleDocument? ExactRule { get; } = exactRule;
        public RuleDocument? WildcardRule { get; } = wildcardRule;

        public bool TryGetChild(ReadOnlySpan<char> label, [NotNullWhen(true)] out TrieNode? node)
        {
            var low = 0;
            var high = _children.Length - 1;

            while (low <= high)
            {
                var mid = low + ((high - low) >> 1);
                var cmp = label.CompareTo(_children[mid].Label.AsSpan(), StringComparison.OrdinalIgnoreCase);
                if (cmp == 0)
                {
                    node = _children[mid].Node;
                    return true;
                }

                if (cmp < 0)
                {
                    high = mid - 1;
                }
                else
                {
                    low = mid + 1;
                }
            }

            node = null;
            return false;
        }
    }

    private sealed class MutableNode
    {
        public Dictionary<string, MutableNode> Children { get; } = new(StringComparer.OrdinalIgnoreCase);
        public RuleDocument? ExactRule { get; set; }
        public RuleDocument? WildcardRule { get; set; }

        public TrieNode Freeze()
        {
            if (Children.Count == 0)
            {
                return new TrieNode(Array.Empty<ChildEntry>(), ExactRule, WildcardRule);
            }

            var entries = new ChildEntry[Children.Count];
            var index = 0;
            foreach (var kvp in Children)
            {
                entries[index++] = new ChildEntry(kvp.Key, kvp.Value.Freeze());
            }

            Array.Sort(entries, static (a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Label, b.Label));
            return new TrieNode(entries, ExactRule, WildcardRule);
        }
    }
}
