using System.Diagnostics.CodeAnalysis;
using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Interfaces;

public interface IRuleSnapshot
{
    long Version { get; }
    DateTimeOffset LoadedAt { get; }
    IReadOnlyList<RuleDocument> Rules { get; }
    int EnabledRuleCount { get; }
    bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? rule);
    RuleDocument? GetRuleById(string id);
}

public interface IRuleEngine
{
    IRuleSnapshot CurrentSnapshot { get; }
    bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? rule);
    IReadOnlyList<RuleDocument> GetAllRules();
    RuleDocument? GetRuleById(string id);
    Task<IRuleSnapshot> ReloadAsync(CancellationToken cancellationToken = default);
    Task<RuleDocument> SaveUserOverrideAsync(RuleDocument rule, CancellationToken cancellationToken = default);
    Task<bool> DeleteUserOverrideAsync(string id, CancellationToken cancellationToken = default);
}
