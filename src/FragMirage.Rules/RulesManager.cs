using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using FragMirage.Contracts.Serialization;

namespace FragMirage.Rules;

public sealed record RulesManagerOptions
{
    public string BuiltinDirectory { get; init; } = Path.Combine("rules", "builtin");
    public string? WorkshopDirectory { get; init; }
    public string UserDirectory { get; init; } = Path.Combine("rules", "user");
    public string? GeositeCacheDirectory { get; init; }
}

public sealed class RulesManager : IRuleEngine, IDisposable
{
    private readonly RulesManagerOptions _options;
    private readonly MetaRulesDatClient? _metaRulesClient;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private RuleSnapshot _currentSnapshot = RuleSnapshot.Empty;
    private long _versionCounter;

    public RulesManager(RulesManagerOptions options, MetaRulesDatClient? metaRulesClient = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _metaRulesClient = metaRulesClient;
    }

    public IRuleSnapshot CurrentSnapshot => Volatile.Read(ref _currentSnapshot);

    public bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? rule)
        => Volatile.Read(ref _currentSnapshot).TryMatchDomain(domain, out rule);

    public IReadOnlyList<RuleDocument> GetAllRules()
        => Volatile.Read(ref _currentSnapshot).Rules;

    public RuleDocument? GetRuleById(string id)
        => Volatile.Read(ref _currentSnapshot).GetRuleById(id);

    public async Task<IRuleSnapshot> ReloadAsync(CancellationToken cancellationToken = default)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await ReloadCoreAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<RuleDocument> SaveUserOverrideAsync(RuleDocument rule, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (string.IsNullOrWhiteSpace(rule.Id))
        {
            throw new ArgumentException("Rule ID must not be null or whitespace.", nameof(rule));
        }

        ValidateRuleIdForFilePath(rule.Id);

        if (!PathTransformValidator.ValidateRule(rule, out var ptViolation))
        {
            throw new ArgumentException(ptViolation, nameof(rule));
        }

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(_options.UserDirectory);

            var normalizedRule = rule with
            {
                Metadata = rule.Metadata with
                {
                    UpdatedAt = DateTimeOffset.UtcNow
                }
            };

            await WriteRuleAtomicAsync(normalizedRule, cancellationToken).ConfigureAwait(false);

            // Enforce mutexGroup exclusivity: enabling a rule in a mutexGroup disables all other enabled rules in the same group
            if (normalizedRule.Enabled && !string.IsNullOrWhiteSpace(normalizedRule.MutexGroup))
            {
                var currentRules = Volatile.Read(ref _currentSnapshot).Rules;
                foreach (var other in currentRules)
                {
                    if (!other.Enabled ||
                        string.Equals(other.Id, normalizedRule.Id, StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(other.MutexGroup, normalizedRule.MutexGroup, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var disabledOther = other with
                    {
                        Enabled = false,
                        Metadata = other.Metadata with { UpdatedAt = DateTimeOffset.UtcNow }
                    };
                    await WriteRuleAtomicAsync(disabledOther, cancellationToken).ConfigureAwait(false);
                }
            }

            await ReloadCoreAsync(cancellationToken).ConfigureAwait(false);
            return normalizedRule;
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task WriteRuleAtomicAsync(RuleDocument rule, CancellationToken cancellationToken)
    {
        var targetPath = GetRuleFilePath(_options.UserDirectory, rule.Id);
        var tempPath = Path.Combine(_options.UserDirectory, $".{Guid.NewGuid():N}.tmp");

        try
        {
            var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(rule, FragMirageJsonContext.Default.RuleDocument);
            await File.WriteAllBytesAsync(tempPath, jsonBytes, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, targetPath, overwrite: true);
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    public async Task<bool> DeleteUserOverrideAsync(string id, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return false;
        }

        ValidateRuleIdForFilePath(id);

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var targetPath = GetRuleFilePath(_options.UserDirectory, id);
            if (!File.Exists(targetPath))
            {
                return false;
            }

            File.Delete(targetPath);
            await ReloadCoreAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _writeLock.Release();
        }
    }

    internal static string GetRuleFilePath(string directory, string ruleId)
    {
        var fileName = ruleId.StartsWith("rule_", StringComparison.OrdinalIgnoreCase)
            ? $"{ruleId}.json"
            : $"rule_{ruleId}.json";
        return Path.Combine(directory, fileName);
    }

    internal static void ValidateRuleIdForFilePath(string ruleId)
    {
        foreach (var ch in ruleId)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch == '_' || ch == '-'))
            {
                throw new ArgumentException($"Rule ID '{ruleId}' contains invalid character '{ch}'. Only ASCII letters, digits, '_' and '-' are allowed.", nameof(ruleId));
            }
        }
    }

    private async Task<RuleSnapshot> ReloadCoreAsync(CancellationToken cancellationToken)
    {
        var builtinById = new Dictionary<string, RuleDocument>(StringComparer.OrdinalIgnoreCase);
        var workshopById = new Dictionary<string, RuleDocument>(StringComparer.OrdinalIgnoreCase);
        var userById = new Dictionary<string, RuleDocument>(StringComparer.OrdinalIgnoreCase);

        await LoadDirectoryIntoMapAsync(_options.BuiltinDirectory, builtinById, cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(_options.WorkshopDirectory))
        {
            await LoadDirectoryIntoMapAsync(_options.WorkshopDirectory, workshopById, cancellationToken).ConfigureAwait(false);
        }
        await LoadDirectoryIntoMapAsync(_options.UserDirectory, userById, cancellationToken).ConfigureAwait(false);

        var mergedById = new Dictionary<string, RuleDocument>(StringComparer.OrdinalIgnoreCase);
        var layerById = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var (id, builtinRule) in builtinById)
        {
            mergedById[id] = builtinRule with { ConflictWith = null };
            layerById[id] = 1;
        }

        foreach (var (id, wsRule) in workshopById)
        {
            mergedById[id] = wsRule with { ConflictWith = null };
            layerById[id] = 2;
        }

        foreach (var (id, userRule) in userById)
        {
            mergedById[id] = userRule with { ConflictWith = null };
            layerById[id] = 3;
        }

        // Order precedence: User/Workshop rules ahead of uncustomized Builtin seed rules,
        // then Priority DESC, then layer DESC (user > workshop > builtin), then Id ASC.
        var ordered = mergedById.Values
            .OrderByDescending(r => layerById.GetValueOrDefault(r.Id, 0) >= 2 ? 1 : 0)
            .ThenByDescending(static r => r.Priority)
            .ThenByDescending(r => layerById.GetValueOrDefault(r.Id, 0))
            .ThenBy(static r => r.Id, StringComparer.Ordinal)
            .ToArray();

        // Detect domain conflicts across enabled rules: keep lower-precedence conflicting rules visible
        // in the snapshot, but mark them disabled and annotate ConflictWith = winning rule's title.
        var claimedDomains = new Dictionary<string, RuleDocument>(StringComparer.OrdinalIgnoreCase);
        var resolvedRules = new RuleDocument[ordered.Length];

        for (var i = 0; i < ordered.Length; i++)
        {
            var rule = ordered[i];
            if (!rule.Enabled || rule.Match?.Domains is not { Count: > 0 })
            {
                resolvedRules[i] = rule;
                continue;
            }

            var primaryDomain = NormalizeDomainToken(rule.Match.Domains[0]);
            RuleDocument? conflictWinner = null;
            if (!string.IsNullOrEmpty(primaryDomain) && claimedDomains.TryGetValue(primaryDomain, out var existingWinner))
            {
                conflictWinner = existingWinner;
            }

            if (conflictWinner is not null)
            {
                var winnerLabel = !string.IsNullOrWhiteSpace(conflictWinner.Metadata?.Title)
                    ? conflictWinner.Metadata.Title
                    : conflictWinner.Id;
                resolvedRules[i] = rule with
                {
                    Enabled = false,
                    ConflictWith = winnerLabel
                };
            }
            else
            {
                resolvedRules[i] = rule;
                foreach (var rawDomain in rule.Match.Domains)
                {
                    var normalized = NormalizeDomainToken(rawDomain);
                    if (!string.IsNullOrEmpty(normalized))
                    {
                        claimedDomains.TryAdd(normalized, rule);
                    }
                }
            }
        }

        // Present in UI ordered by Priority DESC, Enabled DESC, Id ASC
        var sortedRules = resolvedRules
            .OrderByDescending(static r => r.Priority)
            .ThenByDescending(r => layerById.GetValueOrDefault(r.Id, 0))
            .ThenBy(static r => r.Id, StringComparer.Ordinal)
            .ToArray();

        var geositePatterns = await ResolveGeositePatternsAsync(sortedRules, cancellationToken).ConfigureAwait(false);
        var trie = DomainTrie.Build(sortedRules, geositePatterns);
        var nextVersion = Interlocked.Increment(ref _versionCounter);
        var nextSnapshot = new RuleSnapshot(nextVersion, DateTimeOffset.UtcNow, sortedRules, trie);

        Interlocked.Exchange(ref _currentSnapshot, nextSnapshot);
        return nextSnapshot;
    }

    private static string NormalizeDomainToken(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var trimmed = raw.Trim().TrimEnd('.').ToLowerInvariant();
        return trimmed.StartsWith("full:", StringComparison.Ordinal) ? trimmed[5..] : trimmed;
    }

    private async Task<Dictionary<string, IReadOnlyList<string>>?> ResolveGeositePatternsAsync(
        RuleDocument[] rules,
        CancellationToken cancellationToken)
    {
        HashSet<string>? codes = null;
        foreach (var rule in rules)
        {
            if (!rule.Enabled || rule.Match?.GeositeCodes is not { Length: > 0 })
            {
                continue;
            }

            foreach (var raw in rule.Match.GeositeCodes)
            {
                if (!string.IsNullOrWhiteSpace(raw))
                {
                    codes ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    codes.Add(raw.Trim());
                }
            }
        }

        if (codes is null || codes.Count == 0)
        {
            return null;
        }

        var result = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var code in codes)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (_metaRulesClient is not null)
            {
                var parsed = await _metaRulesClient.GetDomainsAsync(code, forceRefresh: false, cancellationToken).ConfigureAwait(false);
                if (parsed.Patterns.Count > 0)
                {
                    result[code] = parsed.Patterns;
                }
            }
            else if (!string.IsNullOrWhiteSpace(_options.GeositeCacheDirectory))
            {
                var cacheFile = Path.Combine(_options.GeositeCacheDirectory, $"{code.ToLowerInvariant()}.list");
                if (File.Exists(cacheFile))
                {
                    var content = await File.ReadAllTextAsync(cacheFile, cancellationToken).ConfigureAwait(false);
                    var parsed = MetaRulesDatClient.ParseList(content);
                    if (parsed.Patterns.Count > 0)
                    {
                        result[code] = parsed.Patterns;
                    }
                }
            }
        }

        return result;
    }

    private static async Task LoadDirectoryIntoMapAsync(
        string directory,
        Dictionary<string, RuleDocument> target,
        CancellationToken cancellationToken)
    {
        if (!Directory.Exists(directory))
        {
            return;
        }

        var files = Directory.GetFiles(directory, "rule_*.json", SearchOption.TopDirectoryOnly);
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);

        foreach (var filePath in files)
        {
            cancellationToken.ThrowIfCancellationRequested();

            await using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 4096,
                useAsync: true);

            var rule = await JsonSerializer.DeserializeAsync(
                stream,
                FragMirageJsonContext.Default.RuleDocument,
                cancellationToken).ConfigureAwait(false);

            if (rule is null || string.IsNullOrWhiteSpace(rule.Id))
            {
                continue;
            }

            // Gate 5: Reject any rule with CRLF/header/cookie injection in PathTransforms
            if (!PathTransformValidator.ValidateRule(rule, out _))
            {
                continue;
            }

            target[rule.Id] = rule;
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best-effort cleanup of temp file
        }
    }

    public void Dispose()
    {
        _writeLock.Dispose();
    }
}
