using System.Text.Json;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;

namespace FragMirage.App.Services;

/// <summary>
/// Reads and merges builtin + user atomic rule_*.json files directly via System.Text.Json
/// (FragMirageJsonContext) so Rules and EdgeOpt pools are always immediately available even
/// when the background Daemon IPC pipe is offline.
/// </summary>
public sealed class LocalRulesStore
{
    private readonly IReadOnlyList<string> _builtinDirectories;
    private readonly string _userDirectory;

    public LocalRulesStore(IReadOnlyList<string>? builtinDirectories = null, string? userDirectory = null)
    {
        _builtinDirectories = builtinDirectories ?? ResolveDefaultBuiltinDirectories();
        _userDirectory = userDirectory ?? ResolveDefaultUserDirectory();
    }

    public async Task<IReadOnlyList<RuleDocument>> LoadRulesAsync(CancellationToken ct = default)
    {
        var merged = new Dictionary<string, RuleDocument>(StringComparer.OrdinalIgnoreCase);

        foreach (var dir in _builtinDirectories)
        {
            await LoadDirectoryIntoMapAsync(dir, merged, ct).ConfigureAwait(false);
        }

        // User overrides always take precedence over builtin rules with the same ID
        await LoadDirectoryIntoMapAsync(_userDirectory, merged, ct).ConfigureAwait(false);

        return merged.Values
            .OrderByDescending(static r => r.Priority)
            .ThenBy(static r => r.Id, StringComparer.Ordinal)
            .ToArray();
    }

    public async Task<IReadOnlyList<EdgePoolStatus>> LoadEdgePoolsFromRulesAsync(CancellationToken ct = default)
    {
        var pools = new Dictionary<string, EdgePoolStatus>(StringComparer.OrdinalIgnoreCase);

        // 1. Load standard pool definitions from pools/*.json
        var poolsDir = Path.Combine(AppContext.BaseDirectory, "pools");
        if (Directory.Exists(poolsDir))
        {
            foreach (var file in Directory.GetFiles(poolsDir, "*.json", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var json = await File.ReadAllTextAsync(file, ct).ConfigureAwait(false);
                    var def = JsonSerializer.Deserialize(json, FragMirageJsonContext.Default.EdgePoolDefinition);
                    if (def is not null && !string.IsNullOrWhiteSpace(def.PoolKey))
                    {
                        var seeds = def.SeedIps
                            .Take(8)
                            .Select(ip => new EdgeEndpointScore { IpAddress = ip })
                            .ToArray();
                        pools[def.PoolKey] = new EdgePoolStatus
                        {
                            PoolKey = def.PoolKey,
                            Provider = def.Provider,
                            ActiveBestIp = seeds.FirstOrDefault()?.IpAddress ?? def.ProbeHost ?? "Ready",
                            TopEndpoints = seeds
                        };
                    }
                }
                catch
                {
                    // Skip malformed pool JSON
                }
            }
        }

        // 2. Include any additional pool keys referenced by rules
        var rules = await LoadRulesAsync(ct).ConfigureAwait(false);

        foreach (var rule in rules)
        {
            if (!rule.IpOptimization.Enabled || string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey))
            {
                continue;
            }

            if (pools.ContainsKey(rule.IpOptimization.PoolKey))
            {
                continue;
            }

            var fallbackScores = rule.IpOptimization.StaticFallbackIps
                .Where(static ip => !string.IsNullOrWhiteSpace(ip))
                .Select(ip => new EdgeEndpointScore
                {
                    IpAddress = ip,
                    RttMs = 0,
                    TtfbMs = 0,
                    Score = 0
                })
                .ToArray();

            pools[rule.IpOptimization.PoolKey] = new EdgePoolStatus
            {
                PoolKey = rule.IpOptimization.PoolKey,
                Provider = rule.IpOptimization.Provider,
                ActiveBestIp = fallbackScores.FirstOrDefault()?.IpAddress ?? rule.IpOptimization.ProbeCname ?? "Pending probe",
                TopEndpoints = fallbackScores
            };
        }

        // Also load standalone pool definitions (bundled pools/ and user pools/user/)
        var poolDirs = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "pools"),
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "FragMirage",
                "pools",
                "user")
        };

        foreach (var dir in poolDirs)
        {
            if (!Directory.Exists(dir))
            {
                continue;
            }

            foreach (var file in Directory.GetFiles(dir, "*.json", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var json = await File.ReadAllTextAsync(file, ct).ConfigureAwait(false);
                    var def = JsonSerializer.Deserialize(json, FragMirageJsonContext.Default.EdgePoolDefinition);
                    if (def is null || string.IsNullOrWhiteSpace(def.PoolKey))
                    {
                        continue;
                    }

                    var seedIps = (def.SeedIps ?? [])
                        .Concat(def.StaticFallbackIps ?? [])
                        .Where(static ip => !string.IsNullOrWhiteSpace(ip))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Select(ip => new EdgeEndpointScore { IpAddress = ip })
                        .ToArray();

                    pools[def.PoolKey] = new EdgePoolStatus
                    {
                        PoolKey = def.PoolKey,
                        Provider = def.Provider,
                        ActiveBestIp = seedIps.FirstOrDefault()?.IpAddress ?? def.ProbeCname ?? "Pending probe",
                        TopEndpoints = seedIps
                    };
                }
                catch
                {
                    // Skip malformed pool JSON
                }
            }
        }

        return pools.Values
            .OrderBy(static p => p.PoolKey, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public async Task<RuleDocument> SaveUserOverrideAsync(RuleDocument rule, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(rule);
        Directory.CreateDirectory(_userDirectory);

        var normalized = rule with
        {
            Metadata = rule.Metadata with { UpdatedAt = DateTimeOffset.UtcNow }
        };

        await WriteRuleAtomicAsync(normalized, ct).ConfigureAwait(false);

        if (normalized.Enabled && !string.IsNullOrWhiteSpace(normalized.MutexGroup))
        {
            var existing = await LoadRulesAsync(ct).ConfigureAwait(false);
            foreach (var other in existing)
            {
                if (!other.Enabled ||
                    string.Equals(other.Id, normalized.Id, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(other.MutexGroup, normalized.MutexGroup, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var disabledOther = other with
                {
                    Enabled = false,
                    Metadata = other.Metadata with { UpdatedAt = DateTimeOffset.UtcNow }
                };
                await WriteRuleAtomicAsync(disabledOther, ct).ConfigureAwait(false);
            }
        }

        return normalized;
    }

    private async Task WriteRuleAtomicAsync(RuleDocument rule, CancellationToken ct)
    {
        var fileName = rule.Id.StartsWith("rule_", StringComparison.OrdinalIgnoreCase)
            ? $"{rule.Id}.json"
            : $"rule_{rule.Id}.json";
        var targetPath = Path.Combine(_userDirectory, fileName);
        var tempPath = Path.Combine(_userDirectory, $".{Guid.NewGuid():N}.tmp");

        try
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(rule, FragMirageJsonContext.Default.RuleDocument);
            await File.WriteAllBytesAsync(tempPath, bytes, ct).ConfigureAwait(false);
            File.Move(tempPath, targetPath, overwrite: true);
        }
        catch
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }

            throw;
        }
    }

    public bool DeleteUserOverride(string ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return false;
        }

        var fileName = ruleId.StartsWith("rule_", StringComparison.OrdinalIgnoreCase)
            ? $"{ruleId}.json"
            : $"rule_{ruleId}.json";
        var targetPath = Path.Combine(_userDirectory, fileName);

        if (!File.Exists(targetPath))
        {
            return false;
        }

        File.Delete(targetPath);
        return true;
    }

    private static async Task LoadDirectoryIntoMapAsync(
        string directory,
        Dictionary<string, RuleDocument> target,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            return;
        }

        var files = Directory.GetFiles(directory, "rule_*.json", SearchOption.TopDirectoryOnly);
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);

        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                await using var stream = new FileStream(
                    file,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    bufferSize: 4096,
                    useAsync: true);

                var rule = await JsonSerializer.DeserializeAsync(
                    stream,
                    FragMirageJsonContext.Default.RuleDocument,
                    ct).ConfigureAwait(false);

                if (rule is not null && !string.IsNullOrWhiteSpace(rule.Id))
                {
                    target[rule.Id] = rule;
                }
            }
            catch
            {
                // Skip malformed rule files cleanly
            }
        }
    }

    private static IReadOnlyList<string> ResolveDefaultBuiltinDirectories()
    {
        var dirs = new List<string>();

        // 1. App base directory (copied by MSBuild / publish-win-x64.ps1)
        dirs.Add(Path.Combine(AppContext.BaseDirectory, "rules", "builtin"));

        // 2. Shared ProgramData builtin rules (synced by Daemon)
        var commonData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(commonData))
        {
            dirs.Add(Path.Combine(commonData, "FragMirage", "rules", "builtin"));
        }

        return dirs;
    }

    private static string ResolveDefaultUserDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        }

        return Path.Combine(localAppData, "FragMirage", "rules", "user");
    }
}
