using System.Text.Json.Serialization;
using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Workshop;

public sealed record WorkshopIndexDocument
{
    public int SchemaVersion { get; init; } = 1;
    public string CommitSha { get; init; } = string.Empty;
    public DateTimeOffset GeneratedAt { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<WorkshopPoolEntry> Pools { get; init; } = [];
    public IReadOnlyList<WorkshopRuleEntry> Rules { get; init; } = [];
    public IReadOnlyList<WorkshopPackEntry> Packs { get; init; } = [];
}

public sealed record WorkshopPoolEntry
{
    public string PoolKey { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public CdnVendor Vendor { get; init; } = CdnVendor.None;
    public IpOptimizationProvider Provider { get; init; } = IpOptimizationProvider.None;
    public string Path { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
}

public sealed record WorkshopRuleEntry
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string? MutexGroup { get; init; }
    public ConnectionEngine Engine { get; init; } = ConnectionEngine.Frag;
    public IReadOnlyList<string> Tags { get; init; } = [];
    public string Path { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public RuleDependencies Dependencies { get; init; } = new();
    public IReadOnlyList<string> PoolDependencies { get; init; } = [];
    public IReadOnlyList<string> GeositeDependencies { get; init; } = [];
    public DateTimeOffset UpdatedAt { get; init; } = DateTimeOffset.UtcNow;

    [JsonIgnore]
    public IReadOnlyList<string> EffectivePoolDependencies =>
        PoolDependencies is { Count: > 0 } ? PoolDependencies : (Dependencies?.Pools ?? []);

    [JsonIgnore]
    public IReadOnlyList<string> EffectiveGeositeDependencies =>
        GeositeDependencies is { Count: > 0 } ? GeositeDependencies : (Dependencies?.Geosites ?? []);
}

public sealed record WorkshopPackEntry
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> Tags { get; init; } = [];
    public IReadOnlyList<string> RuleIds { get; init; } = [];
    public IReadOnlyList<string> Rules { get; init; } = [];

    [JsonIgnore]
    public IReadOnlyList<string> EffectiveRuleIds =>
        Rules is { Count: > 0 } ? Rules : (RuleIds ?? []);
}

public sealed record WorkshopStateDocument
{
    public Dictionary<string, InstalledWorkshopRuleRecord> InstalledRules { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, InstalledWorkshopPoolRecord> InstalledPools { get; init; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed record InstalledWorkshopRuleRecord
{
    public string RuleId { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public string CommitSha { get; init; } = string.Empty;
    public IReadOnlyList<string> PoolKeys { get; init; } = [];
    public DateTimeOffset InstalledAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record InstalledWorkshopPoolRecord
{
    public string PoolKey { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public string CommitSha { get; init; } = string.Empty;
    public int RefCount { get; init; }
    public DateTimeOffset InstalledAt { get; init; } = DateTimeOffset.UtcNow;
}

// IPC DTOs exposed by Daemon to App
public sealed record WorkshopRuleViewDto
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string? MutexGroup { get; init; }
    public ConnectionEngine Engine { get; init; } = ConnectionEngine.Frag;
    public IReadOnlyList<string> Tags { get; init; } = [];
    public IReadOnlyList<string> PoolKeys { get; init; } = [];
    public IReadOnlyList<string> GeositeCodes { get; init; } = [];
    public string Sha256 { get; init; } = string.Empty;
    public bool Installed { get; init; }
    public bool UpdateAvailable { get; init; }
    public string? InstalledSha256 { get; init; }
}

public sealed record WorkshopPackViewDto
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> Tags { get; init; } = [];
    public IReadOnlyList<string> RuleIds { get; init; } = [];
    public int InstalledCount { get; init; }
    public int TotalCount { get; init; }
    public bool UpdateAvailable { get; init; }
}

public sealed record WorkshopIndexResponseDto
{
    public bool Success { get; init; }
    public string CommitSha { get; init; } = string.Empty;
    public DateTimeOffset? GeneratedAt { get; init; }
    public string? SourceMirror { get; init; }
    public IReadOnlyList<WorkshopPoolEntry> Pools { get; init; } = [];
    public IReadOnlyList<WorkshopRuleViewDto> Rules { get; init; } = [];
    public IReadOnlyList<WorkshopPackViewDto> Packs { get; init; } = [];
    public string? ErrorMessage { get; init; }
}

public sealed record WorkshopInstallRequestDto
{
    public string? RuleId { get; init; }
    public string? PackId { get; init; }
}

public sealed record WorkshopActionResultDto
{
    public bool Success { get; init; }
    public IReadOnlyList<string> InstalledRuleIds { get; init; } = [];
    public IReadOnlyList<string> UpdatedRuleIds { get; init; } = [];
    public IReadOnlyList<string> InstalledPoolKeys { get; init; } = [];
    public IReadOnlyList<string> RemovedPoolKeys { get; init; } = [];
    public string? Message { get; init; }
    public string? ErrorMessage { get; init; }
}
