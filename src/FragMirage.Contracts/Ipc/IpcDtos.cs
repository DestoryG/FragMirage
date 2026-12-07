using System.Text.Json.Serialization;
using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Ipc;

[JsonConverter(typeof(JsonStringEnumConverter<IngressMode>))]
public enum IngressMode
{
    WinDivert,
    LinuxNfqueue
}

[JsonConverter(typeof(JsonStringEnumConverter<TelemetryEventKind>))]
public enum TelemetryEventKind
{
    ConnectionHit,
    RuleMatched,
    StrategyApplied,
    EdgeOptUpdated,
    EngineStateChanged,
    Log
}

public sealed record CustomDohEndpointDto
{
    public string Name { get; init; } = string.Empty;
    public string Url { get; init; } = string.Empty;
    public IReadOnlyList<string> BootstrapIps { get; init; } = [];
    public string Pool { get; init; } = "clean";
}

public sealed record DaemonConfigDto
{
    public int IpcPort { get; init; } = 28440;
    public int MirageHighPort { get; init; } = 28443;
    public int MirageHttp80Port { get; init; } = 28080;
    public string PipeName { get; init; } = "FragMirage.Ipc";
    public string DohUpstream { get; init; } = "https://cloudflare-dns.com/dns-query";
    public IReadOnlyList<string> CustomDohUpstreams { get; init; } = [];
    public IReadOnlyList<CustomDohEndpointDto> CustomDohEndpoints { get; init; } = [];
}

public sealed record DaemonStatusDto
{
    public bool IsRunning { get; init; }
    public IngressMode ActiveMode { get; init; } = IngressMode.WinDivert;
    public int LoadedRuleCount { get; init; }
    public int EnabledRuleCount { get; init; }
    public int ActiveConnections { get; init; }
    public bool RootCaInstalled { get; init; }
    public long UptimeSeconds { get; init; }
    public string Version { get; init; } = "1.0.1";
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record EngineSwitchRequest
{
    public bool Enable { get; init; }
    public IngressMode Mode { get; init; } = IngressMode.WinDivert;
}

public sealed record EngineSwitchResponse
{
    public bool Success { get; init; }
    public IngressMode ActiveMode { get; init; }
    public bool IsRunning { get; init; }
    public string? ErrorMessage { get; init; }
}

public sealed record RuleSyncRequest
{
    public string ManifestUrl { get; init; } = string.Empty;
}

public sealed record RuleSyncResultDto
{
    public bool Success { get; init; }
    public int AddedCount { get; init; }
    public int UpdatedCount { get; init; }
    public int UnchangedCount { get; init; }
    public int FailedCount { get; init; }
    public IReadOnlyList<string> UpdatedRuleIds { get; init; } = [];
    public string? ErrorMessage { get; init; }
}

public sealed record AutoTuneResponseDto
{
    public string RuleId { get; init; } = string.Empty;
    public bool Success { get; init; }
    public FragStrategy? SelectedStrategy { get; init; }
    public FakePacketMode? SelectedFakePacketMode { get; init; }
    public double? MedianTtfbMs { get; init; }
    public string? ErrorMessage { get; init; }
}

public sealed record EdgeEndpointScore
{
    public string IpAddress { get; init; } = string.Empty;
    public double RttMs { get; init; }
    public double TtfbMs { get; init; }
    public double Score { get; init; }
    public double? ThroughputMbps { get; init; }
    public DateTimeOffset MeasuredAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record EdgePoolStatus
{
    public string PoolKey { get; init; } = string.Empty;
    public IpOptimizationProvider Provider { get; init; } = IpOptimizationProvider.None;
    public string? ActiveBestIp { get; init; }
    public IReadOnlyList<EdgeEndpointScore> TopEndpoints { get; init; } = [];
    public DateTimeOffset? LastRefreshedAt { get; init; }
    public bool IsRefreshing { get; init; }
}

public sealed record CertActionResultDto
{
    public bool Success { get; init; }
    public string? Thumbprint { get; init; }
    public string? Message { get; init; }
}

public sealed record DoctorCheckItemDto
{
    public string Name { get; init; } = string.Empty;
    public bool Passed { get; init; }
    public string Detail { get; init; } = string.Empty;
    public string? Remediation { get; init; }
}

public sealed record DoctorCheckReportDto
{
    public bool AllPassed { get; init; }
    public IReadOnlyList<DoctorCheckItemDto> Items { get; init; } = [];
    public DateTimeOffset CheckedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record TelemetryEventDto
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public TelemetryEventKind Kind { get; init; } = TelemetryEventKind.ConnectionHit;
    public string? Domain { get; init; }
    public string? RuleId { get; init; }
    public ConnectionEngine? Engine { get; init; }
    public FragStrategy? Strategy { get; init; }
    public string? TargetIp { get; init; }
    public double? RttMs { get; init; }
    public string? Message { get; init; }
}

public sealed record TelemetryBatchDto
{
    public DateTimeOffset EmittedAt { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<TelemetryEventDto> Events { get; init; } = [];
}

public sealed record DohBenchmarkRequest
{
    public IReadOnlyList<string> Urls { get; init; } = [];
    public bool ApplyBestToDaemon { get; init; } = true;
}

public sealed record DohEndpointScoreDto
{
    public string Name { get; init; } = string.Empty;
    public string Url { get; init; } = string.Empty;
    public bool IsCustom { get; init; }
    public bool Reachable { get; init; }
    public double? LatencyMs { get; init; }
    public string? ErrorMessage { get; init; }
    public DateTimeOffset MeasuredAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record DohBenchmarkResultDto
{
    public IReadOnlyList<DohEndpointScoreDto> Endpoints { get; init; } = [];
    public string? BestUrl { get; init; }
    public DateTimeOffset TestedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record DnsFlushResultDto
{
    public bool Success { get; init; }
    public string Message { get; init; } = string.Empty;
}
