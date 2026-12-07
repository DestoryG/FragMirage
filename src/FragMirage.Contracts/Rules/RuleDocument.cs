using System.Text.Json.Serialization;

namespace FragMirage.Contracts.Rules;

public sealed record RuleDependencies
{
    public IReadOnlyList<string> Pools { get; init; } = [];
    public IReadOnlyList<string> Geosites { get; init; } = [];
}

public sealed record RuleDocument
{
    public int SchemaVersion { get; init; } = 1;
    public string Id { get; init; } = string.Empty;
    public int Priority { get; init; } = 100;
    public bool Enabled { get; init; } = true;
    public string? MutexGroup { get; init; }
    public string? ConflictWith { get; init; }
    public RuleMetadata Metadata { get; init; } = new();
    public RuleDependencies? Dependencies { get; init; }
    public RuleMatch Match { get; init; } = new();
    public QuicPolicy QuicPolicy { get; init; } = QuicPolicy.RejectIcmp;
    public IpOptimizationConfig IpOptimization { get; init; } = new();
    public ConnectionConfig Connection { get; init; } = new();

    [JsonIgnore]
    public bool IsCommunityRule =>
        string.Equals(Metadata.Author, "workshop", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Metadata.Author, "community", StringComparison.OrdinalIgnoreCase);
}

public sealed record RuleMetadata
{
    public string Title { get; init; } = string.Empty;
    public IReadOnlyList<string> Tags { get; init; } = [];
    public string Author { get; init; } = "builtin";
    public string? Warning { get; init; }
    public DateTimeOffset UpdatedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record RuleMatch
{
    public IReadOnlyList<string> Domains { get; init; } = [];
    public string[] GeositeCodes { get; init; } = [];
    public IReadOnlyList<string> Processes { get; init; } = [];
    public bool CaptureHttp80 { get; init; }
}

public sealed record IpOptimizationConfig
{
    public bool Enabled { get; init; }
    public IpOptimizationProvider Provider { get; init; } = IpOptimizationProvider.None;
    public string PoolKey { get; init; } = string.Empty;
    public string? ProbeCname { get; init; }
    public IReadOnlyList<string> StaticFallbackIps { get; init; } = [];
}

public sealed record ConnectionConfig
{
    private FragOptions _fragOptions = new();
    private MirageOptions _mirageOptions = new();

    public ConnectionEngine Engine { get; init; } = ConnectionEngine.Frag;
    public FragOptions FragOptions { get => _fragOptions; init => _fragOptions = value ?? new(); }
    public MirageOptions MirageOptions { get => _mirageOptions; init => _mirageOptions = value ?? new(); }
}

public sealed record FragOptions
{
    public FragMode Mode { get; init; } = FragMode.AutoTuned;
    public FragStrategy LockedStrategy { get; init; } = FragStrategy.L3_TcpDisorderSni;
    public FakePacketMode FakePacketMode { get; init; } = FakePacketMode.BadSum;
    public byte? CustomFakeTtl { get; init; }
    public bool FallbackToMirage { get; init; } = true;
}

public sealed record PathScopedHeaderTransform
{
    public string[] PathPatterns { get; init; } = [];
    public string[] Methods { get; init; } = ["GET", "HEAD"];
    public string? AppendUserAgent { get; init; }
    public Dictionary<string, string>? UpsertCookies { get; init; }
    public string[]? StripCookieKeys { get; init; }
    public string? AcceptLanguageOverride { get; init; }
}

public sealed record MirageOptions
{
    public MirageAction Action { get; init; } = MirageAction.Proxy;
    public string SniOverride { get; init; } = string.Empty;
    public bool FragmentUpstreamTls { get; init; }
    public UpstreamCertPolicy UpstreamCertPolicy { get; init; } = UpstreamCertPolicy.StrictTargetDomain;
    public UpstreamCertPolicy? CertPolicy { get; init; }
    public IReadOnlyList<string> AllowedCertDomains { get; init; } = [];
    public IReadOnlyList<PathScopedHeaderTransform> PathTransforms { get; init; } = [];

    [JsonIgnore]
    public UpstreamCertPolicy EffectiveCertPolicy => CertPolicy ?? UpstreamCertPolicy;
    public bool VerifyUpstreamCert { get; init; } = true;
    public string? RedirectTargetHost { get; init; }
    public string RedirectScheme { get; init; } = "https";
    public int? StaticStatusCode { get; init; }
    public string? StaticBody { get; init; }
    public IReadOnlyDictionary<string, string>? StaticHeaders { get; init; }
}

public sealed record ManifestDocument
{
    public int SchemaVersion { get; init; } = 1;
    public string Version { get; init; } = string.Empty;
    public DateTimeOffset GeneratedAt { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<ManifestRuleEntry> Rules { get; init; } = [];
}

public sealed record ManifestRuleEntry
{
    public string Id { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public string DownloadUrl { get; init; } = string.Empty;
}
