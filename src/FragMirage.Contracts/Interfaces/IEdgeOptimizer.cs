using System.Net;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Interfaces;

public sealed record EdgePoolDefinition
{
    public string PoolKey { get; init; } = string.Empty;
    public CdnVendor Vendor { get; init; } = CdnVendor.None;
    public IpOptimizationProvider Provider { get; init; } = IpOptimizationProvider.None;
    public IReadOnlyList<string> SeedIps { get; init; } = [];
    public IReadOnlyList<string> Cidrs { get; init; } = [];
    public string? UpstreamCidrListUrl { get; init; }
    public int? ThirdOctetMod4Filter { get; init; }
    public IReadOnlyList<string> ExcludeCidrs { get; init; } = [];
    public IReadOnlyList<string> EcsProbeDomains { get; init; } = [];
    public string? ProbeCname { get; init; }
    public string? ProbeHost { get; init; }
    public IReadOnlyList<string> StaticFallbackIps { get; init; } = [];
    public string? BandwidthProbeUrl { get; init; }
    public bool VerifyUpstreamCert { get; init; } = true;
}

public interface IEdgeOptimizer
{
    IPAddress? GetBestIp(string poolKey);
    IPAddress? GetBestIpForDomain(string poolKey, string? domain) => GetBestIp(poolKey);
    bool IsDomainResolutionPending(string poolKey, string? domain) => false;
    IReadOnlyList<EdgeEndpointScore> GetTopEndpoints(string poolKey, int count = 4);
    IReadOnlyList<EdgePoolStatus> GetAllPools();
    CdnVendor GetPoolVendor(string poolKey) => CdnVendor.None;
    void RegisterPool(EdgePoolDefinition definition);
    bool UnregisterPool(string poolKey) => false;
    void SyncPoolsFromRules(IReadOnlyList<RuleDocument> rules);
    void ReportFailure(string poolKey, IPAddress failedIp);
    Task<EdgePoolStatus> RefreshPoolAsync(string poolKey, CancellationToken cancellationToken = default);
}
