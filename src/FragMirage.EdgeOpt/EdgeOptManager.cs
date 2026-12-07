using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using FragMirage.Contracts.Serialization;

namespace FragMirage.EdgeOpt;

/// <summary>
/// Manages CDN edge IP pools across Anycast CIDR and GeoDNS ECS pipelines, providing O(1) best-IP
/// lookup, automatic failover on connection failure, and background periodic refresh.
/// </summary>
public sealed class EdgeOptManager : IEdgeOptimizer, IDisposable
{
    private readonly AnycastCidrScanner _cidrScanner;
    private readonly GeoDnsEcsCollector _geoDnsCollector;
    private readonly IEndpointProber _prober;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _failureCooldown;
    private readonly ITelemetrySink? _telemetrySink;
    private readonly ConcurrentDictionary<string, PoolState> _pools = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, IPAddress[]> _cleanDohDomainCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _cleanDohInFlight = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _cleanDohAttempted = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _cleanDohWarmupDomains = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _backgroundCts;
    private Task? _backgroundTask;

    public EdgeOptManager(
        AnycastCidrScanner cidrScanner,
        GeoDnsEcsCollector geoDnsCollector,
        IEndpointProber prober,
        TimeProvider? timeProvider = null,
        TimeSpan? failureCooldown = null,
        ITelemetrySink? telemetrySink = null)
    {
        _cidrScanner = cidrScanner ?? throw new ArgumentNullException(nameof(cidrScanner));
        _geoDnsCollector = geoDnsCollector ?? throw new ArgumentNullException(nameof(geoDnsCollector));
        _prober = prober ?? throw new ArgumentNullException(nameof(prober));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _failureCooldown = failureCooldown ?? TimeSpan.FromMinutes(5);
        _telemetrySink = telemetrySink;
    }

    public void LoadPoolDefinitionsFromDirectory(string poolsDirectory)
    {
        if (string.IsNullOrWhiteSpace(poolsDirectory) || !Directory.Exists(poolsDirectory))
        {
            return;
        }

        foreach (var file in Directory.GetFiles(poolsDirectory, "*.json", SearchOption.TopDirectoryOnly))
        {
            try
            {
                var json = File.ReadAllText(file);
                var def = JsonSerializer.Deserialize(json, FragMirageJsonContext.Default.EdgePoolDefinition);
                if (def is not null && !string.IsNullOrWhiteSpace(def.PoolKey))
                {
                    RegisterPool(def);
                }
            }
            catch
            {
                // Skip malformed pool file
            }
        }
    }

    public CdnVendor GetPoolVendor(string poolKey)
    {
        if (string.IsNullOrWhiteSpace(poolKey) || !_pools.TryGetValue(poolKey, out var state))
        {
            return CdnVendor.None;
        }

        return state.Definition.Vendor;
    }

    public bool UnregisterPool(string poolKey)
    {
        if (string.IsNullOrWhiteSpace(poolKey))
        {
            return false;
        }

        return _pools.TryRemove(poolKey, out _);
    }

    public void RegisterPool(EdgePoolDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        if (string.IsNullOrWhiteSpace(definition.PoolKey))
        {
            throw new ArgumentException("PoolKey must not be empty.", nameof(definition));
        }

        // Gate 3: Enforce compiled-in CdnVendor ASN supernet fence on all declared SeedIps, StaticFallbackIps, and Cidrs
        var sanitized = SanitizeDefinitionForVendor(definition);

        _pools.AddOrUpdate(
            sanitized.PoolKey,
            _ => new PoolState(sanitized),
            (_, existing) =>
            {
                existing.MergeDefinition(sanitized);
                return existing;
            });
    }

    private EdgePoolDefinition SanitizeDefinitionForVendor(EdgePoolDefinition definition)
    {
        if (definition.Vendor == CdnVendor.None)
        {
            return definition;
        }

        Action<string> reportViolation = msg =>
        {
            _telemetrySink?.Publish(new TelemetryEventDto
            {
                Kind = TelemetryEventKind.Log,
                Message = $"[Pool:{definition.PoolKey}] {msg}"
            });
        };

        var allowedSeeds = CdnVendorTrustBaseline.FilterAllowedIps(definition.Vendor, definition.SeedIps, reportViolation);
        var allowedFallbacks = CdnVendorTrustBaseline.FilterAllowedIps(definition.Vendor, definition.StaticFallbackIps, reportViolation);
        var allowedCidrs = CdnVendorTrustBaseline.FilterAllowedCidrs(definition.Vendor, definition.Cidrs, reportViolation);

        return definition with
        {
            SeedIps = allowedSeeds,
            StaticFallbackIps = allowedFallbacks,
            Cidrs = allowedCidrs
        };
    }

    private IReadOnlyList<IPAddress> FilterCandidatesByVendorFence(
        string poolKey,
        CdnVendor vendor,
        IReadOnlyList<IPAddress> candidates)
    {
        if (vendor == CdnVendor.None || candidates.Count == 0)
        {
            return candidates;
        }

        var filtered = new List<IPAddress>(candidates.Count);
        foreach (var ip in candidates)
        {
            if (CdnVendorTrustBaseline.IsIpAllowedForVendor(vendor, ip))
            {
                filtered.Add(ip);
            }
            else
            {
                _telemetrySink?.Publish(new TelemetryEventDto
                {
                    Kind = TelemetryEventKind.Log,
                    TargetIp = ip.ToString(),
                    Message = $"[Pool:{poolKey}][Security][Gate3] Dropped out-of-fence candidate IP '{ip}' for vendor {vendor}."
                });
            }
        }

        return filtered;
    }

    public void SyncPoolsFromRules(IReadOnlyList<RuleDocument> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        foreach (var rule in rules)
        {
            if (rule is null ||
                !rule.Enabled ||
                rule.IpOptimization is null ||
                !rule.IpOptimization.Enabled ||
                string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey))
            {
                continue;
            }

            var probeHost = SelectProbeHost(rule);
            RegisterPool(new EdgePoolDefinition
            {
                PoolKey = rule.IpOptimization.PoolKey,
                Provider = rule.IpOptimization.Provider,
                ProbeCname = rule.IpOptimization.ProbeCname,
                ProbeHost = probeHost,
                StaticFallbackIps = rule.IpOptimization.StaticFallbackIps ?? [],
                VerifyUpstreamCert = rule.Connection?.MirageOptions?.VerifyUpstreamCert ?? true
            });

            if (rule.IpOptimization.Provider == IpOptimizationProvider.CleanDoh && rule.Match?.Domains is { Count: > 0 })
            {
                foreach (var rawDomain in rule.Match.Domains)
                {
                    if (!string.IsNullOrWhiteSpace(rawDomain) && !rawDomain.StartsWith("*.", StringComparison.Ordinal))
                    {
                        var cleanDomain = rawDomain.Trim().TrimEnd('.');
                        // Skip warming ProbeHost directly when ProbeCname overrides it (e.g. www.pixiv.net -> www.pixiv.net.cdn.cloudflare.net)
                        if (!string.IsNullOrWhiteSpace(probeHost) &&
                            !string.IsNullOrWhiteSpace(rule.IpOptimization.ProbeCname) &&
                            string.Equals(cleanDomain, probeHost, StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(cleanDomain, rule.IpOptimization.ProbeCname.Trim().TrimEnd('.'), StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        _cleanDohWarmupDomains[cleanDomain] = 0;
                    }
                }
            }
        }
    }

    public IPAddress? GetBestIp(string poolKey)
    {
        if (string.IsNullOrWhiteSpace(poolKey) || !_pools.TryGetValue(poolKey, out var state))
        {
            return null;
        }

        return state.GetBestIp(_timeProvider.GetUtcNow());
    }

    public IPAddress? GetBestIpForDomain(string poolKey, string? domain)
    {
        if (string.IsNullOrWhiteSpace(poolKey) || !_pools.TryGetValue(poolKey, out var state))
        {
            return null;
        }

        var now = _timeProvider.GetUtcNow();
        if (state.Definition.Provider != IpOptimizationProvider.CleanDoh || string.IsNullOrWhiteSpace(domain))
        {
            return state.GetBestIp(now);
        }

        var host = domain.Trim().TrimEnd('.');
        var probeCname = state.Definition.ProbeCname?.Trim().TrimEnd('.');
        var probeHost = state.Definition.ProbeHost?.Trim().TrimEnd('.');

        // Primary probe host / CNAME always uses the pool's scored & filtered best IP first
        if (string.Equals(host, probeHost, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(host, probeCname, StringComparison.OrdinalIgnoreCase))
        {
            return state.GetBestIp(now);
        }

        if (_cleanDohDomainCache.TryGetValue(host, out var cached) && cached.Length > 0)
        {
            foreach (var ip in cached)
            {
                if (!state.IsDemoted(ip, now))
                {
                    return ip;
                }
            }

            return state.GetBestIp(now) ?? cached[0];
        }

        TriggerBackgroundCleanDohResolve(host);

        if (_cleanDohAttempted.TryGetValue(host, out var attemptedAt) &&
            (now - attemptedAt) < TimeSpan.FromMinutes(2))
        {
            return state.GetBestIp(now);
        }

        return null;
    }

    public bool IsDomainResolutionPending(string poolKey, string? domain)
    {
        if (string.IsNullOrWhiteSpace(poolKey) ||
            string.IsNullOrWhiteSpace(domain) ||
            !_pools.TryGetValue(poolKey, out var state) ||
            state.Definition.Provider != IpOptimizationProvider.CleanDoh)
        {
            return false;
        }

        var host = domain.Trim().TrimEnd('.');
        if (_cleanDohDomainCache.TryGetValue(host, out var cached) && cached.Length > 0)
        {
            return false;
        }

        if (_cleanDohAttempted.TryGetValue(host, out var attemptedAt) &&
            (_timeProvider.GetUtcNow() - attemptedAt) < TimeSpan.FromMinutes(2))
        {
            return false;
        }

        return _cleanDohInFlight.ContainsKey(host);
    }

    private void TriggerBackgroundCleanDohResolve(string host)
    {
        if (!_cleanDohInFlight.TryAdd(host, 0))
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                var resolved = await _geoDnsCollector.CollectCleanDohAsync(host, cts.Token).ConfigureAwait(false);
                if (resolved.Count > 0)
                {
                    _cleanDohDomainCache[host] = resolved.ToArray();
                }
            }
            catch
            {
                // Ignore transient DoH errors; fallback applies once marked attempted
            }
            finally
            {
                _cleanDohAttempted[host] = _timeProvider.GetUtcNow();
                _cleanDohInFlight.TryRemove(host, out _);
            }
        });
    }

    public IReadOnlyList<EdgeEndpointScore> GetTopEndpoints(string poolKey, int count = 4)
    {
        if (string.IsNullOrWhiteSpace(poolKey) || count <= 0 || !_pools.TryGetValue(poolKey, out var state))
        {
            return [];
        }

        var snapshot = state.Endpoints;
        return snapshot.Count <= count ? snapshot : snapshot.Take(count).ToArray();
    }

    public IReadOnlyList<EdgePoolStatus> GetAllPools()
    {
        var now = _timeProvider.GetUtcNow();
        return _pools.Values
            .OrderBy(static p => p.Definition.PoolKey, StringComparer.OrdinalIgnoreCase)
            .Select(p => p.ToStatus(now))
            .ToArray();
    }

    public void ReportFailure(string poolKey, IPAddress failedIp)
    {
        ArgumentNullException.ThrowIfNull(failedIp);
        if (string.IsNullOrWhiteSpace(poolKey) || !_pools.TryGetValue(poolKey, out var state))
        {
            return;
        }

        state.Demote(failedIp, _timeProvider.GetUtcNow().Add(_failureCooldown));
    }

    public async Task<EdgePoolStatus> RefreshPoolAsync(string poolKey, CancellationToken cancellationToken = default)
    {
        if (!_pools.TryGetValue(poolKey, out var state))
        {
            return new EdgePoolStatus
            {
                PoolKey = poolKey,
                Provider = IpOptimizationProvider.None
            };
        }

        await state.RefreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            state.IsRefreshing = true;
            var def = state.Definition;
            var rawCandidates = new List<IPAddress>();

            // 1. Always include curated SeedIps first
            rawCandidates.AddRange(ParseStaticIps(def.SeedIps));

            // 2. Dynamic discovery (CidrAnycast, GeoDnsEcs, or CleanDoh)
            if (def.Provider == IpOptimizationProvider.CidrAnycast)
            {
                IReadOnlyList<Ipv4Cidr> cidrs = def.Cidrs is { Count: > 0 }
                    ? AnycastCidrScanner.ParseCidrs(def.Cidrs)
                    : [];

                // Only fetch UpstreamCidrListUrl if no local CIDRs are embedded (avoids blocking on GitHub raw timeout)
                if (cidrs.Count == 0 && !string.IsNullOrWhiteSpace(def.UpstreamCidrListUrl))
                {
                    cidrs = await AnycastCidrScanner.FetchUpstreamCidrsAsync(
                        def.UpstreamCidrListUrl,
                        _geoDnsCollector.SharedHttpClient,
                        def.ThirdOctetMod4Filter,
                        cancellationToken).ConfigureAwait(false);
                }

                if (cidrs.Count == 0)
                {
                    cidrs = _cidrScanner.ResolveCidrsForPool(def.PoolKey);
                }

                rawCandidates.AddRange(AnycastCidrScanner.Sample(
                    cidrs,
                    sampleCount: 64,
                    thirdOctetMod4Filter: def.ThirdOctetMod4Filter));
            }
            else if (def.Provider == IpOptimizationProvider.GeoDnsEcs)
            {
                var probeDomains = def.EcsProbeDomains is { Count: > 0 }
                    ? def.EcsProbeDomains
                    : (!string.IsNullOrWhiteSpace(def.ProbeCname) ? [def.ProbeCname] : Array.Empty<string>());

                foreach (var domain in probeDomains)
                {
                    var collected = await _geoDnsCollector.CollectAsync(domain, cancellationToken).ConfigureAwait(false);
                    rawCandidates.AddRange(collected);
                }
            }
            else if (def.Provider == IpOptimizationProvider.CleanDoh)
            {
                var targetDomains = def.EcsProbeDomains is { Count: > 0 }
                    ? def.EcsProbeDomains
                    : (!string.IsNullOrWhiteSpace(def.ProbeCname)
                        ? [def.ProbeCname]
                        : (!string.IsNullOrWhiteSpace(def.ProbeHost) ? [def.ProbeHost] : Array.Empty<string>()));

                foreach (var domain in targetDomains)
                {
                    var resolved = await _geoDnsCollector.CollectCleanDohAsync(domain, cancellationToken).ConfigureAwait(false);
                    if (resolved.Count > 0)
                    {
                        _cleanDohDomainCache[domain.Trim().TrimEnd('.')] = resolved.ToArray();
                    }

                    rawCandidates.AddRange(resolved);
                }

                // Also include static fallback seed IPs so unicast sites remain reachable even if DoH fails
                rawCandidates.AddRange(ParseStaticIps(def.StaticFallbackIps));
            }
            else
            {
                rawCandidates.AddRange(ParseStaticIps(def.StaticFallbackIps));
            }

            if (rawCandidates.Count == 0 && def.StaticFallbackIps is { Count: > 0 })
            {
                rawCandidates.AddRange(ParseStaticIps(def.StaticFallbackIps));
            }

            // 3. Mandatory ExcludeCidrs blacklist filter + Gate 3 CdnVendor ASN supernet fence + deduplication
            var excludeMatcher = def.ExcludeCidrs is { Count: > 0 }
                ? new CidrMatcher(def.ExcludeCidrs)
                : CidrMatcher.Empty;
            var filteredByExclude = excludeMatcher.FilterExcluded(rawCandidates);
            var candidates = FilterCandidatesByVendorFence(def.PoolKey, def.Vendor, filteredByExclude);

            var probeHost = def.ProbeHost
                ?? def.ProbeCname
                ?? (def.EcsProbeDomains is { Count: > 0 } ? def.EcsProbeDomains[0] : null)
                ?? string.Empty;
            var scored = await _prober.ProbeAsync(candidates, probeHost, def.VerifyUpstreamCert, cancellationToken)
                .ConfigureAwait(false);

            if (scored.Count == 0)
            {
                var fallbackList = FilterCandidatesByVendorFence(
                    def.PoolKey,
                    def.Vendor,
                    excludeMatcher.FilterExcluded(
                        ParseStaticIps(def.SeedIps).Concat(ParseStaticIps(def.StaticFallbackIps))));
                if (fallbackList.Count > 0)
                {
                    var now = _timeProvider.GetUtcNow();
                    scored = fallbackList
                        .Select(ip => new EdgeEndpointScore
                        {
                            IpAddress = ip.ToString(),
                            RttMs = 999,
                            TtfbMs = 999,
                            Score = 999,
                            MeasuredAt = now
                        })
                        .ToArray();
                }
            }

            state.UpdateEndpoints(scored, _timeProvider.GetUtcNow());
            return state.ToStatus(_timeProvider.GetUtcNow());
        }
        finally
        {
            state.IsRefreshing = false;
            state.RefreshLock.Release();
        }
    }

    public void StartBackgroundRefresh(TimeSpan interval, CancellationToken cancellationToken = default)
    {
        if (interval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(interval), "Refresh interval must be positive.");
        }

        if (_backgroundTask is not null && !_backgroundTask.IsCompleted)
        {
            return;
        }

        _backgroundCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var ct = _backgroundCts.Token;

        _backgroundTask = Task.Run(async () =>
        {
            // Kick off an immediate initial refresh on startup instead of waiting a full interval
            await RefreshAllPoolsOnceAsync(ct).ConfigureAwait(false);

            using var timer = new PeriodicTimer(interval);
            try
            {
                while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                {
                    await RefreshAllPoolsOnceAsync(ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Graceful stop
            }
        }, ct);
    }

    private async Task RefreshAllPoolsOnceAsync(CancellationToken ct)
    {
        foreach (var domain in _cleanDohWarmupDomains.Keys)
        {
            if (ct.IsCancellationRequested)
            {
                break;
            }

            try
            {
                var resolved = await _geoDnsCollector.CollectCleanDohAsync(domain, ct).ConfigureAwait(false);
                if (resolved.Count > 0)
                {
                    _cleanDohDomainCache[domain] = resolved.ToArray();
                }

                _cleanDohAttempted[domain] = _timeProvider.GetUtcNow();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Best-effort warmup per domain
            }
        }

        foreach (var poolKey in _pools.Keys)
        {
            if (ct.IsCancellationRequested)
            {
                break;
            }

            try
            {
                await RefreshPoolAsync(poolKey, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Keep background loop resilient to individual pool failures
            }
        }
    }

    public async Task StopBackgroundRefreshAsync()
    {
        if (_backgroundCts is not null)
        {
            await _backgroundCts.CancelAsync().ConfigureAwait(false);
        }

        if (_backgroundTask is not null)
        {
            try
            {
                await _backgroundTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected
            }
        }

        _backgroundCts?.Dispose();
        _backgroundCts = null;
        _backgroundTask = null;
    }

    /// <summary>
    /// Manual deep bandwidth probe strictly capped at 2MB (Range: bytes=0-2097151) so user bandwidth is never wasted.
    /// </summary>
    public static async Task<double?> ProbeBandwidthMbpsAsync(
        IDaemonSocketFactory socketFactory,
        IPAddress candidateIp,
        string bandwidthProbeUrl,
        CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(bandwidthProbeUrl, UriKind.Absolute, out var uri))
        {
            return null;
        }

        const long maxRangeBytes = 2_097_151; // 2MB cap (0..2097151 inclusive)
        using var handler = socketFactory.CreateHttpHandler(
            connectTimeout: TimeSpan.FromSeconds(4),
            overrideConnectIp: candidateIp);
        using var client = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(8)
        };

        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.Range = new RangeHeaderValue(0, maxRangeBytes);

        var sw = Stopwatch.StartNew();
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var buf = new byte[32768];
        long totalRead = 0;
        while (totalRead <= maxRangeBytes)
        {
            var n = await stream.ReadAsync(buf, cancellationToken).ConfigureAwait(false);
            if (n <= 0)
            {
                break;
            }

            totalRead += n;
        }

        sw.Stop();
        if (totalRead == 0 || sw.Elapsed.TotalSeconds <= 0)
        {
            return null;
        }

        return Math.Round((totalRead * 8.0) / (sw.Elapsed.TotalSeconds * 1_000_000.0), 2);
    }

    private static string? SelectProbeHost(RuleDocument rule)
    {
        var probeCname = rule.IpOptimization.ProbeCname?.Trim().TrimEnd('.');
        if (!string.IsNullOrWhiteSpace(probeCname) && !IsCdnAliasDomain(probeCname))
        {
            return probeCname;
        }

        foreach (var domain in rule.Match.Domains)
        {
            if (!string.IsNullOrWhiteSpace(domain) && !domain.StartsWith("*.", StringComparison.Ordinal))
            {
                return domain.Trim().TrimEnd('.');
            }
        }

        return probeCname;
    }

    private static bool IsCdnAliasDomain(string host)
    {
        return host.EndsWith(".cdn.cloudflare.net", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".edgekey.net", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".akamaiedge.net", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".edgesuite.net", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".fastly.net", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".cloudfront.net", StringComparison.OrdinalIgnoreCase);
    }

    private static IReadOnlyList<IPAddress> ParseStaticIps(IReadOnlyList<string>? rawIps)
    {
        if (rawIps is not { Count: > 0 })
        {
            return [];
        }

        var list = new List<IPAddress>(rawIps.Count);
        foreach (var raw in rawIps)
        {
            if (IPAddress.TryParse(raw, out var ip))
            {
                list.Add(ip);
            }
        }

        return list;
    }

    public void Dispose()
    {
        _backgroundCts?.Cancel();
        _backgroundCts?.Dispose();

        foreach (var pool in _pools.Values)
        {
            pool.RefreshLock.Dispose();
        }
    }

    private sealed class PoolState
    {
        private readonly ConcurrentDictionary<string, DateTimeOffset> _demotedUntil = new(StringComparer.Ordinal);
        private IReadOnlyList<EdgeEndpointScore> _endpoints = [];
        private IPAddress[] _parsedIps = [];

        public PoolState(EdgePoolDefinition definition)
        {
            Definition = definition;
            SeedInitialIpsIfEmpty();
        }

        public EdgePoolDefinition Definition { get; private set; }
        public SemaphoreSlim RefreshLock { get; } = new(1, 1);
        public DateTimeOffset? LastRefreshedAt { get; private set; }
        public volatile bool IsRefreshing;

        public IReadOnlyList<EdgeEndpointScore> Endpoints => Volatile.Read(ref _endpoints);

        public void MergeDefinition(EdgePoolDefinition incoming)
        {
            Definition = Definition with
            {
                Vendor = incoming.Vendor != CdnVendor.None ? incoming.Vendor : Definition.Vendor,
                Provider = incoming.Provider != IpOptimizationProvider.None ? incoming.Provider : Definition.Provider,
                SeedIps = incoming.SeedIps is { Count: > 0 } ? incoming.SeedIps : Definition.SeedIps,
                Cidrs = incoming.Cidrs is { Count: > 0 } ? incoming.Cidrs : Definition.Cidrs,
                UpstreamCidrListUrl = !string.IsNullOrWhiteSpace(incoming.UpstreamCidrListUrl) ? incoming.UpstreamCidrListUrl : Definition.UpstreamCidrListUrl,
                ThirdOctetMod4Filter = incoming.ThirdOctetMod4Filter ?? Definition.ThirdOctetMod4Filter,
                ExcludeCidrs = incoming.ExcludeCidrs is { Count: > 0 } ? incoming.ExcludeCidrs : Definition.ExcludeCidrs,
                EcsProbeDomains = incoming.EcsProbeDomains is { Count: > 0 } ? incoming.EcsProbeDomains : Definition.EcsProbeDomains,
                ProbeCname = !string.IsNullOrWhiteSpace(incoming.ProbeCname) ? incoming.ProbeCname : Definition.ProbeCname,
                ProbeHost = !string.IsNullOrWhiteSpace(incoming.ProbeHost) ? incoming.ProbeHost : Definition.ProbeHost,
                StaticFallbackIps = incoming.StaticFallbackIps is { Count: > 0 } ? incoming.StaticFallbackIps : Definition.StaticFallbackIps,
                BandwidthProbeUrl = !string.IsNullOrWhiteSpace(incoming.BandwidthProbeUrl) ? incoming.BandwidthProbeUrl : Definition.BandwidthProbeUrl,
                VerifyUpstreamCert = incoming.VerifyUpstreamCert
            };

            SeedInitialIpsIfEmpty();
        }

        private void SeedInitialIpsIfEmpty()
        {
            if (Volatile.Read(ref _parsedIps).Length > 0)
            {
                return;
            }

            var rawSeeds = new List<IPAddress>();
            rawSeeds.AddRange(ParseStaticIps(Definition.SeedIps));
            rawSeeds.AddRange(ParseStaticIps(Definition.StaticFallbackIps));

            if (rawSeeds.Count == 0)
            {
                return;
            }

            var excludeMatcher = Definition.ExcludeCidrs is { Count: > 0 }
                ? new CidrMatcher(Definition.ExcludeCidrs)
                : CidrMatcher.Empty;
            var filtered = excludeMatcher.FilterExcluded(rawSeeds);
            if (filtered.Count > 0)
            {
                Volatile.Write(ref _parsedIps, filtered.ToArray());
            }
        }

        public void UpdateEndpoints(IReadOnlyList<EdgeEndpointScore> scored, DateTimeOffset refreshedAt)
        {
            var ips = new List<IPAddress>(scored.Count);
            foreach (var entry in scored)
            {
                if (IPAddress.TryParse(entry.IpAddress, out var ip))
                {
                    ips.Add(ip);
                }
            }

            _demotedUntil.Clear();
            Volatile.Write(ref _endpoints, scored);
            Volatile.Write(ref _parsedIps, ips.ToArray());
            LastRefreshedAt = refreshedAt;
        }

        public void Demote(IPAddress ip, DateTimeOffset until)
        {
            _demotedUntil[ip.ToString()] = until;
        }

        public bool IsDemoted(IPAddress ip, DateTimeOffset now)
            => _demotedUntil.TryGetValue(ip.ToString(), out var until) && until > now;

        public IPAddress? GetBestIp(DateTimeOffset now)
        {
            var ips = Volatile.Read(ref _parsedIps);
            if (ips.Length == 0)
            {
                return null;
            }

            foreach (var ip in ips)
            {
                var key = ip.ToString();
                if (!_demotedUntil.TryGetValue(key, out var demotedUntil) || now >= demotedUntil)
                {
                    return ip;
                }
            }

            // All endpoints are currently demoted: fall back to the one whose cooldown expires earliest
            IPAddress bestFallback = ips[0];
            var earliestExpiry = DateTimeOffset.MaxValue;
            foreach (var ip in ips)
            {
                if (_demotedUntil.TryGetValue(ip.ToString(), out var expiry) && expiry < earliestExpiry)
                {
                    earliestExpiry = expiry;
                    bestFallback = ip;
                }
            }

            return bestFallback;
        }

        public EdgePoolStatus ToStatus(DateTimeOffset now)
        {
            return new EdgePoolStatus
            {
                PoolKey = Definition.PoolKey,
                Provider = Definition.Provider,
                ActiveBestIp = GetBestIp(now)?.ToString(),
                TopEndpoints = Endpoints.Take(8).ToArray(),
                LastRefreshedAt = LastRefreshedAt,
                IsRefreshing = IsRefreshing
            };
        }
    }
}
