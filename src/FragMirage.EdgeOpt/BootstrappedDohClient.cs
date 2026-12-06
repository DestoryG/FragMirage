using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using FragMirage.Contracts.Interfaces;

namespace FragMirage.EdgeOpt;

public enum DohPoolKind
{
    /// <summary>
    /// Unpolluted non-ECS DoH pool for standard A/AAAA/HTTPS resolution (Cloudflare Anycast, TWNIC, IIJ).
    /// </summary>
    Clean,

    /// <summary>
    /// Dedicated RFC 7871 EDNS0 Client Subnet (ECS) DoH pool for regional CDN discovery (Quad9 ECS, OpenDNS, AdGuard, Google).
    /// Strictly excludes Cloudflare 1.1.1.1 which does not forward ECS.
    /// </summary>
    Ecs
}

public sealed record DohBootstrapEndpoint
{
    public required string Name { get; init; }
    public required Uri Url { get; init; }
    public required IReadOnlyList<IPAddress> BootstrapIps { get; init; }
    public bool UseDynamicCloudflarePool { get; init; }

    /// <summary>
    /// Optional TLS SNI override. Empty string ("") omits the SNI extension completely
    /// (proven to bypass SNI inspection on Cloudflare Anycast DoH 104.16.248.249 / 104.16.249.249).
    /// Null means send <c>Url.Host</c> with L1 TLS record splitting.
    /// </summary>
    public string? SniOverride { get; init; }

    public bool IsIpEndpoint => IPAddress.TryParse(Url.Host, out _);
}

/// <summary>
/// Self-bootstrapping, zero-system-DNS, SNI-fragmented DNS-over-HTTPS client designed to break the
/// "DNS pollution + DoH SNI blocking + SelfPortRegistry bypasses WinDivert" deadlock.
/// </summary>
public sealed class BootstrappedDohClient : IDisposable
{
    private readonly IDaemonSocketFactory? _socketFactory;
    private readonly IFragEngine? _fragEngine;
    private readonly Func<IReadOnlyList<IPAddress>>? _cloudflareDynamicIpProvider;
    private readonly Func<DohBootstrapEndpoint, byte[], CancellationToken, Task<byte[]?>>? _customTransport;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _failureCooldown;
    private readonly int _failureThreshold;

    private readonly List<EndpointRuntime> _cleanPool = [];
    private readonly List<EndpointRuntime> _ecsPool = [];
    private readonly object _poolLock = new();
    private readonly ConcurrentDictionary<string, HttpClient> _clientsByUrl = new(StringComparer.OrdinalIgnoreCase);

    public BootstrappedDohClient(
        IDaemonSocketFactory socketFactory,
        IFragEngine? fragEngine = null,
        Func<IReadOnlyList<IPAddress>>? cloudflareDynamicIpProvider = null,
        TimeProvider? timeProvider = null,
        TimeSpan? failureCooldown = null,
        int failureThreshold = 2)
        : this(
            socketFactory ?? throw new ArgumentNullException(nameof(socketFactory)),
            fragEngine,
            cloudflareDynamicIpProvider,
            customTransport: null,
            timeProvider,
            failureCooldown,
            failureThreshold)
    {
    }

    /// <summary>
    /// Internal/testing constructor allowing a deterministic mock transport without live sockets.
    /// </summary>
    public BootstrappedDohClient(
        Func<DohBootstrapEndpoint, byte[], CancellationToken, Task<byte[]?>> customTransport,
        Func<IReadOnlyList<IPAddress>>? cloudflareDynamicIpProvider = null,
        TimeProvider? timeProvider = null,
        TimeSpan? failureCooldown = null,
        int failureThreshold = 2)
        : this(
            socketFactory: null,
            fragEngine: null,
            cloudflareDynamicIpProvider,
            customTransport ?? throw new ArgumentNullException(nameof(customTransport)),
            timeProvider,
            failureCooldown,
            failureThreshold)
    {
    }

    private BootstrappedDohClient(
        IDaemonSocketFactory? socketFactory,
        IFragEngine? fragEngine,
        Func<IReadOnlyList<IPAddress>>? cloudflareDynamicIpProvider,
        Func<DohBootstrapEndpoint, byte[], CancellationToken, Task<byte[]?>>? customTransport,
        TimeProvider? timeProvider,
        TimeSpan? failureCooldown,
        int failureThreshold)
    {
        _socketFactory = socketFactory;
        _fragEngine = fragEngine;
        _cloudflareDynamicIpProvider = cloudflareDynamicIpProvider;
        _customTransport = customTransport;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _failureCooldown = failureCooldown ?? TimeSpan.FromMinutes(2);
        _failureThreshold = Math.Max(1, failureThreshold);

        SeedDefaultPools();
    }

    public IReadOnlyList<DohBootstrapEndpoint> GetPoolEndpoints(DohPoolKind pool)
    {
        lock (_poolLock)
        {
            var list = pool == DohPoolKind.Clean ? _cleanPool : _ecsPool;
            return list.Select(static r => r.Endpoint).ToArray();
        }
    }

    public void AddCustomEndpoint(
        DohPoolKind pool,
        string url,
        IReadOnlyList<IPAddress> bootstrapIps,
        string? name = null)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Invalid HTTPS DoH URL: '{url}'.", nameof(url));
        }

        var ips = bootstrapIps is { Count: > 0 }
            ? bootstrapIps
            : (IPAddress.TryParse(uri.Host, out var hostIp) ? [hostIp] : []);

        if (ips.Count == 0)
        {
            throw new ArgumentException("At least one bootstrap IP is required for a non-IP DoH endpoint.", nameof(bootstrapIps));
        }

        var endpoint = new DohBootstrapEndpoint
        {
            Name = string.IsNullOrWhiteSpace(name) ? $"Custom ({uri.Host})" : name.Trim(),
            Url = uri,
            BootstrapIps = ips
        };

        lock (_poolLock)
        {
            var target = pool == DohPoolKind.Clean ? _cleanPool : _ecsPool;
            if (!target.Any(e => string.Equals(e.Endpoint.Url.AbsoluteUri, uri.AbsoluteUri, StringComparison.OrdinalIgnoreCase)))
            {
                target.Add(new EndpointRuntime(endpoint));
            }
        }
    }

    public async Task<IReadOnlyList<IPAddress>> QueryARecordsAsync(
        string domain,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return [];
        }

        var query = DnsWireCodec.BuildStandardQuery(domain);
        var response = await QueryWireAsync(query, DohPoolKind.Clean, cancellationToken).ConfigureAwait(false);
        return response is { Length: >= 12 } ? DnsWireCodec.ParseARecords(response) : [];
    }

    public async Task<IReadOnlyList<IPAddress>> QueryEcsARecordsAsync(
        string domain,
        IPAddress clientSubnet,
        byte prefixLength = 24,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return [];
        }

        var query = DnsWireCodec.BuildQueryWithEcs(domain, clientSubnet, prefixLength);
        var response = await QueryWireAsync(query, DohPoolKind.Ecs, cancellationToken).ConfigureAwait(false);
        return response is { Length: >= 12 } ? DnsWireCodec.ParseARecords(response) : [];
    }

    /// <summary>
    /// Happy Eyeballs concurrent query: races the Top 2 healthy endpoints in the target pool,
    /// returns the first valid DNS wire response, cancels the slower request, and demotes repeatedly failing endpoints.
    /// </summary>
    public async Task<byte[]?> QueryWireAsync(
        byte[] dnsWireQuery,
        DohPoolKind pool,
        CancellationToken cancellationToken = default)
    {
        var candidates = SelectTopHealthyCandidates(pool, maxCount: 2);
        if (candidates.Count == 0)
        {
            return null;
        }

        using var raceCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var tasks = candidates
            .Select(c => ExecuteEndpointQueryAsync(c, dnsWireQuery, raceCts.Token))
            .ToList();

        while (tasks.Count > 0)
        {
            var completed = await Task.WhenAny(tasks).ConfigureAwait(false);
            tasks.Remove(completed);

            byte[]? payload = null;
            try
            {
                payload = await completed.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Cancelled after another racer won
            }

            if (payload is not null && IsValidDnsResponse(payload))
            {
                await raceCts.CancelAsync().ConfigureAwait(false);
                return payload;
            }
        }

        return null;
    }

    public IReadOnlyList<IPAddress> ResolveBootstrapIps(DohBootstrapEndpoint endpoint)
    {
        var result = new List<IPAddress>();
        var dedup = new HashSet<IPAddress>();

        if (endpoint.UseDynamicCloudflarePool && _cloudflareDynamicIpProvider is not null)
        {
            try
            {
                foreach (var ip in _cloudflareDynamicIpProvider())
                {
                    if (ip is not null && dedup.Add(ip))
                    {
                        result.Add(ip);
                    }
                }
            }
            catch
            {
                // Fall back to static bootstrap IPs
            }
        }

        foreach (var ip in endpoint.BootstrapIps)
        {
            if (dedup.Add(ip))
            {
                result.Add(ip);
            }
        }

        return result;
    }

    private async Task<byte[]?> ExecuteEndpointQueryAsync(
        EndpointRuntime runtime,
        byte[] dnsWireQuery,
        CancellationToken ct)
    {
        try
        {
            byte[]? responseBytes;
            if (_customTransport is not null)
            {
                responseBytes = await _customTransport(runtime.Endpoint, dnsWireQuery, ct).ConfigureAwait(false);
            }
            else
            {
                responseBytes = await SendOverBootstrappedHttpAsync(runtime.Endpoint, dnsWireQuery, ct).ConfigureAwait(false);
            }

            if (responseBytes is not null && IsValidDnsResponse(responseBytes))
            {
                runtime.RecordSuccess();
                return responseBytes;
            }

            runtime.RecordFailure(_timeProvider.GetUtcNow(), _failureThreshold, _failureCooldown);
            return null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return null;
        }
        catch
        {
            runtime.RecordFailure(_timeProvider.GetUtcNow(), _failureThreshold, _failureCooldown);
            return null;
        }
    }

    private async Task<byte[]?> SendOverBootstrappedHttpAsync(
        DohBootstrapEndpoint endpoint,
        byte[] dnsWireQuery,
        CancellationToken ct)
    {
        var client = _clientsByUrl.GetOrAdd(endpoint.Url.AbsoluteUri, _ => CreateBootstrappedHttpClient(endpoint));

        // Use internal http:// scheme when ConnectCallback already negotiates SslStream directly (so SocketsHttpHandler
        // never overwrites our empty/custom TargetHost SNI), while preserving exact Host header and path!
        var internalUri = new UriBuilder(endpoint.Url)
        {
            Scheme = Uri.UriSchemeHttp,
            Port = endpoint.Url.IsDefaultPort ? 443 : endpoint.Url.Port
        }.Uri;

        using var request = new HttpRequestMessage(HttpMethod.Post, internalUri)
        {
            Content = new ByteArrayContent(dnsWireQuery)
        };
        request.Headers.Host = endpoint.Url.Authority;
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseContentRead, ct)
            .ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
    }

    private HttpClient CreateBootstrappedHttpClient(DohBootstrapEndpoint endpoint)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(3),
            ConnectTimeout = TimeSpan.FromSeconds(4),
            ConnectCallback = async (context, cancellationToken) =>
            {
                var bootstrapIps = ResolveBootstrapIps(endpoint);
                if (bootstrapIps.Count == 0)
                {
                    throw new InvalidOperationException($"No bootstrap IP available for DoH endpoint '{endpoint.Url}'.");
                }

                Exception? lastError = null;
                foreach (var ip in bootstrapIps)
                {
                    Socket? socket = null;
                    try
                    {
                        socket = await _socketFactory!.ConnectTcpAsync(
                            ip,
                            context.DnsEndPoint.Port,
                            TimeSpan.FromSeconds(3),
                            cancellationToken).ConfigureAwait(false);

                        socket.NoDelay = true;
                        Stream netStream = new NetworkStream(socket, ownsSocket: true);
                        socket = null; // Owned by netStream now

                        // Dedicated 1.1.1.1 DoH Anycast IPs (104.16.248.249 / .249.249) serve *.cloudflare-dns.com
                        // with Empty SNI (""); general dynamic Cloudflare Anycast IPs require SNI + L1 split.
                        var ipStr = ip.ToString();
                        var ipSupportsEmptySni = ipStr is "104.16.248.249" or "104.16.249.249";
                        var perIpSni = endpoint.SniOverride == string.Empty && ipSupportsEmptySni
                            ? string.Empty
                            : (endpoint.IsIpEndpoint ? string.Empty : endpoint.Url.Host);
                        var perIpSplit = !string.IsNullOrEmpty(perIpSni) && !endpoint.IsIpEndpoint;

                        Stream transport = perIpSplit
                            ? new TlsFragmentingStream(netStream, _fragEngine, enableFragmentation: true, leaveOpen: false)
                            : netStream;

                        var sslStream = new SslStream(
                            transport,
                            leaveInnerStreamOpen: false,
                            (_, cert, chain, errors) => ValidateDohCert(endpoint.Url.Host, cert, chain, errors));

                        try
                        {
                            await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                            {
                                TargetHost = perIpSni,
                                ApplicationProtocols = [SslApplicationProtocol.Http11]
                            }, cancellationToken).ConfigureAwait(false);

                            return sslStream;
                        }
                        catch
                        {
                            await sslStream.DisposeAsync().ConfigureAwait(false);
                            throw;
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        socket?.Dispose();
                        lastError = ex;
                    }
                }

                throw lastError ?? new SocketException((int)SocketError.HostUnreachable);
            }
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(5)
        };
    }

    private static bool ValidateDohCert(
        string expectedHost,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors)
    {
        if (sslPolicyErrors == SslPolicyErrors.None)
        {
            return true;
        }

        // When TargetHost == "" (Empty SNI), SslPolicyErrors.RemoteCertificateNameMismatch is expected because
        // TargetHost is empty; verify the chain has no untrusted root and the leaf cert matches expectedHost.
        if ((sslPolicyErrors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0 ||
            (sslPolicyErrors & SslPolicyErrors.RemoteCertificateChainErrors) != 0 ||
            certificate is null)
        {
            return false;
        }

        using var cert2 = new X509Certificate2(certificate);
        return cert2.MatchesHostname(expectedHost, allowWildcards: true, allowCommonName: true);
    }

    private List<EndpointRuntime> SelectTopHealthyCandidates(DohPoolKind pool, int maxCount)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_poolLock)
        {
            var source = pool == DohPoolKind.Clean ? _cleanPool : _ecsPool;
            if (source.Count == 0)
            {
                return [];
            }

            var healthy = source
                .Where(e => !e.IsCooledDown(now))
                .Take(maxCount)
                .ToList();

            if (healthy.Count > 0)
            {
                return healthy;
            }

            // All endpoints cooled down: pick the ones whose cooldown expires earliest
            return source
                .OrderBy(e => e.CooldownUntilUtc)
                .Take(maxCount)
                .ToList();
        }
    }

    private static bool IsValidDnsResponse(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 12)
        {
            return false;
        }

        var isResponse = (payload[2] & 0x80) != 0;
        var rcode = payload[3] & 0x0F;
        return isResponse && rcode == 0;
    }

    private void SeedDefaultPools()
    {
        // CleanPool: unpolluted non-ECS DoH resolvers
        _cleanPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "Cloudflare DoH (Empty-SNI Bootstrap)",
            Url = new Uri("https://one.one.one.one/dns-query"),
            SniOverride = string.Empty,
            UseDynamicCloudflarePool = false,
            BootstrapIps =
            [
                IPAddress.Parse("104.16.248.249"),
                IPAddress.Parse("104.16.249.249")
            ]
        }));

        _cleanPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "Cloudflare Anycast DoH",
            Url = new Uri("https://cloudflare-dns.com/dns-query"),
            SniOverride = string.Empty,
            UseDynamicCloudflarePool = true,
            BootstrapIps =
            [
                IPAddress.Parse("104.16.248.249"),
                IPAddress.Parse("104.16.249.249")
            ]
        }));

        _cleanPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "TWNIC Quad101 (Pure IP)",
            Url = new Uri("https://101.101.101.101/dns-query"),
            BootstrapIps = [IPAddress.Parse("101.101.101.101")]
        }));

        _cleanPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "IIJ Public DNS (Japan)",
            Url = new Uri("https://public.dns.iij.jp/dns-query"),
            BootstrapIps =
            [
                IPAddress.Parse("103.2.57.5"),
                IPAddress.Parse("103.2.57.6")
            ]
        }));

        // EcsPool: strictly ECS-capable DoH resolvers (NO Cloudflare 1.1.1.1)
        _ecsPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "Quad9 ECS",
            Url = new Uri("https://dns11.quad9.net/dns-query"),
            BootstrapIps =
            [
                IPAddress.Parse("9.9.9.11"),
                IPAddress.Parse("149.112.112.11")
            ]
        }));

        _ecsPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "OpenDNS DoH (ECS)",
            Url = new Uri("https://doh.opendns.com/dns-query"),
            BootstrapIps =
            [
                IPAddress.Parse("208.67.222.222"),
                IPAddress.Parse("208.67.220.220")
            ]
        }));

        _ecsPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "AdGuard Unfiltered (ECS)",
            Url = new Uri("https://unfiltered.adguard-dns.com/dns-query"),
            BootstrapIps =
            [
                IPAddress.Parse("94.140.14.140"),
                IPAddress.Parse("94.140.14.141")
            ]
        }));

        _ecsPool.Add(new EndpointRuntime(new DohBootstrapEndpoint
        {
            Name = "Google Public DNS (ECS)",
            Url = new Uri("https://dns.google/dns-query"),
            BootstrapIps =
            [
                IPAddress.Parse("8.8.4.4"),
                IPAddress.Parse("8.8.8.8")
            ]
        }));
    }

    public void Dispose()
    {
        foreach (var client in _clientsByUrl.Values)
        {
            client.Dispose();
        }

        _clientsByUrl.Clear();
    }

    private sealed class EndpointRuntime(DohBootstrapEndpoint endpoint)
    {
        private int _consecutiveFailures;
        private long _cooldownUntilTicks;

        public DohBootstrapEndpoint Endpoint { get; } = endpoint;
        public DateTimeOffset CooldownUntilUtc => new(Interlocked.Read(ref _cooldownUntilTicks), TimeSpan.Zero);

        public bool IsCooledDown(DateTimeOffset now)
            => now.UtcTicks < Interlocked.Read(ref _cooldownUntilTicks);

        public void RecordSuccess()
        {
            Interlocked.Exchange(ref _consecutiveFailures, 0);
            Interlocked.Exchange(ref _cooldownUntilTicks, 0);
        }

        public void RecordFailure(DateTimeOffset now, int threshold, TimeSpan cooldown)
        {
            var failures = Interlocked.Increment(ref _consecutiveFailures);
            if (failures >= threshold)
            {
                Interlocked.Exchange(ref _cooldownUntilTicks, now.Add(cooldown).UtcTicks);
            }
        }
    }
}
