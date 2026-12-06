using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using FragMirage.Contracts.Interfaces;

namespace FragMirage.EdgeOpt;

public sealed record EcsRegionPrefix(string RegionName, IPAddress Subnet, byte PrefixLength = 24);

/// <summary>
/// Discovers regional unicast CDN endpoints (Akamai, CloudFront, etc.) by sending RFC 7871
/// EDNS0 Client Subnet DNS wire queries over HTTPS (DoH) across multiple regional client subnets.
/// </summary>
public sealed class GeoDnsEcsCollector : IDisposable
{
    public static readonly IReadOnlyList<EcsRegionPrefix> DefaultRegionalPrefixes =
    [
        new("Tokyo", IPAddress.Parse("210.130.1.0"), 24),
        new("Osaka", IPAddress.Parse("126.205.1.0"), 24),
        new("HongKong", IPAddress.Parse("203.198.23.0"), 24),
        new("Singapore", IPAddress.Parse("202.166.10.0"), 24),
        new("Seoul", IPAddress.Parse("121.135.1.0"), 24),
        new("US-West", IPAddress.Parse("173.194.1.0"), 24)
    ];

    public static readonly IReadOnlyList<Uri> DefaultDohResolvers =
    [
        new("https://cloudflare-dns.com/dns-query"),
        new("https://dns.google/dns-query"),
        new("https://public.dns.iij.jp/dns-query")
    ];

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly BootstrappedDohClient? _bootstrappedDoh;
    private readonly IReadOnlyList<EcsRegionPrefix> _regionalPrefixes;
    private IReadOnlyList<Uri> _dohResolvers;

    public GeoDnsEcsCollector(
        IDaemonSocketFactory socketFactory,
        IReadOnlyList<EcsRegionPrefix>? regionalPrefixes = null,
        IReadOnlyList<Uri>? dohResolvers = null,
        BootstrappedDohClient? bootstrappedDoh = null)
        : this(
            (socketFactory ?? throw new ArgumentNullException(nameof(socketFactory))).CreateHttpClient(TimeSpan.FromSeconds(5)),
            ownsHttpClient: true,
            bootstrappedDoh,
            regionalPrefixes,
            dohResolvers)
    {
    }

    public GeoDnsEcsCollector(
        HttpClient httpClient,
        IReadOnlyList<EcsRegionPrefix>? regionalPrefixes = null,
        IReadOnlyList<Uri>? dohResolvers = null,
        BootstrappedDohClient? bootstrappedDoh = null)
        : this(httpClient, ownsHttpClient: false, bootstrappedDoh, regionalPrefixes, dohResolvers)
    {
    }

    private GeoDnsEcsCollector(
        HttpClient httpClient,
        bool ownsHttpClient,
        BootstrappedDohClient? bootstrappedDoh,
        IReadOnlyList<EcsRegionPrefix>? regionalPrefixes,
        IReadOnlyList<Uri>? dohResolvers)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _ownsHttpClient = ownsHttpClient;
        _bootstrappedDoh = bootstrappedDoh;
        _regionalPrefixes = regionalPrefixes is { Count: > 0 } ? regionalPrefixes : DefaultRegionalPrefixes;
        _dohResolvers = dohResolvers is { Count: > 0 } ? dohResolvers : DefaultDohResolvers;
    }

    internal HttpClient SharedHttpClient => _httpClient;

    public IReadOnlyList<Uri> ActiveDohResolvers => Volatile.Read(ref _dohResolvers);

    public void UpdateDohResolvers(IEnumerable<Uri> resolvers)
    {
        var updated = resolvers.Where(static u => u is not null).Distinct().ToArray();
        if (updated.Length > 0)
        {
            Volatile.Write(ref _dohResolvers, updated);
        }
    }

    public async Task<IReadOnlyList<IPAddress>> CollectAsync(string probeCname, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(probeCname))
        {
            return [];
        }

        IReadOnlyList<IPAddress>[] allResults;
        if (_bootstrappedDoh is not null)
        {
            var ecsTasks = _regionalPrefixes
                .Select(region => _bootstrappedDoh.QueryEcsARecordsAsync(probeCname, region.Subnet, region.PrefixLength, cancellationToken))
                .ToArray();
            allResults = await Task.WhenAll(ecsTasks).ConfigureAwait(false);
        }
        else
        {
            var resolvers = Volatile.Read(ref _dohResolvers);
            var tasks = new List<Task<IReadOnlyList<IPAddress>>>(_regionalPrefixes.Count * resolvers.Count);
            foreach (var resolver in resolvers)
            {
                foreach (var region in _regionalPrefixes)
                {
                    tasks.Add(QuerySingleAsync(resolver, probeCname, region, cancellationToken));
                }
            }

            allResults = await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        var uniqueIps = new HashSet<IPAddress>();
        var ordered = new List<IPAddress>();

        foreach (var batch in allResults)
        {
            foreach (var ip in batch)
            {
                if (IsUsablePublicIpv4(ip) && uniqueIps.Add(ip))
                {
                    ordered.Add(ip);
                }
            }
        }

        if (ordered.Count == 0 && _bootstrappedDoh is not null)
        {
            var fallback = await _bootstrappedDoh.QueryARecordsAsync(probeCname, cancellationToken).ConfigureAwait(false);
            foreach (var ip in fallback)
            {
                if (IsUsablePublicIpv4(ip) && uniqueIps.Add(ip))
                {
                    ordered.Add(ip);
                }
            }
        }

        return ordered;
    }

    /// <summary>
    /// Concurrently queries all configured DoH resolvers using standard (non-ECS) DNS wire queries
    /// to obtain clean, unpolluted A records for unicast domains (e.g., pximg.net).
    /// </summary>
    public async Task<IReadOnlyList<IPAddress>> CollectCleanDohAsync(string domain, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return [];
        }

        if (_bootstrappedDoh is not null)
        {
            var cleanIps = await _bootstrappedDoh.QueryARecordsAsync(domain, cancellationToken).ConfigureAwait(false);
            return cleanIps.Where(IsUsablePublicIpv4).Distinct().ToArray();
        }

        var resolvers = Volatile.Read(ref _dohResolvers);
        var tasks = new List<Task<IReadOnlyList<IPAddress>>>(resolvers.Count);
        foreach (var resolver in resolvers)
        {
            tasks.Add(QueryStandardSingleAsync(resolver, domain, cancellationToken));
        }

        var allResults = await Task.WhenAll(tasks).ConfigureAwait(false);
        var uniqueIps = new HashSet<IPAddress>();
        var ordered = new List<IPAddress>();

        foreach (var batch in allResults)
        {
            foreach (var ip in batch)
            {
                if (IsUsablePublicIpv4(ip) && uniqueIps.Add(ip))
                {
                    ordered.Add(ip);
                }
            }
        }

        return ordered;
    }

    private async Task<IReadOnlyList<IPAddress>> QueryStandardSingleAsync(
        Uri resolverUri,
        string qname,
        CancellationToken cancellationToken)
    {
        try
        {
            var wireQuery = DnsWireCodec.BuildStandardQuery(qname);
            using var request = new HttpRequestMessage(HttpMethod.Post, resolverUri)
            {
                Content = new ByteArrayContent(wireQuery)
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return [];
            }

            var responseBytes = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            return DnsWireCodec.ParseARecords(responseBytes);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    private async Task<IReadOnlyList<IPAddress>> QuerySingleAsync(
        Uri resolverUri,
        string qname,
        EcsRegionPrefix region,
        CancellationToken cancellationToken)
    {
        try
        {
            var wireQuery = DnsWireCodec.BuildQueryWithEcs(qname, region.Subnet, region.PrefixLength);
            using var request = new HttpRequestMessage(HttpMethod.Post, resolverUri)
            {
                Content = new ByteArrayContent(wireQuery)
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return [];
            }

            var responseBytes = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            return DnsWireCodec.ParseARecords(responseBytes);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    internal static bool IsUsablePublicIpv4(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> b = stackalloc byte[4];
        ip.TryWriteBytes(b, out _);

        // Reject 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12,
        // 192.168.0.0/16, 198.18.0.0/15 (FakeIP benchmark range), and >= 224.0.0.0 (multicast/reserved)
        if (b[0] is 0 or 10 or 127 || b[0] >= 224)
        {
            return false;
        }

        if (b[0] == 169 && b[1] == 254)
        {
            return false;
        }

        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
        {
            return false;
        }

        if (b[0] == 192 && b[1] == 168)
        {
            return false;
        }

        if (b[0] == 198 && (b[1] == 18 || b[1] == 19))
        {
            return false;
        }

        return true;
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
