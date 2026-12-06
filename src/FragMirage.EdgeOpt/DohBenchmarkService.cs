using System.Diagnostics;
using System.Net.Http.Headers;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;

namespace FragMirage.EdgeOpt;

public sealed record AuthoritativeDohPreset(string Name, string Url);

/// <summary>
/// Benchmarks authoritative and user-supplied DNS-over-HTTPS (DoH) endpoints using real RFC 1035
/// binary DNS wire queries over self-port-registered sockets, ranking reachable servers by latency.
/// </summary>
public sealed class DohBenchmarkService : IDisposable
{
    public static readonly IReadOnlyList<AuthoritativeDohPreset> AuthoritativePresets =
    [
        new("Cloudflare DNS", "https://cloudflare-dns.com/dns-query"),
        new("IIJ Public DNS (Japan)", "https://public.dns.iij.jp/dns-query"),
        new("Google Public DNS", "https://dns.google/dns-query"),
        new("Quad9 (ECS)", "https://dns11.quad9.net/dns-query"),
        new("AdGuard DNS", "https://dns.adguard-dns.com/dns-query")
    ];

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;

    public DohBenchmarkService(IDaemonSocketFactory socketFactory)
        : this((socketFactory ?? throw new ArgumentNullException(nameof(socketFactory))).CreateHttpClient(TimeSpan.FromSeconds(4)), ownsHttpClient: true)
    {
    }

    public DohBenchmarkService(HttpClient httpClient)
        : this(httpClient ?? throw new ArgumentNullException(nameof(httpClient)), ownsHttpClient: false)
    {
    }

    private DohBenchmarkService(HttpClient httpClient, bool ownsHttpClient)
    {
        _httpClient = httpClient;
        _ownsHttpClient = ownsHttpClient;
    }

    public async Task<DohBenchmarkResultDto> BenchmarkAsync(
        IEnumerable<string>? candidateUrls = null,
        string probeDomain = "cloudflare.com",
        CancellationToken cancellationToken = default)
    {
        var presetByUrl = AuthoritativePresets.ToDictionary(
            static p => p.Url,
            static p => p.Name,
            StringComparer.OrdinalIgnoreCase);

        var targets = new List<(string Name, string Url, bool IsCustom)>();
        var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var inputUrls = candidateUrls?.Where(static u => !string.IsNullOrWhiteSpace(u)).ToList();
        if (inputUrls is { Count: > 0 })
        {
            foreach (var raw in inputUrls)
            {
                var trimmed = raw.Trim();
                if (!dedup.Add(trimmed))
                {
                    continue;
                }

                var isPreset = presetByUrl.TryGetValue(trimmed, out var presetName);
                targets.Add((isPreset ? presetName! : DeriveDisplayName(trimmed), trimmed, !isPreset));
            }
        }
        else
        {
            foreach (var preset in AuthoritativePresets)
            {
                if (dedup.Add(preset.Url))
                {
                    targets.Add((preset.Name, preset.Url, false));
                }
            }
        }

        var wireQuery = DnsWireCodec.BuildStandardQuery(probeDomain);
        var tasks = targets.Select(t => ProbeSingleAsync(t.Name, t.Url, t.IsCustom, wireQuery, cancellationToken)).ToArray();
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);

        var ordered = results
            .OrderByDescending(static r => r.Reachable)
            .ThenBy(static r => r.LatencyMs ?? double.MaxValue)
            .ToArray();

        var bestUrl = ordered.FirstOrDefault(static r => r.Reachable)?.Url;
        return new DohBenchmarkResultDto
        {
            Endpoints = ordered,
            BestUrl = bestUrl,
            TestedAt = DateTimeOffset.UtcNow
        };
    }

    private async Task<DohEndpointScoreDto> ProbeSingleAsync(
        string name,
        string url,
        bool isCustom,
        byte[] wireQuery,
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return new DohEndpointScoreDto
            {
                Name = name,
                Url = url,
                IsCustom = isCustom,
                Reachable = false,
                ErrorMessage = "Invalid HTTPS DoH URL.",
                MeasuredAt = now
            };
        }

        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(4));

            using var request = new HttpRequestMessage(HttpMethod.Post, uri)
            {
                Content = new ByteArrayContent(wireQuery)
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseContentRead, cts.Token)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return new DohEndpointScoreDto
                {
                    Name = name,
                    Url = url,
                    IsCustom = isCustom,
                    Reachable = false,
                    ErrorMessage = $"HTTP {(int)response.StatusCode}",
                    MeasuredAt = DateTimeOffset.UtcNow
                };
            }

            var bytes = await response.Content.ReadAsByteArrayAsync(cts.Token).ConfigureAwait(false);
            sw.Stop();

            var records = DnsWireCodec.ParseARecords(bytes);
            if (records.Count == 0)
            {
                return new DohEndpointScoreDto
                {
                    Name = name,
                    Url = url,
                    IsCustom = isCustom,
                    Reachable = false,
                    ErrorMessage = "Empty or non-DNS response.",
                    MeasuredAt = DateTimeOffset.UtcNow
                };
            }

            return new DohEndpointScoreDto
            {
                Name = name,
                Url = url,
                IsCustom = isCustom,
                Reachable = true,
                LatencyMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                MeasuredAt = DateTimeOffset.UtcNow
            };
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new DohEndpointScoreDto
            {
                Name = name,
                Url = url,
                IsCustom = isCustom,
                Reachable = false,
                ErrorMessage = "Timed out (>4000ms)",
                MeasuredAt = DateTimeOffset.UtcNow
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new DohEndpointScoreDto
            {
                Name = name,
                Url = url,
                IsCustom = isCustom,
                Reachable = false,
                ErrorMessage = ex.Message,
                MeasuredAt = DateTimeOffset.UtcNow
            };
        }
    }

    private static string DeriveDisplayName(string url)
    {
        return Uri.TryCreate(url, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host)
            ? $"Custom ({uri.Host})"
            : "Custom DoH";
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
