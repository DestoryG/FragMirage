using System.Diagnostics;
using FragMirage.Contracts.Interfaces;

namespace FragMirage.Rules;

public sealed record MetaRulesDatClientOptions
{
    public const string DefaultMirrorBaseUrl = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta";

    public string MirrorBaseUrl { get; init; } = DefaultMirrorBaseUrl;

    public string CacheDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "FragMirage",
        "cache",
        "geosite");

    public TimeSpan CacheTtl { get; init; } = TimeSpan.FromHours(24);
}

public sealed record GeositeParseResult
{
    public static GeositeParseResult Empty { get; } = new();

    public IReadOnlyList<string> Patterns { get; init; } = [];
    public IReadOnlyList<string> ExactFullDomains { get; init; } = [];
    public int SkippedRegexpCount { get; init; }
    public IReadOnlyList<string> SkippedRegexpLines { get; init; } = [];
}

/// <summary>
/// On-demand downloader, local disk cache, and zero-regex parser for MetaCubeX/meta-rules-dat
/// plaintext geosite (.list) rule files.
/// </summary>
public sealed class MetaRulesDatClient : IDisposable
{
    private readonly MetaRulesDatClientOptions _options;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly Action<string> _debugLog;

    public MetaRulesDatClient(
        MetaRulesDatClientOptions? options = null,
        IDaemonSocketFactory? socketFactory = null,
        ISelfPortRegistry? selfPortRegistry = null,
        Action<string>? debugLog = null)
        : this(
            options,
            socketFactory is not null
                ? socketFactory.CreateHttpClient(TimeSpan.FromSeconds(15))
                : RuleSubscriptionUpdater.CreateSelfPortHttpClient(selfPortRegistry),
            ownsHttpClient: true,
            debugLog)
    {
    }

    public MetaRulesDatClient(
        HttpClient httpClient,
        MetaRulesDatClientOptions? options = null,
        Action<string>? debugLog = null)
        : this(options, httpClient ?? throw new ArgumentNullException(nameof(httpClient)), ownsHttpClient: false, debugLog)
    {
    }

    private MetaRulesDatClient(
        MetaRulesDatClientOptions? options,
        HttpClient httpClient,
        bool ownsHttpClient,
        Action<string>? debugLog)
    {
        _options = options ?? new MetaRulesDatClientOptions();
        _httpClient = httpClient;
        _ownsHttpClient = ownsHttpClient;
        _debugLog = debugLog ?? (static msg => Debug.WriteLine(msg));
    }

    public string BuildGeositeUrl(string code)
    {
        var normalized = NormalizeGeositeCode(code);
        var baseUrl = string.IsNullOrWhiteSpace(_options.MirrorBaseUrl)
            ? MetaRulesDatClientOptions.DefaultMirrorBaseUrl
            : _options.MirrorBaseUrl.Trim().TrimEnd('/');
        return $"{baseUrl}/geo/geosite/{normalized}.list";
    }

    public string GetCacheFilePath(string code)
    {
        var normalized = NormalizeGeositeCode(code);
        return Path.Combine(_options.CacheDirectory, $"{normalized}.list");
    }

    public async Task<GeositeParseResult> GetDomainsAsync(
        string code,
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return GeositeParseResult.Empty;
        }

        string cachePath;
        string url;
        try
        {
            cachePath = GetCacheFilePath(code);
            url = BuildGeositeUrl(code);
        }
        catch (ArgumentException ex)
        {
            _debugLog($"[MetaRulesDat] Rejected invalid geosite code '{code}': {ex.Message}");
            return GeositeParseResult.Empty;
        }

        if (!forceRefresh && File.Exists(cachePath))
        {
            var lastWriteUtc = File.GetLastWriteTimeUtc(cachePath);
            if (DateTime.UtcNow - lastWriteUtc < _options.CacheTtl)
            {
                var cachedContent = await File.ReadAllTextAsync(cachePath, cancellationToken).ConfigureAwait(false);
                return ParseList(cachedContent, _debugLog);
            }
        }

        try
        {
            using var response = await _httpClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                var content = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                await WriteCacheAtomicAsync(cachePath, content, cancellationToken).ConfigureAwait(false);
                return ParseList(content, _debugLog);
            }

            _debugLog($"[MetaRulesDat] HTTP {(int)response.StatusCode} fetching '{url}'.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _debugLog($"[MetaRulesDat] Failed to fetch '{url}': {ex.Message}");
        }

        // Fall back to stale cache if available
        if (File.Exists(cachePath))
        {
            var staleContent = await File.ReadAllTextAsync(cachePath, cancellationToken).ConfigureAwait(false);
            return ParseList(staleContent, _debugLog);
        }

        return GeositeParseResult.Empty;
    }

    public GeositeParseResult LoadCachedDomains(string code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return GeositeParseResult.Empty;
        }

        try
        {
            var cachePath = GetCacheFilePath(code);
            if (!File.Exists(cachePath))
            {
                return GeositeParseResult.Empty;
            }

            var content = File.ReadAllText(cachePath);
            return ParseList(content, _debugLog);
        }
        catch (Exception ex)
        {
            _debugLog($"[MetaRulesDat] Failed reading cached geosite '{code}': {ex.Message}");
            return GeositeParseResult.Empty;
        }
    }

    /// <summary>
    /// Zero-regex parser for MetaCubeX/meta-rules-dat plaintext .list files.
    /// Maps "+.example.com" -> ["example.com", "*.example.com"], keeps exact domains as-is,
    /// and safely skips "regexp:" entries while logging debug telemetry.
    /// </summary>
    public static GeositeParseResult ParseList(string content, Action<string>? debugLog = null)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return GeositeParseResult.Empty;
        }

        var log = debugLog ?? (static msg => Debug.WriteLine(msg));
        var patterns = new List<string>();
        var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var exactFullDomains = new List<string>();
        var exactFullDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var skippedRegex = new List<string>();

        var span = content.AsSpan();
        while (!span.IsEmpty)
        {
            var newlineIdx = span.IndexOfAny('\r', '\n');
            ReadOnlySpan<char> line;
            if (newlineIdx < 0)
            {
                line = span;
                span = ReadOnlySpan<char>.Empty;
            }
            else
            {
                line = span[..newlineIdx];
                var nextStart = newlineIdx + 1;
                if (nextStart < span.Length && span[newlineIdx] == '\r' && span[nextStart] == '\n')
                {
                    nextStart++;
                }

                span = span[nextStart..];
            }

            // Strip inline comments
            var hashIdx = line.IndexOf('#');
            if (hashIdx >= 0)
            {
                line = line[..hashIdx];
            }

            line = line.Trim();
            if (line.IsEmpty || line.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            if (line.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase))
            {
                var skipped = line.ToString();
                skippedRegex.Add(skipped);
                log($"[MetaRulesDat] Skipping unsupported regexp entry: {skipped}");
                continue;
            }

            if (line.StartsWith("+.", StringComparison.Ordinal))
            {
                var root = NormalizeDomainToken(line[2..]);
                if (root is not null)
                {
                    AddPattern(root, patterns, dedup);
                    AddPattern("*." + root, patterns, dedup);
                }

                continue;
            }

            if (line.StartsWith("domain:", StringComparison.OrdinalIgnoreCase))
            {
                var root = NormalizeDomainToken(line[7..]);
                if (root is not null)
                {
                    AddPattern(root, patterns, dedup);
                    AddPattern("*." + root, patterns, dedup);
                }

                continue;
            }

            if (line.StartsWith("full:", StringComparison.OrdinalIgnoreCase))
            {
                var exact = NormalizeDomainToken(line[5..]);
                if (exact is not null)
                {
                    AddPattern(exact, patterns, dedup);
                    AddPattern(exact, exactFullDomains, exactFullDedup);
                }

                continue;
            }

            if (line.StartsWith("*.", StringComparison.Ordinal))
            {
                var root = NormalizeDomainToken(line[2..]);
                if (root is not null)
                {
                    AddPattern("*." + root, patterns, dedup);
                }

                continue;
            }

            if (line[0] == '.')
            {
                var root = NormalizeDomainToken(line[1..]);
                if (root is not null)
                {
                    AddPattern("*." + root, patterns, dedup);
                }

                continue;
            }

            // Skip any other prefixed directives (e.g., keyword:, include:)
            if (line.IndexOf(':') >= 0)
            {
                continue;
            }

            var domain = NormalizeDomainToken(line);
            if (domain is not null)
            {
                AddPattern(domain, patterns, dedup);
            }
        }

        return new GeositeParseResult
        {
            Patterns = patterns,
            ExactFullDomains = exactFullDomains,
            SkippedRegexpCount = skippedRegex.Count,
            SkippedRegexpLines = skippedRegex
        };
    }

    private static void AddPattern(string pattern, List<string> target, HashSet<string> dedup)
    {
        if (dedup.Add(pattern))
        {
            target.Add(pattern);
        }
    }

    private static string? NormalizeDomainToken(ReadOnlySpan<char> raw)
    {
        var token = raw.Trim().TrimEnd('.');
        if (token.IsEmpty || token[0] == '.')
        {
            return null;
        }

        var prevDot = false;
        for (var i = 0; i < token.Length; i++)
        {
            var c = token[i];
            if (c == '.')
            {
                if (prevDot)
                {
                    return null;
                }

                prevDot = true;
            }
            else if (char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_')
            {
                prevDot = false;
            }
            else
            {
                return null;
            }
        }

        return token.ToString().ToLowerInvariant();
    }

    private static string NormalizeGeositeCode(string code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            throw new ArgumentException("Geosite code must not be empty.", nameof(code));
        }

        var trimmed = code.Trim().ToLowerInvariant();
        if (trimmed.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Invalid geosite code '{code}'.", nameof(code));
        }

        foreach (var ch in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch == '-' || ch == '_' || ch == '@' || ch == '!'))
            {
                throw new ArgumentException($"Invalid character '{ch}' in geosite code '{code}'.", nameof(code));
            }
        }

        return trimmed;
    }

    private async Task WriteCacheAtomicAsync(string cachePath, string content, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_options.CacheDirectory);
        var tempPath = Path.Combine(_options.CacheDirectory, $".{Guid.NewGuid():N}.tmp");
        try
        {
            await File.WriteAllTextAsync(tempPath, content, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, cachePath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
                // Best-effort temp cleanup
            }

            throw;
        }
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
