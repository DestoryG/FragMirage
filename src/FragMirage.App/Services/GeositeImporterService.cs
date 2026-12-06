using System.Diagnostics;

namespace FragMirage.App.Services;

public sealed record GeositeImportResult
{
    public bool Success { get; init; }
    public string Code { get; init; } = string.Empty;
    public IReadOnlyList<string> Domains { get; init; } = [];
    public int SkippedRegexpCount { get; init; }
    public bool FromCache { get; init; }
    public string? ErrorMessage { get; init; }
}

/// <summary>
/// Unprivileged desktop-side client for fetching, caching, and parsing MetaCubeX/meta-rules-dat
/// geosite (.list) files directly into the rule editor.
/// </summary>
public sealed class GeositeImporterService : IDisposable
{
    public static readonly IReadOnlyList<string> DefaultMirrorBaseUrls =
    [
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta",
        "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta"
    ];

    public static readonly IReadOnlyList<string> PopularGeositeCodes =
    [
        "wikipedia",
        "wikimedia",
        "github",
        "pixiv",
        "ehentai",
        "discord",
        "steam",
        "twitch",
        "reddit",
        "twitter",
        "telegram",
        "openai",
        "anthropic",
        "google",
        "youtube",
        "netflix",
        "spotify",
        "cloudflare",
        "microsoft",
        "apple",
        "docker",
        "jetbrains",
        "archlinux",
        "npm",
        "pypi"
    ];

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly IReadOnlyList<string> _mirrorBaseUrls;
    private readonly string _daemonCacheDir;
    private readonly string _userCacheDir;
    private readonly TimeSpan _cacheTtl;

    public GeositeImporterService(
        HttpClient? httpClient = null,
        IReadOnlyList<string>? mirrorBaseUrls = null,
        string? daemonCacheDir = null,
        string? userCacheDir = null,
        TimeSpan? cacheTtl = null)
    {
        _ownsHttpClient = httpClient is null;
        _httpClient = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        _mirrorBaseUrls = mirrorBaseUrls is { Count: > 0 } ? mirrorBaseUrls : DefaultMirrorBaseUrls;
        _daemonCacheDir = daemonCacheDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FragMirage",
            "cache",
            "geosite");
        _userCacheDir = userCacheDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "FragMirage",
            "cache",
            "geosite");
        _cacheTtl = cacheTtl ?? TimeSpan.FromHours(24);
    }

    public async Task<GeositeImportResult> FetchDomainsAsync(
        string rawCode,
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        var code = NormalizeCode(rawCode);
        if (code is null)
        {
            return new GeositeImportResult
            {
                Success = false,
                Code = rawCode.Trim(),
                ErrorMessage = "Invalid geosite code. Use ASCII letters, digits, '-' or '_' (e.g. wikipedia)."
            };
        }

        // 1. Check fresh local cache (user cache first, then Daemon ProgramData cache)
        if (!forceRefresh && TryReadFreshCache(code, out var cachedContent))
        {
            var (domains, skipped) = ParseList(cachedContent);
            return new GeositeImportResult
            {
                Success = domains.Count > 0,
                Code = code,
                Domains = domains,
                SkippedRegexpCount = skipped,
                FromCache = true,
                ErrorMessage = domains.Count == 0 ? $"Geosite '{code}' cache contained no usable domains." : null
            };
        }

        // 2. Download from configured mirror(s)
        string? lastError = null;
        foreach (var baseUrl in _mirrorBaseUrls)
        {
            var url = $"{baseUrl.Trim().TrimEnd('/')}/geo/geosite/{code}.list";
            try
            {
                using var response = await _httpClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    var content = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                    TryWriteUserCache(code, content);
                    var (domains, skipped) = ParseList(content);
                    return new GeositeImportResult
                    {
                        Success = domains.Count > 0,
                        Code = code,
                        Domains = domains,
                        SkippedRegexpCount = skipped,
                        FromCache = false,
                        ErrorMessage = domains.Count == 0 ? $"Geosite '{code}' contained no usable domains." : null
                    };
                }

                lastError = $"HTTP {(int)response.StatusCode} ({response.ReasonPhrase})";
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lastError = ex.Message;
            }
        }

        // 3. Fall back to stale cache if available
        if (TryReadAnyCache(code, out var staleContent))
        {
            var (domains, skipped) = ParseList(staleContent);
            return new GeositeImportResult
            {
                Success = domains.Count > 0,
                Code = code,
                Domains = domains,
                SkippedRegexpCount = skipped,
                FromCache = true
            };
        }

        return new GeositeImportResult
        {
            Success = false,
            Code = code,
            ErrorMessage = $"Failed to fetch geosite '{code}': {lastError ?? "Unknown network error"}"
        };
    }

    public static (IReadOnlyList<string> Domains, int SkippedRegexpCount) ParseList(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return ([], 0);
        }

        var domains = new List<string>();
        var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var skippedRegexp = 0;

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
                skippedRegexp++;
                Debug.WriteLine($"[GeositeImporter] Skipping regexp entry: {line.ToString()}");
                continue;
            }

            if (line.StartsWith("+.", StringComparison.Ordinal))
            {
                var root = NormalizeDomain(line[2..]);
                if (root is not null)
                {
                    AddUnique(root, domains, dedup);
                    AddUnique("*." + root, domains, dedup);
                }

                continue;
            }

            if (line.StartsWith("domain:", StringComparison.OrdinalIgnoreCase))
            {
                var root = NormalizeDomain(line[7..]);
                if (root is not null)
                {
                    AddUnique(root, domains, dedup);
                    AddUnique("*." + root, domains, dedup);
                }

                continue;
            }

            if (line.StartsWith("full:", StringComparison.OrdinalIgnoreCase))
            {
                var exact = NormalizeDomain(line[5..]);
                if (exact is not null)
                {
                    AddUnique(exact, domains, dedup);
                }

                continue;
            }

            if (line.StartsWith("*.", StringComparison.Ordinal))
            {
                var root = NormalizeDomain(line[2..]);
                if (root is not null)
                {
                    AddUnique("*." + root, domains, dedup);
                }

                continue;
            }

            if (line[0] == '.')
            {
                var root = NormalizeDomain(line[1..]);
                if (root is not null)
                {
                    AddUnique("*." + root, domains, dedup);
                }

                continue;
            }

            if (line.IndexOf(':') >= 0)
            {
                continue;
            }

            var exactDomain = NormalizeDomain(line);
            if (exactDomain is not null)
            {
                AddUnique(exactDomain, domains, dedup);
            }
        }

        return (domains, skippedRegexp);
    }

    private bool TryReadFreshCache(string code, out string content)
    {
        foreach (var dir in new[] { _userCacheDir, _daemonCacheDir })
        {
            var path = Path.Combine(dir, $"{code}.list");
            if (File.Exists(path) && DateTime.UtcNow - File.GetLastWriteTimeUtc(path) < _cacheTtl)
            {
                content = File.ReadAllText(path);
                return true;
            }
        }

        content = string.Empty;
        return false;
    }

    private bool TryReadAnyCache(string code, out string content)
    {
        foreach (var dir in new[] { _userCacheDir, _daemonCacheDir })
        {
            var path = Path.Combine(dir, $"{code}.list");
            if (File.Exists(path))
            {
                content = File.ReadAllText(path);
                return true;
            }
        }

        content = string.Empty;
        return false;
    }

    private void TryWriteUserCache(string code, string content)
    {
        try
        {
            Directory.CreateDirectory(_userCacheDir);
            var targetPath = Path.Combine(_userCacheDir, $"{code}.list");
            var tempPath = Path.Combine(_userCacheDir, $".{Guid.NewGuid():N}.tmp");
            File.WriteAllText(tempPath, content);
            File.Move(tempPath, targetPath, overwrite: true);
        }
        catch
        {
            // Best-effort local cache write
        }
    }

    private static void AddUnique(string item, List<string> target, HashSet<string> dedup)
    {
        if (dedup.Add(item))
        {
            target.Add(item);
        }
    }

    private static string? NormalizeCode(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim().ToLowerInvariant();
        if (trimmed.Contains("..", StringComparison.Ordinal))
        {
            return null;
        }

        foreach (var ch in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch == '-' || ch == '_' || ch == '@' || ch == '!'))
            {
                return null;
            }
        }

        return trimmed;
    }

    private static string? NormalizeDomain(ReadOnlySpan<char> raw)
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

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
