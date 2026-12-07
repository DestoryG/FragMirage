using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text.Json;

namespace FragMirage.App.Services;

public enum UpdateChannel
{
    Release,
    Nightly
}

public sealed record GitHubUpdateCheckResult
{
    public bool Success { get; init; }
    public bool HasUpdate { get; init; }
    public bool NotFound { get; init; }
    public string CurrentVersion { get; init; } = string.Empty;
    public string LatestTag { get; init; } = string.Empty;
    public string ReleaseTitle { get; init; } = string.Empty;
    public string ReleaseUrl { get; init; } = string.Empty;
    public string ReleaseNotes { get; init; } = string.Empty;
    public DateTimeOffset? PublishedAt { get; init; }
    public string? ErrorMessage { get; init; }
}

public sealed class GitHubUpdateService : IDisposable
{
    public const string MainRepoUrl = "https://github.com/DestoryG/FragMirage";
    public const string CommunityRepoUrl = "https://github.com/DestoryG/FragMirage-Community-Rules";
    private const string RepoApiBase = "https://api.github.com/repos/DestoryG/FragMirage";

    private readonly HttpClient _http;

    public GitHubUpdateService()
    {
        _http = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("FragMirage", GetCurrentVersionString()));
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
    }

    public static string GetCurrentVersionString()
    {
        var infoVer = typeof(GitHubUpdateService).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            var plusIdx = infoVer.IndexOf('+');
            return plusIdx > 0 ? infoVer[..plusIdx] : infoVer;
        }

        var ver = typeof(GitHubUpdateService).Assembly.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "1.0.1";
    }

    public static bool IsNightlyBuild(string? version = null)
        => (version ?? GetCurrentVersionString()).StartsWith("nightly-", StringComparison.OrdinalIgnoreCase);

    public async Task<GitHubUpdateCheckResult> CheckForUpdatesAsync(
        UpdateChannel channel,
        CancellationToken ct = default)
    {
        var current = GetCurrentVersionString();
        try
        {
            var endpoint = channel == UpdateChannel.Nightly
                ? $"{RepoApiBase}/releases/tags/nightly"
                : $"{RepoApiBase}/releases/latest";

            using var resp = await _http.GetAsync(endpoint, ct);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                return new GitHubUpdateCheckResult
                {
                    Success = true,
                    NotFound = true,
                    CurrentVersion = current
                };
            }

            resp.EnsureSuccessStatusCode();
            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            var root = doc.RootElement;

            var tag = root.TryGetProperty("tag_name", out var tagEl) ? tagEl.GetString() ?? string.Empty : string.Empty;
            var name = root.TryGetProperty("name", out var nameEl) ? nameEl.GetString() ?? tag : tag;
            var htmlUrl = root.TryGetProperty("html_url", out var urlEl) ? urlEl.GetString() ?? $"{MainRepoUrl}/releases" : $"{MainRepoUrl}/releases";
            var body = root.TryGetProperty("body", out var bodyEl) ? bodyEl.GetString() ?? string.Empty : string.Empty;
            DateTimeOffset? publishedAt = root.TryGetProperty("published_at", out var pubEl) &&
                                          DateTimeOffset.TryParse(pubEl.GetString(), out var dt)
                ? dt
                : null;

            bool hasUpdate;
            if (channel == UpdateChannel.Nightly)
            {
                // Compare nightly-<sha> against GitHub Nightly title "FragMirage Nightly (<sha>)"
                if (IsNightlyBuild(current))
                {
                    var localSha = current["nightly-".Length..].Trim();
                    hasUpdate = !string.IsNullOrWhiteSpace(tag) &&
                                (string.IsNullOrWhiteSpace(localSha) ||
                                 !name.Contains(localSha, StringComparison.OrdinalIgnoreCase));
                }
                else
                {
                    hasUpdate = !string.IsNullOrWhiteSpace(tag);
                }
            }
            else
            {
                hasUpdate = IsRemoteVersionNewer(current, tag);
            }

            return new GitHubUpdateCheckResult
            {
                Success = true,
                HasUpdate = hasUpdate,
                CurrentVersion = current,
                LatestTag = tag,
                ReleaseTitle = name,
                ReleaseUrl = htmlUrl,
                ReleaseNotes = body.Length > 1200 ? body[..1200] + "\n..." : body,
                PublishedAt = publishedAt
            };
        }
        catch (Exception ex)
        {
            return new GitHubUpdateCheckResult
            {
                Success = false,
                CurrentVersion = current,
                ErrorMessage = ex.Message
            };
        }
    }

    internal static bool IsRemoteVersionNewer(string currentVersion, string remoteTag)
    {
        var cleanCurrent = currentVersion.Trim().TrimStart('v', 'V');
        var cleanRemote = remoteTag.Trim().TrimStart('v', 'V');
        if (Version.TryParse(cleanCurrent, out var vCur) && Version.TryParse(cleanRemote, out var vRem))
        {
            return vRem > vCur;
        }

        return !string.Equals(cleanCurrent, cleanRemote, StringComparison.OrdinalIgnoreCase);
    }

    public void Dispose() => _http.Dispose();
}
