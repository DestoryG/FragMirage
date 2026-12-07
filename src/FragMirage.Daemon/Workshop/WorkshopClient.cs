using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Serialization;
using FragMirage.Contracts.Workshop;
using FragMirage.EdgeOpt;
using FragMirage.Engine.Frag;
using FragMirage.Rules;

namespace FragMirage.Daemon.Workshop;

public sealed record WorkshopClientOptions
{
    public string RepositoryOwner { get; init; } = "DestoryG";
    public string RepositoryName { get; init; } = "FragMirage-Community-Rules";
    public string DefaultBranch { get; init; } = "main";
    public string PublicKeyPem { get; init; } = WorkshopSignatureVerifier.DefaultPublicKeyPem;
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(12);
}

public readonly record struct WorkshopFetchedBlob(byte[] Bytes, string SourceMirror);

public interface IWorkshopTransport : IDisposable
{
    Task<WorkshopFetchedBlob> FetchAsync(string relativePath, string refSpec, bool noCache, CancellationToken cancellationToken);
}

/// <summary>
/// Zero-pool-dependency Workshop client for <c>DestoryG/FragMirage-Community-Rules</c>.
/// Races four CDN mirrors concurrently (Happy Eyeballs) using <see cref="BootstrappedDohClient"/>,
/// a minimal emergency static IP map, <see cref="IDaemonSocketFactory"/> (<see cref="ISelfPortRegistry"/>),
/// and <see cref="TlsFragmentingStream"/> (<c>L1_MultiRecordChunk</c>).
/// Verifies ECDSA P-256 signatures on <c>dist/index.json</c> before deserializing and fetches all
/// pool/rule blobs from immutable <c>@{commitSha}</c> URLs with per-file SHA-256 verification.
/// </summary>
public sealed class WorkshopClient : IDisposable
{
    private readonly WorkshopClientOptions _options;
    private readonly IWorkshopTransport _transport;
    private readonly bool _ownsTransport;

    public WorkshopClient(
        IDaemonSocketFactory socketFactory,
        BootstrappedDohClient? dohClient = null,
        WorkshopClientOptions? options = null)
        : this(
            new RacingMirrorWorkshopTransport(socketFactory, dohClient, options ?? new WorkshopClientOptions()),
            options ?? new WorkshopClientOptions(),
            ownsTransport: true)
    {
    }

    public WorkshopClient(IWorkshopTransport transport, WorkshopClientOptions? options = null, bool ownsTransport = false)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _options = options ?? new WorkshopClientOptions();
        _ownsTransport = ownsTransport;
    }

    public async Task<(WorkshopIndexDocument Index, string SourceMirror)> FetchVerifiedIndexAsync(
        CancellationToken cancellationToken = default)
    {
        if (_transport is RacingMirrorWorkshopTransport racingTransport)
        {
            return await racingTransport.FetchVerifiedIndexPreferRawAsync(_options.DefaultBranch, _options.PublicKeyPem, cancellationToken)
                .ConfigureAwait(false);
        }

        var indexTask = _transport.FetchAsync("dist/index.json", _options.DefaultBranch, noCache: true, cancellationToken);
        var sigTask = _transport.FetchAsync("dist/index.sig", _options.DefaultBranch, noCache: true, cancellationToken);

        await Task.WhenAll(indexTask, sigTask).ConfigureAwait(false);
        var indexBlob = indexTask.Result;
        var sigBlob = sigTask.Result;

        var index = VerifyAndParseIndex(indexBlob.Bytes, sigBlob.Bytes, _options.PublicKeyPem);
        return (index, indexBlob.SourceMirror);
    }

    internal static WorkshopIndexDocument VerifyAndParseIndex(byte[] indexBytes, byte[] sigBytes, string publicKeyPem)
    {
        if (!WorkshopSignatureVerifier.VerifyRawOrBase64Signature(indexBytes, sigBytes, publicKeyPem))
        {
            throw new InvalidOperationException("Workshop index.json failed ECDSA P-256 signature verification (possible tampering or mismatched signing key).");
        }

        var index = JsonSerializer.Deserialize(indexBytes, FragMirageJsonContext.Default.WorkshopIndexDocument)
            ?? throw new InvalidOperationException("Workshop index.json deserialized to null.");

        if (string.IsNullOrWhiteSpace(index.CommitSha))
        {
            throw new InvalidOperationException("Workshop index.json is missing required commitSha.");
        }

        return index;
    }

    public async Task<byte[]> FetchVerifiedBlobAsync(
        string commitSha,
        string relativePath,
        string expectedSha256,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(commitSha))
        {
            throw new ArgumentException("Commit SHA must not be empty.", nameof(commitSha));
        }

        if (string.IsNullOrWhiteSpace(relativePath))
        {
            throw new ArgumentException("Relative path must not be empty.", nameof(relativePath));
        }

        var blob = await _transport.FetchAsync(relativePath.TrimStart('/'), commitSha.Trim(), noCache: false, cancellationToken)
            .ConfigureAwait(false);

        if (!WorkshopSignatureVerifier.VerifySha256Hex(blob.Bytes, expectedSha256))
        {
            throw new InvalidOperationException(
                $"SHA-256 mismatch for workshop blob '{relativePath}' at commit '{commitSha}'.");
        }

        return blob.Bytes;
    }

    public void Dispose()
    {
        if (_ownsTransport)
        {
            _transport.Dispose();
        }
    }

    private sealed class RacingMirrorWorkshopTransport : IWorkshopTransport
    {
        private static readonly (string Host, bool IsRawGitHub)[] Mirrors =
        [
            ("cdn.jsdelivr.net", false),
            ("fastly.jsdelivr.net", false),
            ("testingcf.jsdelivr.net", false),
            ("raw.githubusercontent.com", true)
        ];

        // Minimal emergency bootstrap IP map used ONLY if BootstrappedDohClient cannot resolve a mirror host
        private static readonly Dictionary<string, string[]> EmergencyIps = new(StringComparer.OrdinalIgnoreCase)
        {
            ["cdn.jsdelivr.net"] = ["104.16.85.20", "104.16.86.20"],
            ["testingcf.jsdelivr.net"] = ["104.16.85.20", "172.67.1.1"],
            ["fastly.jsdelivr.net"] = ["151.101.1.229", "151.101.65.229"],
            ["raw.githubusercontent.com"] = ["185.199.108.133", "185.199.109.133"]
        };

        private readonly IDaemonSocketFactory _socketFactory;
        private readonly BootstrappedDohClient? _dohClient;
        private readonly WorkshopClientOptions _options;
        private readonly HttpClient _httpClient;

        public RacingMirrorWorkshopTransport(
            IDaemonSocketFactory socketFactory,
            BootstrappedDohClient? dohClient,
            WorkshopClientOptions options)
        {
            _socketFactory = socketFactory ?? throw new ArgumentNullException(nameof(socketFactory));
            _dohClient = dohClient;
            _options = options;

            var handler = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromSeconds(5),
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                ConnectCallback = ConnectWithDohAndL1FragmentationAsync
            };

            _httpClient = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = options.RequestTimeout
            };
            _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("FragMirage-Workshop/1.0");
        }

        private static readonly TimeSpan RawPriorityGraceWindow = TimeSpan.FromMilliseconds(2500);

        private string BuildMirrorUrl(string host, bool isRawGitHub, string refSpec, string relativePath) =>
            isRawGitHub
                ? $"https://{host}/{_options.RepositoryOwner}/{_options.RepositoryName}/{refSpec}/{relativePath}"
                : $"https://{host}/gh/{_options.RepositoryOwner}/{_options.RepositoryName}@{refSpec}/{relativePath}";

        /// <summary>
        /// Fetches <c>(dist/index.json, dist/index.sig)</c> as an atomic same-mirror pair from each mirror,
        /// preferring <c>raw.githubusercontent.com</c> whenever it is reachable and at least as fresh as
        /// CDN mirrors, and falling back seamlessly to the freshest verified CDN mirror if raw is blocked/slow.
        /// </summary>
        public async Task<(WorkshopIndexDocument Index, string SourceMirror)> FetchVerifiedIndexPreferRawAsync(
            string refSpec,
            string publicKeyPem,
            CancellationToken cancellationToken)
        {
            using var raceCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

            Task<(WorkshopIndexDocument Index, string Mirror, bool IsRaw)>? rawTask = null;
            var pending = new List<Task<(WorkshopIndexDocument Index, string Mirror, bool IsRaw)>>(Mirrors.Length);

            foreach (var (host, isRawGitHub) in Mirrors)
            {
                var t = FetchAndVerifyMirrorIndexAsync(host, isRawGitHub, refSpec, publicKeyPem, raceCts.Token);
                pending.Add(t);
                if (isRawGitHub)
                {
                    rawTask = t;
                }
            }

            (WorkshopIndexDocument Index, string Mirror, bool IsRaw)? bestMirror = null;
            DateTimeOffset? rawGraceDeadline = null;
            Exception? lastError = null;

            while (pending.Count > 0)
            {
                Task finished;
                if (bestMirror is not null && rawTask is not null && pending.Contains(rawTask))
                {
                    rawGraceDeadline ??= DateTimeOffset.UtcNow + RawPriorityGraceWindow;
                    var remaining = rawGraceDeadline.Value - DateTimeOffset.UtcNow;
                    if (remaining <= TimeSpan.Zero)
                    {
                        break;
                    }

                    using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    var delayTask = Task.Delay(remaining, delayCts.Token);
                    finished = await Task.WhenAny(pending.Append<Task>(delayTask)).ConfigureAwait(false);
                    if (finished == delayTask)
                    {
                        break;
                    }

                    await delayCts.CancelAsync().ConfigureAwait(false);
                }
                else
                {
                    finished = await Task.WhenAny(pending).ConfigureAwait(false);
                }

                var typedFinished = (Task<(WorkshopIndexDocument Index, string Mirror, bool IsRaw)>)finished;
                pending.Remove(typedFinished);

                try
                {
                    var candidate = await typedFinished.ConfigureAwait(false);
                    if (bestMirror is null ||
                        candidate.Index.GeneratedAt > bestMirror.Value.Index.GeneratedAt ||
                        (candidate.IsRaw && candidate.Index.GeneratedAt >= bestMirror.Value.Index.GeneratedAt))
                    {
                        bestMirror = candidate;
                    }

                    // If raw.githubusercontent.com succeeded and is at least as fresh, return immediately!
                    if (candidate.IsRaw && bestMirror.Value.IsRaw)
                    {
                        break;
                    }

                    // If raw already failed/completed, no need to wait further once we have a verified mirror
                    if (rawTask is null || !pending.Contains(rawTask))
                    {
                        break;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    lastError = ex;
                    // If raw just failed and we already have a verified CDN mirror, return immediately
                    if (typedFinished == rawTask && bestMirror is not null)
                    {
                        break;
                    }
                }
            }

            await raceCts.CancelAsync().ConfigureAwait(false);

            if (bestMirror is not null)
            {
                return (bestMirror.Value.Index, bestMirror.Value.Mirror);
            }

            throw new HttpRequestException(
                $"All Workshop mirrors failed to fetch a verified index (@{refSpec}): {lastError?.Message}",
                lastError);
        }

        private async Task<(WorkshopIndexDocument Index, string Mirror, bool IsRaw)> FetchAndVerifyMirrorIndexAsync(
            string host,
            bool isRawGitHub,
            string refSpec,
            string publicKeyPem,
            CancellationToken ct)
        {
            var indexUrl = BuildMirrorUrl(host, isRawGitHub, refSpec, "dist/index.json");
            var sigUrl = BuildMirrorUrl(host, isRawGitHub, refSpec, "dist/index.sig");

            var indexTask = FetchSingleMirrorAsync(host, indexUrl, noCache: true, ct);
            var sigTask = FetchSingleMirrorAsync(host, sigUrl, noCache: true, ct);
            await Task.WhenAll(indexTask, sigTask).ConfigureAwait(false);

            var index = VerifyAndParseIndex(indexTask.Result.Bytes, sigTask.Result.Bytes, publicKeyPem);
            return (index, host, isRawGitHub);
        }

        public async Task<WorkshopFetchedBlob> FetchAsync(
            string relativePath,
            string refSpec,
            bool noCache,
            CancellationToken cancellationToken)
        {
            using var raceCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var tasks = new List<Task<WorkshopFetchedBlob>>(Mirrors.Length);

            foreach (var (host, isRawGitHub) in Mirrors)
            {
                var url = BuildMirrorUrl(host, isRawGitHub, refSpec, relativePath);
                tasks.Add(FetchSingleMirrorAsync(host, url, noCache, raceCts.Token));
            }

            Exception? lastError = null;
            while (tasks.Count > 0)
            {
                var finished = await Task.WhenAny(tasks).ConfigureAwait(false);
                tasks.Remove(finished);
                try
                {
                    var result = await finished.ConfigureAwait(false);
                    await raceCts.CancelAsync().ConfigureAwait(false);
                    return result;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    lastError = ex;
                }
            }

            throw new HttpRequestException(
                $"All 4 Workshop mirrors failed for '{relativePath}' (@{refSpec}): {lastError?.Message}",
                lastError);
        }

        private async Task<WorkshopFetchedBlob> FetchSingleMirrorAsync(
            string mirrorHost,
            string url,
            bool noCache,
            CancellationToken ct)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            if (noCache)
            {
                req.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true };
            }

            using var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            var bytes = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            return new WorkshopFetchedBlob(bytes, mirrorHost);
        }

        private async ValueTask<Stream> ConnectWithDohAndL1FragmentationAsync(
            SocketsHttpConnectionContext context,
            CancellationToken cancellationToken)
        {
            var host = context.DnsEndPoint.Host;
            var port = context.DnsEndPoint.Port;

            var candidateIps = new List<IPAddress>();
            if (_dohClient is not null)
            {
                try
                {
                    using var dohCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    dohCts.CancelAfter(TimeSpan.FromSeconds(3));
                    var resolved = await _dohClient.QueryARecordsAsync(host, cancellationToken: dohCts.Token).ConfigureAwait(false);
                    candidateIps.AddRange(resolved);
                }
                catch
                {
                    // Fall back to emergency static IP map below
                }
            }

            if (candidateIps.Count == 0 && EmergencyIps.TryGetValue(host, out var emergency))
            {
                foreach (var raw in emergency)
                {
                    if (IPAddress.TryParse(raw, out var ip))
                    {
                        candidateIps.Add(ip);
                    }
                }
            }

            Exception? lastError = null;
            foreach (var ip in candidateIps)
            {
                try
                {
                    var sock = await _socketFactory.ConnectTcpAsync(ip, port, TimeSpan.FromSeconds(4), cancellationToken)
                        .ConfigureAwait(false);
                    var netStream = new NetworkStream(sock, ownsSocket: true);
                    return new FragMirage.Engine.Frag.TlsFragmentingStream(netStream, MultiRecordChunkOptions.Default, leaveInnerOpen: false, underlyingSocket: sock);
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    lastError = ex;
                }
            }

            // Final fallback: direct hostname connect via DaemonSocketFactory + L1_MultiRecordChunk
            try
            {
                var fallbackSock = await _socketFactory.ConnectTcpAsync(host, port, TimeSpan.FromSeconds(4), cancellationToken)
                    .ConfigureAwait(false);
                var netStream = new NetworkStream(fallbackSock, ownsSocket: true);
                return new FragMirage.Engine.Frag.TlsFragmentingStream(netStream, MultiRecordChunkOptions.Default, leaveInnerOpen: false, underlyingSocket: fallbackSock);
            }
            catch (Exception ex)
            {
                throw lastError ?? ex;
            }
        }

        public void Dispose() => _httpClient.Dispose();
    }
}
