using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;

namespace FragMirage.EdgeOpt;

public sealed record EndpointProbeOptions
{
    public int Port { get; init; } = 443;
    public TimeSpan TcpConnectTimeout { get; init; } = TimeSpan.FromMilliseconds(1000);
    public TimeSpan TlsHttpTimeout { get; init; } = TimeSpan.FromMilliseconds(2000);
    public int MaxTcpConcurrency { get; init; } = 64;
    public int Phase1TopCount { get; init; } = 12;
    public int MaxPhase2Concurrency { get; init; } = 8;
}

public interface IEndpointProber
{
    Task<IReadOnlyList<EdgeEndpointScore>> ProbeAsync(
        IReadOnlyList<IPAddress> candidates,
        string probeHost,
        bool verifyUpstreamCert = true,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Two-phase endpoint scorer:
/// Phase 1: Bounded-concurrency TCP Connect RTT screening (Top 16).
/// Phase 2: TLS Handshake + HTTP HEAD verification &amp; TTFB measurement, rejecting 400/403 edge mismatches.
/// Score = RTT * 0.6 + TTFB * 0.4.
/// </summary>
public sealed class EndpointProber : IEndpointProber
{
    private readonly IDaemonSocketFactory _socketFactory;
    private readonly EndpointProbeOptions _options;

    public EndpointProber(IDaemonSocketFactory socketFactory, EndpointProbeOptions? options = null)
    {
        _socketFactory = socketFactory ?? throw new ArgumentNullException(nameof(socketFactory));
        _options = options ?? new EndpointProbeOptions();
    }

    public async Task<IReadOnlyList<EdgeEndpointScore>> ProbeAsync(
        IReadOnlyList<IPAddress> candidates,
        string probeHost,
        bool verifyUpstreamCert = true,
        CancellationToken cancellationToken = default)
    {
        if (candidates.Count == 0)
        {
            return [];
        }

        // Phase 1: Concurrent TCP Connect RTT screening
        var phase1Results = await RunPhase1TcpRttAsync(candidates, cancellationToken).ConfigureAwait(false);
        if (phase1Results.Count == 0)
        {
            return [];
        }

        var topCandidates = phase1Results
            .OrderBy(static x => x.RttMs)
            .Take(_options.Phase1TopCount)
            .ToArray();

        // If no probeHost is configured, rank purely on TCP RTT
        if (string.IsNullOrWhiteSpace(probeHost))
        {
            var now = DateTimeOffset.UtcNow;
            return topCandidates
                .Select(x => new EdgeEndpointScore
                {
                    IpAddress = x.Ip.ToString(),
                    RttMs = Math.Round(x.RttMs, 2),
                    TtfbMs = Math.Round(x.RttMs, 2),
                    Score = Math.Round(x.RttMs, 2),
                    MeasuredAt = now
                })
                .ToArray();
        }

        // Phase 2: TLS + HTTP HEAD verification & TTFB scoring
        var phase2Results = await RunPhase2TlsHeadAsync(topCandidates, probeHost, verifyUpstreamCert, cancellationToken)
            .ConfigureAwait(false);

        if (phase2Results.Count == 0)
        {
            // Fall back to Phase 1 TCP RTT ranking if all TLS HEAD probes failed (e.g. strict SNI/cert mismatch)
            var now = DateTimeOffset.UtcNow;
            return topCandidates
                .Select(x => new EdgeEndpointScore
                {
                    IpAddress = x.Ip.ToString(),
                    RttMs = Math.Round(x.RttMs, 2),
                    TtfbMs = Math.Round(x.RttMs, 2),
                    Score = Math.Round(x.RttMs, 2),
                    MeasuredAt = now
                })
                .ToArray();
        }

        return phase2Results
            .OrderBy(static x => x.Score)
            .ToArray();
    }

    public static bool IsAcceptableEdgeHttpStatus(int statusCode)
        => statusCode is >= 200 and < 600 && statusCode != 400 && statusCode != 403;

    public static bool TryParseHttpStatusCode(ReadOnlySpan<byte> responseBytes, out int statusCode)
    {
        statusCode = 0;
        // Expected: "HTTP/1.1 200 ..." (minimum 12 bytes)
        if (responseBytes.Length < 12 || !responseBytes.StartsWith("HTTP/"u8))
        {
            return false;
        }

        var firstSpace = responseBytes.IndexOf((byte)' ');
        if (firstSpace < 0 || firstSpace + 4 > responseBytes.Length)
        {
            return false;
        }

        var codeSlice = responseBytes.Slice(firstSpace + 1, 3);
        if (codeSlice[0] is < (byte)'0' or > (byte)'9' ||
            codeSlice[1] is < (byte)'0' or > (byte)'9' ||
            codeSlice[2] is < (byte)'0' or > (byte)'9')
        {
            return false;
        }

        statusCode = (codeSlice[0] - '0') * 100 + (codeSlice[1] - '0') * 10 + (codeSlice[2] - '0');
        return true;
    }

    private async Task<List<(IPAddress Ip, double RttMs)>> RunPhase1TcpRttAsync(
        IReadOnlyList<IPAddress> candidates,
        CancellationToken cancellationToken)
    {
        using var semaphore = new SemaphoreSlim(_options.MaxTcpConcurrency);
        var tasks = new Task<(IPAddress Ip, double RttMs)?>[candidates.Count];

        for (var i = 0; i < candidates.Count; i++)
        {
            var ip = candidates[i];
            tasks[i] = ProbeTcpSingleAsync(ip, semaphore, cancellationToken);
        }

        var raw = await Task.WhenAll(tasks).ConfigureAwait(false);
        var valid = new List<(IPAddress Ip, double RttMs)>(raw.Length);
        foreach (var item in raw)
        {
            if (item.HasValue)
            {
                valid.Add(item.Value);
            }
        }

        return valid;
    }

    private async Task<(IPAddress Ip, double RttMs)?> ProbeTcpSingleAsync(
        IPAddress ip,
        SemaphoreSlim semaphore,
        CancellationToken cancellationToken)
    {
        await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var sw = Stopwatch.StartNew();
            using var socket = await _socketFactory.ConnectTcpAsync(
                ip,
                _options.Port,
                _options.TcpConnectTimeout,
                cancellationToken).ConfigureAwait(false);
            sw.Stop();
            return (ip, sw.Elapsed.TotalMilliseconds);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        finally
        {
            semaphore.Release();
        }
    }

    private async Task<List<EdgeEndpointScore>> RunPhase2TlsHeadAsync(
        (IPAddress Ip, double RttMs)[] topCandidates,
        string probeHost,
        bool verifyUpstreamCert,
        CancellationToken cancellationToken)
    {
        using var semaphore = new SemaphoreSlim(_options.MaxPhase2Concurrency);
        var tasks = new Task<EdgeEndpointScore?>[topCandidates.Length];

        for (var i = 0; i < topCandidates.Length; i++)
        {
            var candidate = topCandidates[i];
            tasks[i] = ProbeTlsHeadSingleAsync(candidate.Ip, candidate.RttMs, probeHost, verifyUpstreamCert, semaphore, cancellationToken);
        }

        var raw = await Task.WhenAll(tasks).ConfigureAwait(false);
        var valid = new List<EdgeEndpointScore>(raw.Length);
        foreach (var item in raw)
        {
            if (item is not null)
            {
                valid.Add(item);
            }
        }

        return valid;
    }

    private async Task<EdgeEndpointScore?> ProbeTlsHeadSingleAsync(
        IPAddress ip,
        double phase1RttMs,
        string probeHost,
        bool verifyUpstreamCert,
        SemaphoreSlim semaphore,
        CancellationToken cancellationToken)
    {
        await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(_options.TlsHttpTimeout);
            var ct = timeoutCts.Token;

            using var socket = await _socketFactory.ConnectTcpAsync(ip, _options.Port, _options.TlsHttpTimeout, ct)
                .ConfigureAwait(false);
            socket.NoDelay = true;
            await using var networkStream = new NetworkStream(socket, ownsSocket: false);
            await using var fragStream = new TlsFragmentingStream(networkStream, fragEngine: null, enableFragmentation: true, leaveOpen: true);

            RemoteCertificateValidationCallback? certCallback = verifyUpstreamCert
                ? null
                : static (_, _, _, _) => true;

            await using var sslStream = new SslStream(fragStream, leaveInnerStreamOpen: true, certCallback);

            var ttfbWatch = Stopwatch.StartNew();
            await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = probeHost
            }, ct).ConfigureAwait(false);

            var requestBytes = Encoding.ASCII.GetBytes(
                $"HEAD / HTTP/1.1\r\nHost: {probeHost}\r\nUser-Agent: FragMirage-EdgeOpt/1.0\r\nConnection: close\r\n\r\n");

            await sslStream.WriteAsync(requestBytes, ct).ConfigureAwait(false);
            await sslStream.FlushAsync(ct).ConfigureAwait(false);

            var buffer = new byte[512];
            var read = await sslStream.ReadAsync(buffer, ct).ConfigureAwait(false);
            ttfbWatch.Stop();

            if (read < 12 || !TryParseHttpStatusCode(buffer.AsSpan(0, read), out var statusCode))
            {
                return null;
            }

            if (!IsAcceptableEdgeHttpStatus(statusCode))
            {
                return null;
            }

            var ttfbMs = ttfbWatch.Elapsed.TotalMilliseconds;
            var score = phase1RttMs * 0.6 + ttfbMs * 0.4;

            return new EdgeEndpointScore
            {
                IpAddress = ip.ToString(),
                RttMs = Math.Round(phase1RttMs, 2),
                TtfbMs = Math.Round(ttfbMs, 2),
                Score = Math.Round(score, 2),
                MeasuredAt = DateTimeOffset.UtcNow
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        finally
        {
            semaphore.Release();
        }
    }
}
