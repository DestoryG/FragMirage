using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;

namespace FragMirage.Engine.Frag;

public sealed record FragStrategyCandidate(FragStrategy Strategy, FakePacketMode FakePacketMode);

public sealed record FragAutoTuneProgress(
    string RuleId,
    FragStrategy Strategy,
    FakePacketMode FakePacketMode,
    int AttemptIndex,
    int TotalAttempts,
    bool Succeeded,
    double? TtfbMs,
    string Message);

public interface IFragStrategyProber
{
    Task<(bool Success, double TtfbMs)> ProbeOnceAsync(
        IPAddress targetIp,
        int port,
        string hostName,
        FragStrategyCandidate candidate,
        TimeSpan timeout,
        CancellationToken cancellationToken);
}

/// <summary>
/// Evaluates Frag strategies from lightest to heaviest (L1 -> L2 -> L3 -> L4 BadSum -> L4 AutoTtl),
/// 3 attempts per strategy (2500ms timeout), selecting the lowest-level strategy achieving 100% success
/// with minimal median TTFB, and persisting the result to rules/user/.
/// </summary>
public sealed class FragAutoTuner
{
    public static readonly IReadOnlyList<FragStrategyCandidate> DefaultLadder =
    [
        new(FragStrategy.L1_TlsRecordSplit, FakePacketMode.AutoTtl),
        new(FragStrategy.L2_TcpSplitSni, FakePacketMode.AutoTtl),
        new(FragStrategy.L3_TcpDisorderSni, FakePacketMode.AutoTtl),
        new(FragStrategy.L4_FakePacketDisorder, FakePacketMode.AutoTtl),
        new(FragStrategy.L4_FakePacketDisorder, FakePacketMode.Md5Sig),
        new(FragStrategy.L4_FakePacketDisorder, FakePacketMode.BadSum)
    ];

    private const int AttemptsPerStrategy = 3;
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromMilliseconds(5000);

    private readonly IEdgeOptimizer _edgeOptimizer;
    private readonly IRuleEngine _ruleEngine;
    private readonly IFragStrategyProber _prober;
    private readonly ITelemetrySink? _telemetrySink;

    public FragAutoTuner(
        IEdgeOptimizer edgeOptimizer,
        IDaemonSocketFactory socketFactory,
        IRuleEngine ruleEngine,
        IFragStrategyProber? customProber = null,
        IFragProbeOverrideRegistry? probeOverrides = null,
        ITelemetrySink? telemetrySink = null)
    {
        _edgeOptimizer = edgeOptimizer ?? throw new ArgumentNullException(nameof(edgeOptimizer));
        _ruleEngine = ruleEngine ?? throw new ArgumentNullException(nameof(ruleEngine));
        _telemetrySink = telemetrySink;
        _prober = customProber ?? new DefaultTlsHeadStrategyProber(
            socketFactory ?? throw new ArgumentNullException(nameof(socketFactory)),
            probeOverrides);
    }

    public async Task<FragAutoTuneResult> TuneAsync(
        RuleDocument rule,
        Action<FragAutoTuneProgress>? onProgress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rule);

        var targetHost = SelectTargetHost(rule);
        if (string.IsNullOrWhiteSpace(targetHost))
        {
            return new FragAutoTuneResult(rule.Id, false, null, null, null, "Rule has no valid target domain.");
        }

        var targetIps = await ResolveTargetIpsAsync(rule, targetHost, cancellationToken).ConfigureAwait(false);
        if (targetIps.Count == 0)
        {
            return new FragAutoTuneResult(rule.Id, false, null, null, null, $"Could not resolve any target IP for '{targetHost}'.");
        }

        (FragStrategyCandidate Candidate, double MedianTtfb)? bestPartialCandidate = null;
        var summaryParts = new List<string>(DefaultLadder.Count);
        var globalIpCursor = 0;

        foreach (var candidate in DefaultLadder)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var ttfbSamples = new List<double>(AttemptsPerStrategy);
            var failureCount = 0;
            IPAddress? stickyHealthyIp = null;

            for (var attempt = 0; attempt < AttemptsPerStrategy; attempt++)
            {
                var ip = stickyHealthyIp ?? targetIps[(globalIpCursor++) % targetIps.Count];
                var (ok, ttfbMs) = await _prober.ProbeOnceAsync(
                    ip,
                    443,
                    targetHost,
                    candidate,
                    ProbeTimeout,
                    cancellationToken).ConfigureAwait(false);

                var msg = ok
                    ? $"AutoTune {candidate.Strategy}/{candidate.FakePacketMode} #{attempt + 1}/{AttemptsPerStrategy} -> {ip} OK ({ttfbMs:F0}ms)"
                    : $"AutoTune {candidate.Strategy}/{candidate.FakePacketMode} #{attempt + 1}/{AttemptsPerStrategy} -> {ip} FAIL";

                _telemetrySink?.Publish(new TelemetryEventDto
                {
                    Kind = TelemetryEventKind.Log,
                    Domain = targetHost,
                    RuleId = rule.Id,
                    Engine = ConnectionEngine.Frag,
                    Strategy = candidate.Strategy,
                    TargetIp = ip.ToString(),
                    RttMs = ok ? Math.Round(ttfbMs, 2) : null,
                    Message = msg
                });

                onProgress?.Invoke(new FragAutoTuneProgress(
                    rule.Id,
                    candidate.Strategy,
                    candidate.FakePacketMode,
                    attempt + 1,
                    AttemptsPerStrategy,
                    ok,
                    ok ? Math.Round(ttfbMs, 2) : null,
                    ok ? $"Attempt {attempt + 1}/{AttemptsPerStrategy} succeeded ({ttfbMs:F1}ms)" : $"Attempt {attempt + 1}/{AttemptsPerStrategy} failed"));

                if (!ok)
                {
                    stickyHealthyIp = null;
                    failureCount++;
                    // Fail fast on attempt 1 for L1–L3 so repeated DPI resets don't trigger reactive IP blackholes before L4
                    if ((candidate.Strategy != FragStrategy.L4_FakePacketDisorder && attempt == 0) || failureCount >= 2)
                    {
                        break;
                    }

                    continue;
                }

                stickyHealthyIp = ip;
                ttfbSamples.Add(ttfbMs);
            }

            summaryParts.Add($"{candidate.Strategy}({candidate.FakePacketMode})={ttfbSamples.Count}/{AttemptsPerStrategy}");

            if (ttfbSamples.Count == AttemptsPerStrategy)
            {
                ttfbSamples.Sort();
                var medianTtfb = Math.Round(ttfbSamples[ttfbSamples.Count / 2], 2);
                return await PersistAndReturnSuccessAsync(rule, candidate, medianTtfb, cancellationToken).ConfigureAwait(false);
            }

            if (ttfbSamples.Count >= 2 && bestPartialCandidate is null)
            {
                ttfbSamples.Sort();
                var medianTtfb = Math.Round(ttfbSamples[ttfbSamples.Count / 2], 2);
                bestPartialCandidate = (candidate, medianTtfb);
            }
        }

        if (bestPartialCandidate is not null)
        {
            return await PersistAndReturnSuccessAsync(
                rule,
                bestPartialCandidate.Value.Candidate,
                bestPartialCandidate.Value.MedianTtfb,
                cancellationToken).ConfigureAwait(false);
        }

        return new FragAutoTuneResult(
            rule.Id,
            Success: false,
            SelectedStrategy: null,
            SelectedFakePacketMode: null,
            MedianTtfbMs: null,
            ErrorMessage: $"No Frag strategy achieved >= 2/3 success rate ({string.Join(", ", summaryParts)}).");
    }

    private async Task<FragAutoTuneResult> PersistAndReturnSuccessAsync(
        RuleDocument rule,
        FragStrategyCandidate candidate,
        double medianTtfb,
        CancellationToken cancellationToken)
    {
        var updatedRule = rule with
        {
            Priority = Math.Max(rule.Priority, 150),
            Connection = rule.Connection with
            {
                Engine = ConnectionEngine.Frag,
                FragOptions = rule.Connection.FragOptions with
                {
                    Mode = FragMode.AutoTuned,
                    LockedStrategy = candidate.Strategy,
                    FakePacketMode = candidate.FakePacketMode
                }
            }
        };

        await _ruleEngine.SaveUserOverrideAsync(updatedRule, cancellationToken).ConfigureAwait(false);

        return new FragAutoTuneResult(
            rule.Id,
            Success: true,
            SelectedStrategy: candidate.Strategy,
            SelectedFakePacketMode: candidate.FakePacketMode,
            MedianTtfbMs: medianTtfb);
    }

    private async Task<IReadOnlyList<IPAddress>> ResolveTargetIpsAsync(
        RuleDocument rule,
        string targetHost,
        CancellationToken cancellationToken)
    {
        var list = new List<IPAddress>(2);

        if (rule.IpOptimization.Enabled && !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey))
        {
            var top = _edgeOptimizer.GetTopEndpoints(rule.IpOptimization.PoolKey, count: 2);
            foreach (var ep in top)
            {
                if (IPAddress.TryParse(ep.IpAddress, out var ip))
                {
                    list.Add(ip);
                }
            }

            if (list.Count == 0)
            {
                var best = _edgeOptimizer.GetBestIp(rule.IpOptimization.PoolKey);
                if (best is not null)
                {
                    list.Add(best);
                }
            }
        }

        if (list.Count < 2)
        {
            foreach (var raw in rule.IpOptimization.StaticFallbackIps)
            {
                if (IPAddress.TryParse(raw, out var ip) && !list.Contains(ip))
                {
                    list.Add(ip);
                    if (list.Count >= 2)
                    {
                        break;
                    }
                }
            }
        }

        if (list.Count == 0)
        {
            try
            {
                var resolved = await Dns.GetHostAddressesAsync(targetHost, cancellationToken).ConfigureAwait(false);
                foreach (var ip in resolved)
                {
                    if (ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        list.Add(ip);
                        if (list.Count >= 2)
                        {
                            break;
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Return empty list
            }
        }

        return list;
    }

    private static string? SelectTargetHost(RuleDocument rule)
    {
        foreach (var domain in rule.Match.Domains)
        {
            if (!string.IsNullOrWhiteSpace(domain) && !domain.StartsWith("*.", StringComparison.Ordinal))
            {
                return domain.Trim().TrimEnd('.');
            }
        }

        return rule.IpOptimization.ProbeCname;
    }

    private sealed class DefaultTlsHeadStrategyProber(
        IDaemonSocketFactory socketFactory,
        IFragProbeOverrideRegistry? probeOverrides) : IFragStrategyProber
    {
        public async Task<(bool Success, double TtfbMs)> ProbeOnceAsync(
            IPAddress targetIp,
            int port,
            string hostName,
            FragStrategyCandidate candidate,
            TimeSpan timeout,
            CancellationToken cancellationToken)
        {
            ushort registeredPort = 0;
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(timeout);
                var ct = cts.Token;

                using var socket = await socketFactory.ConnectTcpAsync(targetIp, port, timeout, ct).ConfigureAwait(false);
                if (candidate.Strategy != FragStrategy.L1_TlsRecordSplit &&
                    probeOverrides is not null &&
                    socket.LocalEndPoint is IPEndPoint localEp)
                {
                    registeredPort = (ushort)localEp.Port;
                    probeOverrides.Register(registeredPort, new FragOptions
                    {
                        Mode = FragMode.Manual,
                        LockedStrategy = candidate.Strategy,
                        FakePacketMode = candidate.FakePacketMode
                    });
                }

                await using var netStream = new NetworkStream(socket, ownsSocket: false);
                Stream transportStream = candidate.Strategy == FragStrategy.L1_TlsRecordSplit
                    ? new FirstClientHelloSplitStream(netStream)
                    : netStream;

                await using var sslStream = new SslStream(transportStream, leaveInnerStreamOpen: true);

                var sw = Stopwatch.StartNew();
                await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = hostName
                }, ct).ConfigureAwait(false);

                var reqBytes = Encoding.ASCII.GetBytes(
                    $"HEAD / HTTP/1.1\r\nHost: {hostName}\r\nUser-Agent: FragMirage-AutoTuner/1.0\r\nConnection: close\r\n\r\n");

                await sslStream.WriteAsync(reqBytes, ct).ConfigureAwait(false);
                await sslStream.FlushAsync(ct).ConfigureAwait(false);

                var buf = new byte[256];
                var read = await sslStream.ReadAsync(buf, ct).ConfigureAwait(false);
                sw.Stop();

                return (read >= 12 && buf.AsSpan(0, 5).SequenceEqual("HTTP/"u8), sw.Elapsed.TotalMilliseconds);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                return (false, 0);
            }
            finally
            {
                if (registeredPort != 0)
                {
                    probeOverrides?.Unregister(registeredPort);
                }
            }
        }
    }

    /// <summary>
    /// Stream decorator that applies L1_TlsRecordSplit to the very first outbound TLS ClientHello write.
    /// </summary>
    private sealed class FirstClientHelloSplitStream(Stream inner) : Stream
    {
        private bool _splitDone;

        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => inner.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (!_splitDone && count >= 43)
            {
                var input = buffer.AsSpan(offset, count);
                var splitBuf = new byte[count + TlsRecordSplitter.TlsRecordHeaderLength];
                if (TlsRecordSplitter.TrySplit(input, splitBuf, out var written, out var firstRecLen))
                {
                    _splitDone = true;
                    inner.Write(splitBuf, 0, firstRecLen);
                    inner.Flush();
                    inner.Write(splitBuf, firstRecLen, written - firstRecLen);
                    return;
                }
            }

            inner.Write(buffer, offset, count);
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_splitDone && buffer.Length >= 43)
            {
                var splitBuf = new byte[buffer.Length + TlsRecordSplitter.TlsRecordHeaderLength];
                if (TlsRecordSplitter.TrySplit(buffer.Span, splitBuf, out var written, out var firstRecLen))
                {
                    _splitDone = true;
                    await inner.WriteAsync(splitBuf.AsMemory(0, firstRecLen), cancellationToken).ConfigureAwait(false);
                    await inner.FlushAsync(cancellationToken).ConfigureAwait(false);
                    await inner.WriteAsync(splitBuf.AsMemory(firstRecLen, written - firstRecLen), cancellationToken).ConfigureAwait(false);
                    return;
                }
            }

            await inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
    }
}
