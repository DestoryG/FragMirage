using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using FragMirage.Engine.Frag;
using Yarp.ReverseProxy.Forwarder;

namespace FragMirage.Engine.Mirage;

/// <summary>
/// YARP IForwarderHttpClientFactory that routes upstream connections through DaemonSocketFactory
/// (enforcing SelfPortRegistry registration), connects directly to EdgeOpt preferred IPs,
/// performs the upstream TLS handshake with rule-configured SNI override (including empty SNI),
/// and enforces SAN/chain certificate validation.
/// </summary>
public sealed class MirageForwarderHttpClientFactory : ForwarderHttpClientFactory
{
    private readonly IDaemonSocketFactory _socketFactory;
    private readonly IRuleEngine _ruleEngine;
    private readonly IEdgeOptimizer _edgeOptimizer;
    private readonly X509Certificate2? _additionalTrustedRoot;
    private readonly string? _localRootCaThumbprint;
    private readonly ITelemetrySink? _telemetrySink;
    private readonly TimeSpan _connectTimeout;

    public MirageForwarderHttpClientFactory(
        IDaemonSocketFactory socketFactory,
        IRuleEngine ruleEngine,
        IEdgeOptimizer edgeOptimizer,
        X509Certificate2? additionalTrustedRoot = null,
        TimeSpan? connectTimeout = null,
        string? localRootCaThumbprint = null,
        ITelemetrySink? telemetrySink = null)
    {
        _socketFactory = socketFactory ?? throw new ArgumentNullException(nameof(socketFactory));
        _ruleEngine = ruleEngine ?? throw new ArgumentNullException(nameof(ruleEngine));
        _edgeOptimizer = edgeOptimizer ?? throw new ArgumentNullException(nameof(edgeOptimizer));
        _additionalTrustedRoot = additionalTrustedRoot;
        _connectTimeout = connectTimeout ?? TimeSpan.FromSeconds(5);
        _localRootCaThumbprint = localRootCaThumbprint;
        _telemetrySink = telemetrySink;
    }

    protected override void ConfigureHandler(ForwarderHttpClientContext context, SocketsHttpHandler handler)
    {
        base.ConfigureHandler(context, handler);

        var rule = _ruleEngine.GetRuleById(context.ClusterId);
        var mirageOptions = rule?.Connection.MirageOptions ?? new MirageOptions();
        var fallbackDomains = rule?.Match.Domains ?? Array.Empty<string>();

        handler.ConnectTimeout = _connectTimeout;
        handler.PooledConnectionLifetime = TimeSpan.FromMinutes(2);

        handler.ConnectCallback = async (connectContext, cancellationToken) =>
        {
            var port = connectContext.DnsEndPoint.Port;
            var host = connectContext.DnsEndPoint.Host;

            var poolVendor = rule is not null && !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey)
                ? _edgeOptimizer.GetPoolVendor(rule.IpOptimization.PoolKey)
                : CdnVendor.None;

            // Gate 3: VendorSharedEdgeCert MUST bind to a verified dependency pool declaring a supported CdnVendor
            if (mirageOptions.EffectiveCertPolicy == UpstreamCertPolicy.VendorSharedEdgeCert &&
                (rule is null || string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey) || poolVendor == CdnVendor.None))
            {
                _telemetrySink?.Publish(new TelemetryEventDto
                {
                    Kind = TelemetryEventKind.Log,
                    Domain = host,
                    RuleId = rule?.Id,
                    Engine = ConnectionEngine.Mirage,
                    Message = "[Security][Gate3] Blocked Mirage VendorSharedEdgeCert dial without a verified CdnVendor dependency pool."
                });
                throw new InvalidOperationException("VendorSharedEdgeCert requires a verified CdnVendor EdgeOpt pool.");
            }

            var socket = await ConnectUpstreamSocketAsync(rule, poolVendor, host, port, cancellationToken).ConfigureAwait(false);
            var networkStream = new NetworkStream(socket, ownsSocket: true);
            // Optionally protect upstream TLS ClientHello with L1_MultiRecordChunk when FragmentUpstreamTls
            // is enabled or when SniOverride preserves the original target hostname rather than blanking/fronting it.
            var useUpstreamFrag = mirageOptions.FragmentUpstreamTls ||
                                  (!string.IsNullOrEmpty(mirageOptions.SniOverride) &&
                                   string.Equals(mirageOptions.SniOverride, host, StringComparison.OrdinalIgnoreCase));
            Stream transportStream = useUpstreamFrag
                ? new TlsFragmentingStream(networkStream, MultiRecordChunkOptions.Default, leaveInnerOpen: false, underlyingSocket: socket)
                : networkStream;

            var sslStream = new SslStream(
                transportStream,
                leaveInnerStreamOpen: false,
                (_, cert, chain, sslPolicyErrors) =>
                    UpstreamCertificateValidator.Validate(
                        cert,
                        chain,
                        sslPolicyErrors,
                        mirageOptions,
                        fallbackDomains,
                        _additionalTrustedRoot,
                        _localRootCaThumbprint,
                        rule?.IsCommunityRule ?? false,
                        poolVendor,
                        host));

            try
            {
                await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = mirageOptions.SniOverride,
                    ApplicationProtocols = [SslApplicationProtocol.Http11]
                }, cancellationToken).ConfigureAwait(false);

                return sslStream;
            }
            catch
            {
                await sslStream.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        };
    }

    private async Task<Socket> ConnectUpstreamSocketAsync(
        RuleDocument? rule,
        CdnVendor poolVendor,
        string host,
        int port,
        CancellationToken cancellationToken)
    {
        if (rule is not null &&
            rule.IpOptimization.Enabled &&
            !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey))
        {
            var bestIp = _edgeOptimizer.GetBestIpForDomain(rule.IpOptimization.PoolKey, host);
            if (bestIp is null && rule.IpOptimization.Provider == IpOptimizationProvider.CleanDoh)
            {
                for (var attempt = 0; attempt < 12 && bestIp is null; attempt++)
                {
                    await Task.Delay(100, cancellationToken).ConfigureAwait(false);
                    bestIp = _edgeOptimizer.GetBestIpForDomain(rule.IpOptimization.PoolKey, host);
                }
            }

            bestIp ??= _edgeOptimizer.GetBestIp(rule.IpOptimization.PoolKey);
            if (bestIp is not null)
            {
                // Gate 3: Re-verify IP against compiled-in CdnVendor ASN supernet fence before dialing
                if (poolVendor != CdnVendor.None && !CdnVendorTrustBaseline.IsIpAllowedForVendor(poolVendor, bestIp))
                {
                    _telemetrySink?.Publish(new TelemetryEventDto
                    {
                        Kind = TelemetryEventKind.Log,
                        Domain = host,
                        RuleId = rule.Id,
                        Engine = ConnectionEngine.Mirage,
                        TargetIp = bestIp.ToString(),
                        Message = $"[Security][Gate3] Refused to dial out-of-fence IP '{bestIp}' for vendor {poolVendor}."
                    });
                    throw new InvalidOperationException($"IP '{bestIp}' is outside the compiled-in ASN supernet fence for {poolVendor}.");
                }
                try
                {
                    return await _socketFactory.ConnectTcpAsync(bestIp, port, _connectTimeout, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                {
                    _edgeOptimizer.ReportFailure(rule.IpOptimization.PoolKey, bestIp);

                    var fallbackIp = _edgeOptimizer.GetBestIp(rule.IpOptimization.PoolKey);
                    if (fallbackIp is not null && !fallbackIp.Equals(bestIp))
                    {
                        return await _socketFactory.ConnectTcpAsync(fallbackIp, port, _connectTimeout, cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
            }
        }

        return await _socketFactory.ConnectTcpAsync(host, port, _connectTimeout, cancellationToken)
            .ConfigureAwait(false);
    }
}
