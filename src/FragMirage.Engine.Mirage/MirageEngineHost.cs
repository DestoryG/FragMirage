using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Transforms;

namespace FragMirage.Engine.Mirage;

/// <summary>
/// Embedded Kestrel + YARP reverse proxy host for Mirage SNI-override TLS forwarding.
/// Never binds port 443 or 80; listens strictly on local loopback high ports (default 127.0.0.1:28443)
/// receiving NAT-redirected Mirage rule traffic from <see cref="ITransparentInterceptor"/>.
/// </summary>
public sealed class MirageEngineHost : IMirageEngine, IAsyncDisposable
{
    private readonly ICertificateAuthorityService _caService;
    private readonly IDaemonSocketFactory _socketFactory;
    private readonly IRuleEngine _ruleEngine;
    private readonly IEdgeOptimizer _edgeOptimizer;
    private readonly INatDomainResolver? _natDomainResolver;
    private readonly ITelemetrySink? _telemetrySink;
    private readonly X509Certificate2? _additionalTrustedRoot;
    private readonly int _defaultUpstreamPort;
    private readonly MirageProxyConfigProvider _proxyConfigProvider = new();
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

    private WebApplication? _app;

    public MirageEngineHost(
        ICertificateAuthorityService caService,
        IDaemonSocketFactory socketFactory,
        IRuleEngine ruleEngine,
        IEdgeOptimizer edgeOptimizer,
        INatDomainResolver? natDomainResolver = null,
        X509Certificate2? additionalTrustedRoot = null,
        int defaultUpstreamPort = 443,
        ITelemetrySink? telemetrySink = null)
    {
        _caService = caService ?? throw new ArgumentNullException(nameof(caService));
        _socketFactory = socketFactory ?? throw new ArgumentNullException(nameof(socketFactory));
        _ruleEngine = ruleEngine ?? throw new ArgumentNullException(nameof(ruleEngine));
        _edgeOptimizer = edgeOptimizer ?? throw new ArgumentNullException(nameof(edgeOptimizer));
        _natDomainResolver = natDomainResolver;
        _additionalTrustedRoot = additionalTrustedRoot;
        _defaultUpstreamPort = defaultUpstreamPort;
        _telemetrySink = telemetrySink;
    }

    public bool IsRunning => _app is not null;

    public IPEndPoint? ListenEndPoint { get; private set; }
    public IPEndPoint? PlainHttpListenEndPoint { get; private set; }

    public async Task StartAsync(MirageStartOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        ValidateBindEndpoint(options.ListenAddress, options.ListenPort);
        if (options.PlainHttpListenPort.HasValue)
        {
            ValidateBindEndpoint(options.ListenAddress, options.PlainHttpListenPort.Value);
        }

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_app is not null)
            {
                return;
            }

            // Ensure Root CA is initialized before accepting TLS handshakes
            _caService.GetOrCreateRootCa();

            // Load initial Mirage routes from current RuleEngine snapshot
            _proxyConfigProvider.UpdateFromRules(_ruleEngine.GetAllRules(), _defaultUpstreamPort);

            var leafSelector = new DynamicLeafCertificateSelector(_caService, _natDomainResolver);
            var httpClientFactory = new MirageForwarderHttpClientFactory(
                _socketFactory,
                _ruleEngine,
                _edgeOptimizer,
                _additionalTrustedRoot,
                localRootCaThumbprint: _caService.GetRootCaThumbprint(),
                telemetrySink: _telemetrySink);

            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();

            builder.WebHost.ConfigureKestrel(kestrel =>
            {
                kestrel.AddServerHeader = false;
                kestrel.Listen(options.ListenAddress, options.ListenPort, listenOptions =>
                {
                    listenOptions.UseHttps(httpsOptions =>
                    {
                        httpsOptions.ServerCertificateSelector = leafSelector.SelectCertificate;
                    });
                });

                if (options.PlainHttpListenPort.HasValue)
                {
                    kestrel.Listen(options.ListenAddress, options.PlainHttpListenPort.Value);
                }
            });

            builder.Services.AddSingleton<IProxyConfigProvider>(_proxyConfigProvider);
            builder.Services.AddSingleton<IForwarderHttpClientFactory>(httpClientFactory);
            builder.Services.AddSingleton<IRuleEngine>(_ruleEngine);
            builder.Services.AddReverseProxy()
                .AddTransforms<MiragePathTransformProvider>()
                .AddTransforms(transformBuilderContext =>
                {
                    transformBuilderContext.AddRequestTransform(transformContext =>
                    {
                        var reqHost = transformContext.HttpContext.Request.Host.Host;
                        if (!string.IsNullOrWhiteSpace(reqHost))
                        {
                            // Route each subdomain to its own http://{reqHost}:{port}/ destination so
                            // SocketsHttpHandler pools connections per-subdomain and CleanDoH resolves the
                            // exact requested domain instead of the rule's first/primary domain.
                            transformContext.DestinationPrefix = $"http://{reqHost}:{_defaultUpstreamPort}/";
                        }

                        return ValueTask.CompletedTask;
                    });
                });

            var app = builder.Build();

            // Zero-bandwidth Mirage lightweight actions (Redirect302, StaticRespond, HTTP->HTTPS HSTS upgrade) + Telemetry logging
            app.Use(async (ctx, next) =>
            {
                var sw = Stopwatch.StartNew();
                var host = ctx.Request.Host.Host;
                RuleDocument? matchedRule = null;
                if (!string.IsNullOrWhiteSpace(host) &&
                    _ruleEngine.TryMatchDomain(host, out var rule) &&
                    rule.Enabled)
                {
                    matchedRule = rule;
                    if (rule.Connection.Engine == ConnectionEngine.Mirage)
                    {
                        var mirage = rule.Connection.MirageOptions;
                        if (mirage.Action == MirageAction.Redirect302 &&
                            !string.IsNullOrWhiteSpace(mirage.RedirectTargetHost))
                        {
                            // Gate 4: Community Redirect302 targets must match compiled-in trusted CDN suffixes
                            if (rule.IsCommunityRule && !CdnVendorTrustBaseline.IsTrustedRedirectHost(mirage.RedirectTargetHost))
                            {
                                ctx.Response.StatusCode = 403;
                                PublishMirageTelemetry(host, rule.Id, 403, sw.ElapsedMilliseconds,
                                    $"[Security][Gate4] Blocked untrusted Redirect302 target '{mirage.RedirectTargetHost}'");
                                return;
                            }

                            var scheme = string.IsNullOrWhiteSpace(mirage.RedirectScheme) ? "https" : mirage.RedirectScheme;
                            var location = $"{scheme}://{mirage.RedirectTargetHost.Trim()}{ctx.Request.Path}{ctx.Request.QueryString}";
                            ctx.Response.StatusCode = 302;
                            ctx.Response.Headers["Location"] = location;
                            PublishMirageTelemetry(host, rule.Id, 302, sw.ElapsedMilliseconds, $"Mirage Redirect302 -> {location}");
                            return;
                        }

                        if (mirage.Action == MirageAction.StaticRespond)
                        {
                            // Gate 4: Community StaticRespond restricted to application/json or text/plain (<=4KB)
                            if (rule.IsCommunityRule && !CdnVendorTrustBaseline.IsAllowedStaticRespond(mirage, out var violation))
                            {
                                ctx.Response.StatusCode = 403;
                                PublishMirageTelemetry(host, rule.Id, 403, sw.ElapsedMilliseconds,
                                    $"[Security][Gate4] Blocked StaticRespond: {violation}");
                                return;
                            }

                            var code = mirage.StaticStatusCode ?? 200;
                            ctx.Response.StatusCode = code;
                            if (mirage.StaticHeaders is not null)
                            {
                                foreach (var (key, val) in mirage.StaticHeaders)
                                {
                                    ctx.Response.Headers[key] = val;
                                }
                            }

                            if (!string.IsNullOrEmpty(mirage.StaticBody))
                            {
                                await Microsoft.AspNetCore.Http.HttpResponseWritingExtensions
                                    .WriteAsync(ctx.Response, mirage.StaticBody, ctx.RequestAborted)
                                    .ConfigureAwait(false);
                            }

                            PublishMirageTelemetry(host, rule.Id, code, sw.ElapsedMilliseconds, $"Mirage StaticRespond -> {code}");
                            return;
                        }
                    }

                    // Automatic local HTTP -> HTTPS upgrade for any matched rule (prevents plaintext port 80 GFW RST)
                    if (!ctx.Request.IsHttps)
                    {
                        var isGetOrHead = string.Equals(ctx.Request.Method, "GET", StringComparison.OrdinalIgnoreCase) ||
                                          string.Equals(ctx.Request.Method, "HEAD", StringComparison.OrdinalIgnoreCase);
                        var redirectCode = isGetOrHead ? 301 : 307;
                        var httpsLocation = $"https://{host}{ctx.Request.Path}{ctx.Request.QueryString}";
                        ctx.Response.StatusCode = redirectCode;
                        ctx.Response.Headers["Location"] = httpsLocation;
                        ctx.Response.Headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
                        PublishMirageTelemetry(host, rule.Id, redirectCode, sw.ElapsedMilliseconds, $"Mirage HTTP->HTTPS {redirectCode} -> {httpsLocation}");
                        return;
                    }
                }

                // Reinforce HSTS on HTTPS responses so browsers automatically upgrade future http:// visits
                if (ctx.Request.IsHttps)
                {
                    ctx.Response.OnStarting(() =>
                    {
                        if (!ctx.Response.Headers.ContainsKey("Strict-Transport-Security"))
                        {
                            ctx.Response.Headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
                        }

                        return Task.CompletedTask;
                    });
                }

                await next().ConfigureAwait(false);

                if (!string.IsNullOrWhiteSpace(host))
                {
                    PublishMirageTelemetry(
                        host,
                        matchedRule?.Id,
                        ctx.Response.StatusCode,
                        sw.ElapsedMilliseconds,
                        $"Mirage {ctx.Request.Method} {ctx.Request.Path} -> {ctx.Response.StatusCode} ({sw.ElapsedMilliseconds}ms)");
                }
            });

            app.MapReverseProxy();

            await app.StartAsync(cancellationToken).ConfigureAwait(false);

            _app = app;
            (ListenEndPoint, PlainHttpListenEndPoint) = ResolveBoundEndPoints(
                app,
                options.ListenAddress,
                options.ListenPort,
                options.PlainHttpListenPort);
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_app is null)
            {
                return;
            }

            var app = _app;
            _app = null;
            ListenEndPoint = null;
            PlainHttpListenEndPoint = null;

            using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            stopCts.CancelAfter(TimeSpan.FromMilliseconds(1000));
            try
            {
                await app.StopAsync(stopCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Bounded shutdown so idle keep-alive connections never stall mode switches
            }

            await app.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public Task ReloadRoutesAsync(IReadOnlyList<RuleDocument> rules, CancellationToken cancellationToken = default)
    {
        _proxyConfigProvider.UpdateFromRules(rules, _defaultUpstreamPort);
        return Task.CompletedTask;
    }

    public static void ValidateBindEndpoint(IPAddress address, int port)
    {
        if (port == 443 || port == 80)
        {
            throw new InvalidOperationException(
                $"Mirage MUST NEVER bind privileged port {address}:{port}. Listen exclusively on a loopback high port (default 127.0.0.1:28443).");
        }
    }

    private static (IPEndPoint HttpsEp, IPEndPoint? HttpEp) ResolveBoundEndPoints(
        WebApplication app,
        IPAddress requestedAddress,
        int requestedHttpsPort,
        int? requestedHttpPort)
    {
        IPEndPoint? httpsEp = null;
        IPEndPoint? httpEp = null;

        var server = app.Services.GetRequiredService<IServer>();
        var addressesFeature = server.Features.Get<IServerAddressesFeature>();
        if (addressesFeature is not null)
        {
            foreach (var addr in addressesFeature.Addresses)
            {
                if (Uri.TryCreate(addr, UriKind.Absolute, out var uri))
                {
                    var ip = IPAddress.TryParse(uri.Host, out var parsed) ? parsed : requestedAddress;
                    var ep = new IPEndPoint(ip, uri.Port);
                    if (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
                    {
                        httpsEp = ep;
                    }
                    else if (string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase))
                    {
                        httpEp = ep;
                    }
                }
            }
        }

        httpsEp ??= new IPEndPoint(requestedAddress, requestedHttpsPort);
        if (httpEp is null && requestedHttpPort.HasValue)
        {
            httpEp = new IPEndPoint(requestedAddress, requestedHttpPort.Value);
        }

        return (httpsEp, httpEp);
    }

    private void PublishMirageTelemetry(string domain, string? ruleId, int statusCode, long elapsedMs, string message)
    {
        _telemetrySink?.Publish(new TelemetryEventDto
        {
            Kind = statusCode >= 500 ? TelemetryEventKind.Log : TelemetryEventKind.ConnectionHit,
            Domain = domain,
            RuleId = ruleId,
            Engine = ConnectionEngine.Mirage,
            RttMs = elapsedMs,
            Message = message
        });
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _proxyConfigProvider.Dispose();
        _lifecycleLock.Dispose();
    }
}
