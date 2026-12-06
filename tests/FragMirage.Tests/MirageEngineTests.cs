using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Engine.Mirage;
using FragMirage.Ingress;
using FragMirage.Ingress.Windows;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace FragMirage.Tests;

public sealed class MirageEngineTests : IDisposable
{
    private readonly string _tempDir;

    public MirageEngineTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"FragMirageMirageTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void CertificateAuthority_PersistsRootCa_IssuesValid7DayLeafWithSan_AndEnforcesLruCapacity()
    {
        var certDir = Path.Combine(_tempDir, "ca1");
        string firstThumbprint;

        using (var ca1 = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = certDir,
            LeafCacheCapacity = 3
        }))
        {
            var root = ca1.GetOrCreateRootCa();
            firstThumbprint = root.Thumbprint;
            Assert.NotNull(root.GetECDsaPublicKey());

            var leaf = ca1.GetOrCreateLeafCertificate("media.steamcommunity.com");
            var sans = UpstreamCertificateValidator.ExtractCertificateDnsNames(leaf);
            Assert.Contains("media.steamcommunity.com", sans);

            var validityDays = (leaf.NotAfter - leaf.NotBefore).TotalDays;
            Assert.InRange(validityDays, 6.9, 7.1);

            // Verify leaf chains cleanly to generated Root CA
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            Assert.True(chain.Build(leaf));

            // LRU capacity = 3
            ca1.GetOrCreateLeafCertificate("host2.example.com");
            ca1.GetOrCreateLeafCertificate("host3.example.com");
            Assert.Equal(3, ca1.CachedLeafCount);

            ca1.GetOrCreateLeafCertificate("host4.example.com");
            Assert.Equal(3, ca1.CachedLeafCount);
        }

        // Reloading from disk must reuse the persisted Root CA
        using var ca2 = new CertificateAuthorityService(new CertificateAuthorityOptions { CertDirectory = certDir });
        Assert.Equal(firstThumbprint, ca2.GetOrCreateRootCa().Thumbprint);
    }

    [Fact]
    public void DynamicLeafCertificateSelector_FallsBackToNatDomainResolver_WhenSniAbsent()
    {
        using var ca = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, "ca_nat")
        });

        var natResolver = new FakeNatResolver("nat-fallback.example.com");
        var selector = new DynamicLeafCertificateSelector(ca, natResolver);

        Assert.Equal("explicit.example.com", selector.ResolveEffectiveHost(null, "explicit.example.com"));
        Assert.Equal("localhost", selector.ResolveEffectiveHost(null, null));
    }

    [Fact]
    public void UpstreamCertificateValidator_EnforcesChainAndSanMatching_AndRespectsVerifyFlag()
    {
        using var ca = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, "ca_upstream")
        });

        var root = ca.GetOrCreateRootCa();
        var steamLeaf = ca.GetOrCreateLeafCertificate("media.steamcommunity.com");
        var evilLeaf = ca.GetOrCreateLeafCertificate("evil.attacker.org");

        var strictOptions = new MirageOptions
        {
            SniOverride = "front.benign.local",
            AllowedCertDomains = ["*.steamcommunity.com", "steamcommunity.com"],
            VerifyUpstreamCert = true
        };

        // Valid chain + wildcard SAN match -> accepted
        Assert.True(UpstreamCertificateValidator.Validate(
            steamLeaf,
            null,
            SslPolicyErrors.RemoteCertificateNameMismatch,
            strictOptions,
            [],
            additionalTrustedRoot: root));

        // Valid chain + mismatched SAN -> rejected
        Assert.False(UpstreamCertificateValidator.Validate(
            evilLeaf,
            null,
            SslPolicyErrors.RemoteCertificateNameMismatch,
            strictOptions,
            [],
            additionalTrustedRoot: root));

        // Untrusted chain (no custom root, OS chain error) -> rejected
        Assert.False(UpstreamCertificateValidator.Validate(
            steamLeaf,
            null,
            SslPolicyErrors.RemoteCertificateChainErrors,
            strictOptions,
            []));

        // Multi-level subdomain must NOT match single-label wildcard
        Assert.False(UpstreamCertificateValidator.MatchesDomainPattern("a.b.steamcommunity.com", "*.steamcommunity.com"));
        Assert.True(UpstreamCertificateValidator.MatchesDomainPattern("media.steamcommunity.com", "*.steamcommunity.com"));

        // VerifyUpstreamCert == false explicitly bypasses validation
        var relaxedOptions = strictOptions with { VerifyUpstreamCert = false };
        Assert.True(UpstreamCertificateValidator.Validate(
            evilLeaf,
            null,
            SslPolicyErrors.RemoteCertificateChainErrors,
            relaxedOptions,
            []));
    }

    [Fact]
    public void MirageEngineHost_RejectsForbidden443Bindings()
    {
        Assert.Throws<InvalidOperationException>(() => MirageEngineHost.ValidateBindEndpoint(IPAddress.Any, 443));
        Assert.Throws<InvalidOperationException>(() => MirageEngineHost.ValidateBindEndpoint(IPAddress.Loopback, 443));
        Assert.Throws<InvalidOperationException>(() => MirageEngineHost.ValidateBindEndpoint(IPAddress.Parse("127.24.0.1"), 443));

        // Loopback high ports are allowed
        MirageEngineHost.ValidateBindEndpoint(IPAddress.Loopback, 28443);
        MirageEngineHost.ValidateBindEndpoint(IPAddress.Loopback, 28080);
    }

    [Fact]
    public async Task EndToEnd_LoopbackHttpsMirageProxy_ForwardsWithSniOverrideAndCertVerification()
    {
        const string targetDomain = "api.steam-test.local";
        const string sniOverride = "front.benign.local";

        using var upstreamCa = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, "upstream_ca"),
            RootCaCommonName = "Test Upstream Root CA"
        });
        var upstreamRoot = upstreamCa.GetOrCreateRootCa();
        var upstreamCert = upstreamCa.GetOrCreateLeafCertificate(targetDomain);

        // 1. Start mock HTTPS upstream server on 127.0.0.1:0
        string? observedUpstreamHost = null;
        string? observedUpstreamSni = null;

        var upstreamBuilder = WebApplication.CreateSlimBuilder();
        upstreamBuilder.Logging.ClearProviders();
        upstreamBuilder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.UseHttps(https =>
                {
                    https.ServerCertificateSelector = (_, sni) =>
                    {
                        observedUpstreamSni = sni;
                        return upstreamCert;
                    };
                });
            });
        });

        await using var upstreamApp = upstreamBuilder.Build();
        upstreamApp.MapGet("/hello", (HttpContext ctx) =>
        {
            observedUpstreamHost = ctx.Request.Host.Host;
            return Results.Text("mirage-ok", "text/plain");
        });
        await upstreamApp.StartAsync();

        var upstreamAddress = upstreamApp.Services
            .GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!
            .Addresses.First();
        var upstreamPort = new Uri(upstreamAddress).Port;

        // 2. Start MirageEngineHost pointing targetDomain -> EdgeOpt IP 127.0.0.1:{upstreamPort} with SniOverride
        using var mirageCa = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, "mirage_ca"),
            RootCaCommonName = "FragMirage Local Root CA"
        });
        var mirageRoot = mirageCa.GetOrCreateRootCa();

        var rule = new RuleDocument
        {
            Id = "rule_e2e",
            Priority = 100,
            Enabled = true,
            Match = new RuleMatch { Domains = [targetDomain] },
            IpOptimization = new IpOptimizationConfig
            {
                Enabled = true,
                Provider = IpOptimizationProvider.Static,
                PoolKey = "test_pool",
                StaticFallbackIps = ["127.0.0.1"]
            },
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Mirage,
                MirageOptions = new MirageOptions
                {
                    SniOverride = sniOverride,
                    AllowedCertDomains = [targetDomain],
                    VerifyUpstreamCert = true
                }
            }
        };

        var selfPortRegistry = new SelfPortRegistry();
        var socketFactory = new DaemonSocketFactory(selfPortRegistry);
        var ruleEngine = new SingleRuleEngine(rule);
        var edgeOptimizer = new FixedEdgeOptimizer("test_pool", IPAddress.Loopback);

        await using var mirageHost = new MirageEngineHost(
            mirageCa,
            socketFactory,
            ruleEngine,
            edgeOptimizer,
            additionalTrustedRoot: upstreamRoot,
            defaultUpstreamPort: upstreamPort);

        await mirageHost.StartAsync(new MirageStartOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            PlainHttpListenPort = null
        });

        Assert.True(mirageHost.IsRunning);
        Assert.NotNull(mirageHost.ListenEndPoint);
        var miragePort = mirageHost.ListenEndPoint!.Port;

        // 3. Send HTTPS request to MirageEngineHost with SNI = targetDomain & Host = targetDomain
        X509Certificate2? presentedMirageCert = null;
        using var clientHandler = new SocketsHttpHandler
        {
            ConnectCallback = async (_, ct) =>
            {
                var sock = new System.Net.Sockets.Socket(
                    System.Net.Sockets.AddressFamily.InterNetwork,
                    System.Net.Sockets.SocketType.Stream,
                    System.Net.Sockets.ProtocolType.Tcp);
                await sock.ConnectAsync(IPAddress.Loopback, miragePort, ct);
                return new System.Net.Sockets.NetworkStream(sock, ownsSocket: true);
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                TargetHost = targetDomain,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    presentedMirageCert = new X509Certificate2(cert!);
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(mirageRoot);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return chain.Build(presentedMirageCert);
                }
            }
        };

        using var httpClient = new HttpClient(clientHandler);
        var response = await httpClient.GetAsync($"https://{targetDomain}:{miragePort}/hello");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("mirage-ok", body);
        Assert.Equal(targetDomain, observedUpstreamHost);
        Assert.Equal(sniOverride, observedUpstreamSni);

        Assert.NotNull(presentedMirageCert);
        Assert.Contains(targetDomain, UpstreamCertificateValidator.ExtractCertificateDnsNames(presentedMirageCert!));
        presentedMirageCert!.Dispose();

        await mirageHost.StopAsync();
        await upstreamApp.StopAsync();
    }

    private sealed class FakeNatResolver(string domain) : INatDomainResolver
    {
        public bool TryResolveDomain(IPEndPoint remoteEndPoint, [NotNullWhen(true)] out string? resolved)
        {
            resolved = domain;
            return true;
        }
    }

    private sealed class SingleRuleEngine(RuleDocument rule) : IRuleEngine
    {
        public IRuleSnapshot CurrentSnapshot => throw new NotSupportedException();
        public bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? matched)
        {
            matched = rule;
            return true;
        }
        public IReadOnlyList<RuleDocument> GetAllRules() => [rule];
        public RuleDocument? GetRuleById(string id) => string.Equals(id, rule.Id, StringComparison.OrdinalIgnoreCase) ? rule : null;
        public Task<IRuleSnapshot> ReloadAsync(CancellationToken cancellationToken = default) => Task.FromResult(CurrentSnapshot);
        public Task<RuleDocument> SaveUserOverrideAsync(RuleDocument updated, CancellationToken cancellationToken = default) => Task.FromResult(updated);
        public Task<bool> DeleteUserOverrideAsync(string id, CancellationToken cancellationToken = default) => Task.FromResult(false);
    }

    private sealed class FixedEdgeOptimizer(string poolKey, IPAddress ip) : IEdgeOptimizer
    {
        public IPAddress? GetBestIp(string key) => string.Equals(key, poolKey, StringComparison.OrdinalIgnoreCase) ? ip : null;
        public IReadOnlyList<EdgeEndpointScore> GetTopEndpoints(string key, int count = 4) => [];
        public IReadOnlyList<EdgePoolStatus> GetAllPools() => [];
        public void RegisterPool(EdgePoolDefinition definition) { }
        public void SyncPoolsFromRules(IReadOnlyList<RuleDocument> rules) { }
        public void ReportFailure(string key, IPAddress failedIp) { }
        public Task<EdgePoolStatus> RefreshPoolAsync(string key, CancellationToken cancellationToken = default)
            => Task.FromResult(new EdgePoolStatus { PoolKey = key, ActiveBestIp = ip.ToString() });
    }
}
