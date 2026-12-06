using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;
using FragMirage.EdgeOpt;
using FragMirage.Engine.Mirage;
using FragMirage.Ingress;
using FragMirage.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class SupplementV11Tests : IDisposable
{
    private readonly string _tempDir;

    public SupplementV11Tests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"FragMirageV11Tests_{Guid.NewGuid():N}");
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
    public void FastlyModulo4_ClassifyFastlySlice_MapsThirdOctetMod4Correctly()
    {
        var samples = new[]
        {
            ("fastly_a", "199.232.1.133"),
            ("fastly_b", "151.101.2.248"),
            ("fastly_c", "167.82.3.52"),
            ("fastly_d", "185.199.108.133")
        };

        foreach (var (expectedPool, ipStr) in samples)
        {
            var ip = IPAddress.Parse(ipStr);
            Assert.Equal(expectedPool, CidrMatcher.ClassifyFastlySlice(ip));
        }
    }

    [Fact]
    public void CloudFrontCnBlacklist_ExcludeCidrs_BlocksChinaNodesAndAllowsGlobalEdges()
    {
        var repoRoot = FindRepoRoot();
        var cfPath = Path.Combine(repoRoot, "assets", "pools", "cloudfront_global.json");
        var def = JsonSerializer.Deserialize(File.ReadAllText(cfPath), FragMirageJsonContext.Default.EdgePoolDefinition);
        Assert.NotNull(def);
        Assert.NotEmpty(def.ExcludeCidrs);

        var matcher = new CidrMatcher(def.ExcludeCidrs);

        // China NWCD / Sinnet CloudFront IPs MUST be excluded
        var cnIps = new[]
        {
            IPAddress.Parse("52.82.130.10"),
            IPAddress.Parse("111.13.171.150"),
            IPAddress.Parse("180.163.57.20"),
            IPAddress.Parse("58.254.138.50")
        };

        // Global CloudFront IPs MUST pass
        var globalIps = new[]
        {
            IPAddress.Parse("13.33.147.212"),
            IPAddress.Parse("3.165.102.66"),
            IPAddress.Parse("54.192.248.113")
        };

        var filtered = matcher.FilterExcluded(cnIps.Concat(globalIps));
        Assert.Equal(globalIps.Length, filtered.Count);
        foreach (var g in globalIps)
        {
            Assert.Contains(g, filtered);
        }

        foreach (var cn in cnIps)
        {
            Assert.DoesNotContain(cn, filtered);
        }
    }

    [Fact]
    public async Task RulesManager_MutexGroup_AutomaticallyDisablesConflictingEnabledRule()
    {
        var builtinDir = Path.Combine(_tempDir, "rules", "builtin");
        var userDir = Path.Combine(_tempDir, "rules", "user");
        Directory.CreateDirectory(builtinDir);
        Directory.CreateDirectory(userDir);

        var ruleStandard = new RuleDocument
        {
            Id = "rule_0010",
            Priority = 100,
            Enabled = true,
            MutexGroup = "steam_store_region",
            Match = new RuleMatch { Domains = ["store.steampowered.com"] }
        };

        var ruleUnlock = new RuleDocument
        {
            Id = "rule_0011",
            Priority = 100,
            Enabled = false,
            MutexGroup = "steam_store_region",
            Match = new RuleMatch { Domains = ["store.steampowered.com"] }
        };

        await File.WriteAllBytesAsync(
            Path.Combine(builtinDir, "rule_0010.json"),
            JsonSerializer.SerializeToUtf8Bytes(ruleStandard, FragMirageJsonContext.Default.RuleDocument));
        await File.WriteAllBytesAsync(
            Path.Combine(builtinDir, "rule_0011.json"),
            JsonSerializer.SerializeToUtf8Bytes(ruleUnlock, FragMirageJsonContext.Default.RuleDocument));

        using var manager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = builtinDir,
            UserDirectory = userDir
        });

        await manager.ReloadAsync();
        Assert.True(manager.TryMatchDomain("store.steampowered.com", out var before));
        Assert.Equal("rule_0010", before.Id);

        // Enable rule_0011 in the same mutexGroup -> rule_0010 must automatically become disabled!
        await manager.SaveUserOverrideAsync(ruleUnlock with { Enabled = true });

        Assert.True(manager.GetRuleById("rule_0011")!.Enabled);
        Assert.False(manager.GetRuleById("rule_0010")!.Enabled);
        Assert.True(manager.TryMatchDomain("store.steampowered.com", out var after));
        Assert.Equal("rule_0011", after.Id);
    }

    [Fact]
    public async Task MirageEngineHost_SupportsRedirect302_StaticRespond_AndPlainHttp80Listener()
    {
        // Validate forbidden port 80 bindings are rejected, while loopback high ports are allowed
        Assert.Throws<InvalidOperationException>(() => MirageEngineHost.ValidateBindEndpoint(IPAddress.Any, 80));
        Assert.Throws<InvalidOperationException>(() => MirageEngineHost.ValidateBindEndpoint(IPAddress.Loopback, 80));
        Assert.Throws<InvalidOperationException>(() => MirageEngineHost.ValidateBindEndpoint(IPAddress.Parse("127.24.0.1"), 80));
        MirageEngineHost.ValidateBindEndpoint(IPAddress.Loopback, 28080);

        var redirectRule = new RuleDocument
        {
            Id = "rule_redir",
            Priority = 100,
            Enabled = true,
            Match = new RuleMatch { Domains = ["baishan.steam.test"], CaptureHttp80 = true },
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Mirage,
                MirageOptions = new MirageOptions
                {
                    Action = MirageAction.Redirect302,
                    RedirectTargetHost = "ali-mirror.steam.test",
                    RedirectScheme = "https"
                }
            }
        };

        var staticRule = new RuleDocument
        {
            Id = "rule_ping",
            Priority = 100,
            Enabled = true,
            Match = new RuleMatch { Domains = ["ping.f76.test"], CaptureHttp80 = true },
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Mirage,
                MirageOptions = new MirageOptions
                {
                    Action = MirageAction.StaticRespond,
                    StaticStatusCode = 200,
                    StaticBody = "pong-ok",
                    StaticHeaders = new Dictionary<string, string> { ["X-FragMirage"] = "synthetic" }
                }
            }
        };

        using var ca = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, "ca_v11")
        });

        var ruleEngine = new InMemoryRuleEngine([redirectRule, staticRule]);
        var socketFactory = new DaemonSocketFactory(new SelfPortRegistry());
        var edgeOpt = new DummyEdgeOptimizer();

        await using var host = new MirageEngineHost(ca, socketFactory, ruleEngine, edgeOpt);
        await host.StartAsync(new MirageStartOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            PlainHttpListenPort = 0
        });

        Assert.NotNull(host.PlainHttpListenEndPoint);
        var httpPort = host.PlainHttpListenEndPoint!.Port;

        using var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        using var client = new HttpClient(handler);

        // 1. Test Redirect302
        using var redirReq = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{httpPort}/depot/123?token=abc");
        redirReq.Headers.Host = "baishan.steam.test";
        using var redirResp = await client.SendAsync(redirReq);
        Assert.Equal(HttpStatusCode.Redirect, redirResp.StatusCode);
        Assert.Equal("https://ali-mirror.steam.test/depot/123?token=abc", redirResp.Headers.Location?.ToString());

        // 2. Test StaticRespond
        using var pingReq = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{httpPort}/health");
        pingReq.Headers.Host = "ping.f76.test";
        using var pingResp = await client.SendAsync(pingReq);
        Assert.Equal(HttpStatusCode.OK, pingResp.StatusCode);
        Assert.Equal("pong-ok", await pingResp.Content.ReadAsStringAsync());
        Assert.Equal("synthetic", pingResp.Headers.GetValues("X-FragMirage").Single());

        await host.StopAsync();
    }

    [Fact]
    public void EdgeOptManager_ColdStart_ImmediatelyServesCuratedSeedIpsBeforeFirstRefresh()
    {
        var poolsDir = Path.Combine(FindRepoRoot(), "assets", "pools");
        var socketFactory = new DaemonSocketFactory(new SelfPortRegistry());
        using var geoCollector = new GeoDnsEcsCollector(socketFactory);
        using var edgeOpt = new EdgeOptManager(new AnycastCidrScanner(), geoCollector, new EndpointProber(socketFactory));

        edgeOpt.LoadPoolDefinitionsFromDirectory(poolsDir);

        // Immediately after loading pools (before any network RefreshPoolAsync), GetBestIp must return a SeedIP
        Assert.NotNull(edgeOpt.GetBestIp("cloudfront_global"));
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "FragMirage.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate FragMirage.sln.");
    }

    private sealed class InMemoryRuleEngine(IReadOnlyList<RuleDocument> rules) : IRuleEngine
    {
        private readonly DomainTrie _trie = DomainTrie.Build(rules);
        public IRuleSnapshot CurrentSnapshot => throw new NotSupportedException();
        public bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? rule)
            => _trie.TryMatch(domain, out rule);
        public IReadOnlyList<RuleDocument> GetAllRules() => rules;
        public RuleDocument? GetRuleById(string id) => rules.FirstOrDefault(r => r.Id == id);
        public Task<IRuleSnapshot> ReloadAsync(CancellationToken cancellationToken = default) => Task.FromResult(CurrentSnapshot);
        public Task<RuleDocument> SaveUserOverrideAsync(RuleDocument rule, CancellationToken cancellationToken = default) => Task.FromResult(rule);
        public Task<bool> DeleteUserOverrideAsync(string id, CancellationToken cancellationToken = default) => Task.FromResult(false);
    }

    private sealed class DummyEdgeOptimizer : IEdgeOptimizer
    {
        public IPAddress? GetBestIp(string poolKey) => null;
        public IReadOnlyList<EdgeEndpointScore> GetTopEndpoints(string poolKey, int count = 4) => [];
        public IReadOnlyList<EdgePoolStatus> GetAllPools() => [];
        public void RegisterPool(EdgePoolDefinition definition) { }
        public void SyncPoolsFromRules(IReadOnlyList<RuleDocument> rules) { }
        public void ReportFailure(string poolKey, IPAddress failedIp) { }
        public Task<EdgePoolStatus> RefreshPoolAsync(string poolKey, CancellationToken cancellationToken = default)
            => Task.FromResult(new EdgePoolStatus { PoolKey = poolKey });
    }
}
