using System.Buffers.Binary;
using System.Net;
using System.Text;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;
using FragMirage.EdgeOpt;
using FragMirage.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class MetaRulesDatAndCleanDohTests : IDisposable
{
    private readonly string _tempDir;

    public MetaRulesDatAndCleanDohTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"FragMirageMetaTests_{Guid.NewGuid():N}");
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
    public void MetaRulesDatClient_ParseList_MapsPlusWildcards_KeepsExact_AndSkipsRegexpWithDebugLog()
    {
        const string sampleList = """
            # MetaCubeX geosite sample
            +.pixiv.net
            +.fanbox.cc # inline comment
            pixiv.org
            .booth.pm
            full:accounts.pixiv.net
            regexp:^img[0-9]+\.pixiv\.net$
            REGEXP:.*-test\.example\.org$
            // comment line

            """;

        var logs = new List<string>();
        var parsed = MetaRulesDatClient.ParseList(sampleList, logs.Add);

        Assert.Contains("pixiv.net", parsed.Patterns);
        Assert.Contains("*.pixiv.net", parsed.Patterns);
        Assert.Contains("fanbox.cc", parsed.Patterns);
        Assert.Contains("*.fanbox.cc", parsed.Patterns);
        Assert.Contains("pixiv.org", parsed.Patterns);
        Assert.DoesNotContain("*.pixiv.org", parsed.Patterns);
        Assert.Contains("*.booth.pm", parsed.Patterns);
        Assert.Contains("accounts.pixiv.net", parsed.Patterns);

        Assert.Equal(2, parsed.SkippedRegexpCount);
        Assert.Equal(2, parsed.SkippedRegexpLines.Count);
        Assert.Equal(2, logs.Count);
        Assert.All(logs, msg => Assert.Contains("regexp", msg, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task MetaRulesDatClient_DownloadsCachesAndCompilesIntoDomainTrie_WithPriorityOverride()
    {
        var cacheDir = Path.Combine(_tempDir, "cache", "geosite");
        var builtinDir = Path.Combine(_tempDir, "rules", "builtin");
        var userDir = Path.Combine(_tempDir, "rules", "user");
        Directory.CreateDirectory(builtinDir);
        Directory.CreateDirectory(userDir);

        var mirrorContent = "+.pixiv.net\n+.pximg.net\n+.sketch.pixiv.net\nregexp:^ad\\..*$\n";
        var requests = 0;
        var handler = new StubHttpHandler(_ =>
        {
            Interlocked.Increment(ref requests);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(mirrorContent, Encoding.UTF8, "text/plain")
            };
        });

        using var httpClient = new HttpClient(handler);
        using var metaClient = new MetaRulesDatClient(
            httpClient,
            new MetaRulesDatClientOptions
            {
                MirrorBaseUrl = "https://mirror.local/meta-rules-dat",
                CacheDirectory = cacheDir,
                CacheTtl = TimeSpan.FromHours(12)
            });

        Assert.Equal(
            "https://mirror.local/meta-rules-dat/geo/geosite/pixiv.list",
            metaClient.BuildGeositeUrl("pixiv"));

        var rulePixiv = new RuleDocument
        {
            Id = "rule_0007",
            Priority = 100,
            Enabled = true,
            Match = new RuleMatch
            {
                Domains = ["pixiv.net"],
                GeositeCodes = ["pixiv"]
            },
            IpOptimization = new IpOptimizationConfig
            {
                Enabled = true,
                Provider = IpOptimizationProvider.CidrAnycast,
                PoolKey = "cloudflare_v4"
            },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Frag }
        };

        var rulePximg = new RuleDocument
        {
            Id = "rule_0008",
            Priority = 150,
            Enabled = true,
            Match = new RuleMatch
            {
                Domains = ["pximg.net", "*.pximg.net"]
            },
            IpOptimization = new IpOptimizationConfig
            {
                Enabled = true,
                Provider = IpOptimizationProvider.CleanDoh,
                PoolKey = "pixiv_pximg_clean_doh",
                StaticFallbackIps = ["210.140.92.140"]
            },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Frag }
        };

        await File.WriteAllBytesAsync(
            Path.Combine(builtinDir, "rule_0007.json"),
            JsonSerializer.SerializeToUtf8Bytes(rulePixiv, FragMirageJsonContext.Default.RuleDocument));
        await File.WriteAllBytesAsync(
            Path.Combine(builtinDir, "rule_0008.json"),
            JsonSerializer.SerializeToUtf8Bytes(rulePximg, FragMirageJsonContext.Default.RuleDocument));

        using var manager = new RulesManager(
            new RulesManagerOptions
            {
                BuiltinDirectory = builtinDir,
                UserDirectory = userDir,
                GeositeCacheDirectory = cacheDir
            },
            metaClient);

        await manager.ReloadAsync();
        Assert.Equal(1, requests);
        Assert.True(File.Exists(Path.Combine(cacheDir, "pixiv.list")));

        // Geosite-sourced subdomain matches rule_0007
        Assert.True(manager.TryMatchDomain("live.sketch.pixiv.net", out var sketchRule));
        Assert.Equal("rule_0007", sketchRule.Id);

        // Higher-priority rule_0008 wins for pximg even though geosite:pixiv also listed +.pximg.net
        Assert.True(manager.TryMatchDomain("i.pximg.net", out var pximgRule));
        Assert.Equal("rule_0008", pximgRule.Id);
        Assert.Equal(IpOptimizationProvider.CleanDoh, pximgRule.IpOptimization.Provider);

        // Reloading again uses fresh local cache without extra HTTP requests
        await manager.ReloadAsync();
        Assert.Equal(1, requests);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void AnycastCidrScanner_ThirdOctetMod4Filter_SlicesFullFastlyUpstreamListAccurately(int mod4)
    {
        var upstreamCidrs = AnycastCidrScanner.ParseCidrs(["151.101.0.0/16", "146.75.0.0/17"]);

        var filtered = AnycastCidrScanner.FilterByThirdOctetMod4(upstreamCidrs, mod4);
        Assert.Equal(64 + 32, filtered.Count); // 256/4 + 128/4 /24 blocks
        Assert.All(filtered, cidr =>
        {
            Assert.Equal(24, cidr.PrefixLength);
            var thirdOctet = (int)((cidr.Network >> 8) & 0xFF);
            Assert.Equal(mod4, thirdOctet % 4);
        });

        var sampled = AnycastCidrScanner.Sample(upstreamCidrs, sampleCount: 64, random: new Random(42), thirdOctetMod4Filter: mod4);
        Assert.NotEmpty(sampled);
        Assert.All(sampled, ip =>
        {
            var bytes = ip.GetAddressBytes();
            Assert.Equal(mod4, bytes[2] % 4);
        });
    }

    [Fact]
    public async Task EdgeOptManager_CleanDoh_QueriesMultipleResolversAndMergesFallbackSeeds()
    {
        var resolverHits = 0;
        var dohHandler = new StubHttpHandler(req =>
        {
            Interlocked.Increment(ref resolverHits);
            var responseIp = req.RequestUri!.Host.Contains("google", StringComparison.OrdinalIgnoreCase)
                ? IPAddress.Parse("210.140.131.145")
                : IPAddress.Parse("210.140.131.147");
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(BuildMinimalDnsAResponse(responseIp))
            };
        });

        using var httpClient = new HttpClient(dohHandler);
        using var collector = new GeoDnsEcsCollector(
            httpClient,
            dohResolvers: [new Uri("https://dns.google/dns-query"), new Uri("https://dns.alidns.com/dns-query")]);

        var probedCandidates = new List<IPAddress>();
        var fakeProber = new StubEndpointProber((candidates, host) =>
        {
            probedCandidates.AddRange(candidates);
            return candidates
                .Select((ip, idx) => new EdgeEndpointScore
                {
                    IpAddress = ip.ToString(),
                    RttMs = 15 + idx * 5,
                    TtfbMs = 30 + idx * 5,
                    Score = 20 + idx * 5,
                    MeasuredAt = DateTimeOffset.UtcNow
                })
                .ToArray();
        });

        using var manager = new EdgeOptManager(new AnycastCidrScanner(), collector, fakeProber);
        manager.RegisterPool(new EdgePoolDefinition
        {
            PoolKey = "pixiv_pximg_clean_doh",
            Provider = IpOptimizationProvider.CleanDoh,
            ProbeHost = "i.pximg.net",
            StaticFallbackIps = ["210.140.92.140", "210.140.92.145"]
        });

        var status = await manager.RefreshPoolAsync("pixiv_pximg_clean_doh");
        Assert.Equal(2, resolverHits);
        Assert.Equal(IpOptimizationProvider.CleanDoh, status.Provider);
        Assert.Contains(IPAddress.Parse("210.140.131.145"), probedCandidates);
        Assert.Contains(IPAddress.Parse("210.140.131.147"), probedCandidates);
        Assert.Contains(IPAddress.Parse("210.140.92.140"), probedCandidates);
        Assert.Contains(IPAddress.Parse("210.140.92.145"), probedCandidates);
        Assert.NotNull(manager.GetBestIp("pixiv_pximg_clean_doh"));
    }

    [Fact]
    public void Contracts_JsonSourceGen_RoundTripsGeositeCleanDohAndMod4PoolFields()
    {
        var rule = new RuleDocument
        {
            Id = "rule_0099",
            Match = new RuleMatch { Domains = ["pixiv.net"], GeositeCodes = ["pixiv", "github"] },
            IpOptimization = new IpOptimizationConfig { Enabled = true, Provider = IpOptimizationProvider.CleanDoh, PoolKey = "pximg" }
        };

        var ruleJson = JsonSerializer.Serialize(rule, FragMirageJsonContext.Default.RuleDocument);
        Assert.Contains("\"provider\": \"clean_doh\"", ruleJson);
        Assert.Contains("\"geositeCodes\"", ruleJson);

        var parsedRule = JsonSerializer.Deserialize(ruleJson, FragMirageJsonContext.Default.RuleDocument);
        Assert.NotNull(parsedRule);
        Assert.Equal(IpOptimizationProvider.CleanDoh, parsedRule.IpOptimization.Provider);
        Assert.Equal(["pixiv", "github"], parsedRule.Match.GeositeCodes);

        var pool = new EdgePoolDefinition
        {
            PoolKey = "fastly_b",
            Provider = IpOptimizationProvider.CidrAnycast,
            UpstreamCidrListUrl = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/fastly.list",
            ThirdOctetMod4Filter = 2
        };

        var poolJson = JsonSerializer.Serialize(pool, FragMirageJsonContext.Default.EdgePoolDefinition);
        var parsedPool = JsonSerializer.Deserialize(poolJson, FragMirageJsonContext.Default.EdgePoolDefinition);
        Assert.NotNull(parsedPool);
        Assert.Equal(2, parsedPool.ThirdOctetMod4Filter);
        Assert.Equal(pool.UpstreamCidrListUrl, parsedPool.UpstreamCidrListUrl);
    }

    [Fact]
    public async Task DohBenchmarkService_RanksReachableFastestFirst_RejectsFailures_AndSupportsCustomUrls()
    {
        var handler = new DelayedDohHandler(new Dictionary<string, (int DelayMs, HttpStatusCode Status, IPAddress? Ip)>(StringComparer.OrdinalIgnoreCase)
        {
            ["https://cloudflare-dns.com/dns-query"] = (10, HttpStatusCode.OK, IPAddress.Parse("104.16.132.229")),
            ["https://dns.google/dns-query"] = (80, HttpStatusCode.OK, IPAddress.Parse("104.16.133.229")),
            ["https://custom.doh.test/dns-query"] = (35, HttpStatusCode.OK, IPAddress.Parse("104.16.132.229")),
            ["https://broken.doh.test/dns-query"] = (5, HttpStatusCode.BadGateway, null)
        });

        using var http = new HttpClient(handler);
        using var bench = new DohBenchmarkService(http);

        var result = await bench.BenchmarkAsync([
            "https://dns.google/dns-query",
            "https://broken.doh.test/dns-query",
            "https://custom.doh.test/dns-query",
            "https://cloudflare-dns.com/dns-query",
            "http://not-https.test/dns-query"
        ]);

        Assert.Equal(5, result.Endpoints.Count);
        Assert.Equal("https://cloudflare-dns.com/dns-query", result.BestUrl);
        Assert.True(result.Endpoints[0].Reachable);
        Assert.Equal("https://cloudflare-dns.com/dns-query", result.Endpoints[0].Url);
        Assert.False(result.Endpoints[0].IsCustom);

        var custom = Assert.Single(result.Endpoints, e => e.Url == "https://custom.doh.test/dns-query");
        Assert.True(custom.IsCustom);
        Assert.True(custom.Reachable);

        var broken = Assert.Single(result.Endpoints, e => e.Url == "https://broken.doh.test/dns-query");
        Assert.False(broken.Reachable);

        var nonHttps = Assert.Single(result.Endpoints, e => e.Url == "http://not-https.test/dns-query");
        Assert.False(nonHttps.Reachable);
    }

    private sealed class DelayedDohHandler(
        Dictionary<string, (int DelayMs, HttpStatusCode Status, IPAddress? Ip)> table) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri?.ToString() ?? string.Empty;
            if (!table.TryGetValue(url, out var entry))
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            }

            await Task.Delay(entry.DelayMs, cancellationToken);
            if (entry.Status != HttpStatusCode.OK || entry.Ip is null)
            {
                return new HttpResponseMessage(entry.Status);
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(BuildMinimalDnsAResponse(entry.Ip))
            };
        }
    }

    private static byte[] BuildMinimalDnsAResponse(IPAddress ip)
    {
        using var ms = new MemoryStream(64);
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x8180); // Standard response, NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 0);      // QDCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], 1);      // ANCOUNT = 1
        ms.Write(header);

        ms.WriteByte(0x00); // root name
        Span<byte> rr = stackalloc byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(rr[0..2], DnsWireCodec.TypeA);
        BinaryPrimitives.WriteUInt16BigEndian(rr[2..4], DnsWireCodec.ClassIn);
        BinaryPrimitives.WriteUInt32BigEndian(rr[4..8], 60);
        BinaryPrimitives.WriteUInt16BigEndian(rr[8..10], 4);
        ms.Write(rr);
        ms.Write(ip.GetAddressBytes());
        return ms.ToArray();
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private sealed class StubEndpointProber(Func<IReadOnlyList<IPAddress>, string, IReadOnlyList<EdgeEndpointScore>> handler) : IEndpointProber
    {
        public Task<IReadOnlyList<EdgeEndpointScore>> ProbeAsync(
            IReadOnlyList<IPAddress> candidates,
            string probeHost,
            bool verifyCert = true,
            CancellationToken cancellationToken = default)
            => Task.FromResult(handler(candidates, probeHost));
    }
}
