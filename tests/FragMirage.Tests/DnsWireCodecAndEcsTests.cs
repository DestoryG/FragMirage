using System.Buffers.Binary;
using System.Net;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.EdgeOpt;
using Xunit;

namespace FragMirage.Tests;

public sealed class DnsWireCodecAndEcsTests
{
    [Fact]
    public void BuildQueryWithEcs_EncodesRfc7871Option8_AndMasksTrailingBits()
    {
        var query = DnsWireCodec.BuildQueryWithEcs(
            "steamcommunity-a.akamaihd.net",
            IPAddress.Parse("210.130.1.99"),
            sourcePrefixLength: 24,
            qtype: DnsWireCodec.TypeA,
            transactionId: 0x1A2B);

        // Verify DNS Header
        Assert.Equal(0x1A2B, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(0, 2)));
        Assert.Equal(0x0100, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(2, 2))); // RD=1
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(4, 2)));      // QDCOUNT=1
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(10, 2)));     // ARCOUNT=1

        // Round-trip ECS Option parsing
        Assert.True(DnsWireCodec.TryParseEcsOption(query, out var subnet, out var sourcePrefix, out var scopePrefix));
        Assert.Equal(IPAddress.Parse("210.130.1.0"), subnet);
        Assert.Equal(24, sourcePrefix);
        Assert.Equal(0, scopePrefix);
    }

    [Fact]
    public void ParseARecords_DecodesCompressedAnswers_AndIgnoresNonARecords()
    {
        var query = DnsWireCodec.BuildQueryWithEcs("edge.example.net", IPAddress.Parse("203.198.23.0"), 24, transactionId: 0x4242);
        var response = BuildSyntheticDnsResponse(
            query,
            [IPAddress.Parse("23.52.10.11"), IPAddress.Parse("104.88.20.33")]);

        var records = DnsWireCodec.ParseARecords(response);
        Assert.Equal(2, records.Count);
        Assert.Equal(IPAddress.Parse("23.52.10.11"), records[0]);
        Assert.Equal(IPAddress.Parse("104.88.20.33"), records[1]);
    }

    [Fact]
    public async Task GeoDnsEcsCollector_QueriesRegionsWithEcs_DeduplicatesAndFiltersPrivateIps()
    {
        var observedSubnets = new HashSet<string>();
        var handler = new FakeDohHandler(wireQuery =>
        {
            Assert.True(DnsWireCodec.TryParseEcsOption(wireQuery, out var subnet, out var prefix, out _));
            Assert.Equal(24, prefix);
            lock (observedSubnets)
            {
                observedSubnets.Add(subnet!.ToString());
            }

            // Return region-specific unicast IP + a duplicate + a private/FakeIP that must be filtered out
            var regionalIp = subnet!.Equals(IPAddress.Parse("210.130.1.0"))
                ? IPAddress.Parse("23.32.100.10")
                : IPAddress.Parse("23.52.200.20");

            return BuildSyntheticDnsResponse(
                wireQuery,
                [regionalIp, IPAddress.Parse("198.18.0.5"), IPAddress.Parse("10.0.0.1"), IPAddress.Parse("127.0.0.1")]);
        });

        using var httpClient = new HttpClient(handler);
        using var collector = new GeoDnsEcsCollector(
            httpClient,
            regionalPrefixes:
            [
                new EcsRegionPrefix("Tokyo", IPAddress.Parse("210.130.1.0"), 24),
                new EcsRegionPrefix("HongKong", IPAddress.Parse("203.198.23.0"), 24)
            ],
            dohResolvers: [new Uri("https://doh.test/dns-query")]);

        var ips = await collector.CollectAsync("steamcommunity-a.akamaihd.net");

        Assert.Equal(2, observedSubnets.Count);
        Assert.Equal(2, ips.Count);
        Assert.Contains(IPAddress.Parse("23.32.100.10"), ips);
        Assert.Contains(IPAddress.Parse("23.52.200.20"), ips);
    }

    [Fact]
    public async Task EdgeOptManager_RanksAndFailsOverOnReportFailure_ThenRecoversAfterCooldown()
    {
        var clock = new SelfPortRegistryTests.ManualTimeProvider();
        var prober = new FakeProber([
            new EdgeEndpointScore { IpAddress = "23.32.100.10", RttMs = 20, TtfbMs = 40, Score = 28 },
            new EdgeEndpointScore { IpAddress = "23.52.200.20", RttMs = 35, TtfbMs = 50, Score = 41 }
        ]);

        using var dummyHttp = new HttpClient(new FakeDohHandler(_ => []));
        using var collector = new GeoDnsEcsCollector(dummyHttp);
        using var manager = new EdgeOptManager(
            new AnycastCidrScanner(),
            collector,
            prober,
            clock,
            failureCooldown: TimeSpan.FromMinutes(2));

        manager.RegisterPool(new EdgePoolDefinition
        {
            PoolKey = "akamai_steam_edge",
            Provider = IpOptimizationProvider.Static,
            StaticFallbackIps = ["23.32.100.10", "23.52.200.20"]
        });

        var status = await manager.RefreshPoolAsync("akamai_steam_edge");
        Assert.Equal("23.32.100.10", status.ActiveBestIp);
        Assert.Equal(IPAddress.Parse("23.32.100.10"), manager.GetBestIp("akamai_steam_edge"));

        // Report failure -> automatically demotes top IP and fails over to secondary IP
        manager.ReportFailure("akamai_steam_edge", IPAddress.Parse("23.32.100.10"));
        Assert.Equal(IPAddress.Parse("23.52.200.20"), manager.GetBestIp("akamai_steam_edge"));

        // After cooldown expires -> primary IP becomes eligible again
        clock.Advance(TimeSpan.FromMinutes(3));
        Assert.Equal(IPAddress.Parse("23.32.100.10"), manager.GetBestIp("akamai_steam_edge"));
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\n", true)]
    [InlineData("HTTP/1.1 301 Moved Permanently\r\n", true)]
    [InlineData("HTTP/1.1 404 Not Found\r\n", true)]
    [InlineData("HTTP/1.1 400 Bad Request\r\n", false)]
    [InlineData("HTTP/1.1 403 Forbidden\r\n", false)]
    public void EndpointProber_Rejects400And403EdgeMismatches(string statusLine, bool expectedAcceptable)
    {
        var bytes = System.Text.Encoding.ASCII.GetBytes(statusLine);
        Assert.True(EndpointProber.TryParseHttpStatusCode(bytes, out var code));
        Assert.Equal(expectedAcceptable, EndpointProber.IsAcceptableEdgeHttpStatus(code));
    }

    private static byte[] BuildSyntheticDnsResponse(byte[] query, IReadOnlyList<IPAddress> aRecords)
    {
        // Copy header + question section from query (stop before OPT additional record)
        var qEnd = 12;
        while (qEnd < query.Length && query[qEnd] != 0)
        {
            qEnd += 1 + query[qEnd];
        }

        qEnd += 1 + 4; // root label + QTYPE + QCLASS

        using var ms = new MemoryStream();
        var headerAndQuestion = query[..qEnd].ToArray();
        // Set QR=1, RD=1, RA=1, RCODE=0 -> 0x8180
        BinaryPrimitives.WriteUInt16BigEndian(headerAndQuestion.AsSpan(2, 2), 0x8180);
        // ANCOUNT = aRecords.Count + 1 (include 1 CNAME record to test skipping)
        BinaryPrimitives.WriteUInt16BigEndian(headerAndQuestion.AsSpan(6, 2), (ushort)(aRecords.Count + 1));
        BinaryPrimitives.WriteUInt16BigEndian(headerAndQuestion.AsSpan(10, 2), 0); // ARCOUNT = 0
        ms.Write(headerAndQuestion);

        // 1 CNAME record with compression pointer 0xC00C
        ms.Write([0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x0C]);

        // A records using compression pointer 0xC00C
        foreach (var ip in aRecords)
        {
            ms.Write([0xC0, 0x0C]); // Name pointer to offset 12
            ms.Write([0x00, 0x01]); // TYPE = A
            ms.Write([0x00, 0x01]); // CLASS = IN
            ms.Write([0x00, 0x00, 0x00, 0x3C]); // TTL = 60
            ms.Write([0x00, 0x04]); // RDLENGTH = 4
            ms.Write(ip.GetAddressBytes());
        }

        return ms.ToArray();
    }

    private sealed class FakeDohHandler(Func<byte[], byte[]> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = await request.Content!.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            var reply = responder(body);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(reply)
            };
        }
    }

    private sealed class FakeProber(IReadOnlyList<EdgeEndpointScore> fixedScores) : IEndpointProber
    {
        public Task<IReadOnlyList<EdgeEndpointScore>> ProbeAsync(
            IReadOnlyList<IPAddress> candidates,
            string probeHost,
            bool verifyUpstreamCert = true,
            CancellationToken cancellationToken = default)
            => Task.FromResult(fixedScores);
    }
}
