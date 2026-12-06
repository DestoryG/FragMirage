using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Text;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Engine.Frag;
using FragMirage.Ingress;
using FragMirage.Ingress.Windows;
using Xunit;

namespace FragMirage.Tests;

public sealed class IngressAndDaemonTests : IDisposable
{
    private readonly string _tempDir;

    public IngressAndDaemonTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"FragMirageIngressTests_{Guid.NewGuid():N}");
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
    public void FakeIpTable_AllocatesScopedRange_AndSupportsBidirectionalLookup()
    {
        var table = new FakeIpTable();
        var rule = new RuleDocument
        {
            Id = "rule_0001",
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Mirage },
            IpOptimization = new IpOptimizationConfig { Enabled = true, PoolKey = "akamai_steam_edge" }
        };

        var m1 = table.AllocateOrGet("SteamCommunity.COM.", rule);
        var m2 = table.AllocateOrGet("steamcommunity.com", rule);
        var m3 = table.AllocateOrGet("store.steampowered.com", rule);

        Assert.Equal(m1.FakeIpHostOrder, m2.FakeIpHostOrder);
        Assert.NotEqual(m1.FakeIpHostOrder, m3.FakeIpHostOrder);
        Assert.True(FakeIpTable.IsFakeIp(m1.FakeIpHostOrder));
        Assert.True(FakeIpTable.IsFakeIp(FakeIpTable.ToIPAddress(m3.FakeIpHostOrder)));

        Assert.True(table.TryLookupByIp(m1.FakeIpHostOrder, out var reversed));
        Assert.Equal("steamcommunity.com", reversed.Domain);
        Assert.Equal("rule_0001", reversed.RuleId);
    }

    [Fact]
    public void ScopedDnsResponder_SynthesizesARecordTtl10_AndEmptyNoErrorForAaaa()
    {
        var dnsQueryA = BuildDnsQuery("steamcommunity.com", ScopedDnsResponder.QTypeA, txId: 0xBEEF);
        var outboundA = WrapInIpv4Udp(dnsQueryA, [192, 168, 1, 50], [8, 8, 8, 8], srcPort: 51234, dstPort: 53);

        Assert.True(ScopedDnsResponder.TryParseQuery(dnsQueryA, out var txId, out var qtype, out var qname, out var qEnd));
        Assert.Equal(0xBEEF, txId);
        Assert.Equal(ScopedDnsResponder.QTypeA, qtype);
        Assert.Equal("steamcommunity.com", qname);

        var fakeIp = FakeIpTable.ToHostOrderUInt32(IPAddress.Parse("198.18.0.42"));
        var respBuf = new byte[512];

        Assert.True(ScopedDnsResponder.TryBuildInboundIpv4Response(
            outboundA, 20, dnsQueryA, qEnd, qtype, fakeIp, respBuf, out var respLen));

        // Verify swapped IPv4 & UDP ports
        Assert.Equal(new byte[] { 8, 8, 8, 8 }, respBuf[12..16]);
        Assert.Equal(new byte[] { 192, 168, 1, 50 }, respBuf[16..20]);
        Assert.Equal(53, BinaryPrimitives.ReadUInt16BigEndian(respBuf.AsSpan(20, 2)));
        Assert.Equal(51234, BinaryPrimitives.ReadUInt16BigEndian(respBuf.AsSpan(22, 2)));

        // Verify DNS A response fields (QR=1, ANCOUNT=1, TTL=10, IP=198.18.0.42)
        var dnsResp = respBuf.AsSpan(28, respLen - 28);
        Assert.Equal(0xBEEF, BinaryPrimitives.ReadUInt16BigEndian(dnsResp.Slice(0, 2)));
        Assert.Equal(0x8180, BinaryPrimitives.ReadUInt16BigEndian(dnsResp.Slice(2, 2)));
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(dnsResp.Slice(6, 2)));
        Assert.Equal(10u, BinaryPrimitives.ReadUInt32BigEndian(dnsResp.Slice(qEnd + 6, 4)));
        Assert.Equal(fakeIp, BinaryPrimitives.ReadUInt32BigEndian(dnsResp.Slice(qEnd + 12, 4)));

        // Verify AAAA returns empty NOERROR (ANCOUNT=0)
        var dnsQueryAaaa = BuildDnsQuery("steamcommunity.com", ScopedDnsResponder.QTypeAaaa, txId: 0xCAFE);
        var outboundAaaa = WrapInIpv4Udp(dnsQueryAaaa, [192, 168, 1, 50], [8, 8, 8, 8], srcPort: 51235, dstPort: 53);
        Assert.True(ScopedDnsResponder.TryParseQuery(dnsQueryAaaa, out _, out var qtype6, out _, out var qEnd6));
        Assert.True(ScopedDnsResponder.TryBuildInboundIpv4Response(
            outboundAaaa, 20, dnsQueryAaaa, qEnd6, qtype6, fakeIp, respBuf, out var resp6Len));

        var dnsResp6 = respBuf.AsSpan(28, resp6Len - 28);
        Assert.Equal(0x8180, BinaryPrimitives.ReadUInt16BigEndian(dnsResp6.Slice(2, 2)));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(dnsResp6.Slice(6, 2))); // ANCOUNT = 0
    }

    [Fact]
    public void NatSessionTable_ResolvesDomainByClientPort_AndCapturesSynAckTtl()
    {
        var nat = new NatSessionTable();
        var clientIp = FakeIpTable.ToHostOrderUInt32(IPAddress.Parse("192.168.1.50"));
        var fakeIp = FakeIpTable.ToHostOrderUInt32(IPAddress.Parse("198.18.0.10"));
        var targetIp = FakeIpTable.ToHostOrderUInt32(IPAddress.Loopback);

        var session = nat.GetOrCreate(
            clientIp, 54001, fakeIp, 443, targetIp, 28443,
            "steamcommunity.com", "rule_0001", ConnectionEngine.Mirage);

        Assert.True(nat.TryResolveDomain(new IPEndPoint(IPAddress.Loopback, 54001), out var domain));
        Assert.Equal("steamcommunity.com", domain);

        Assert.True(nat.TryLookupByClientPort(54001, out var byPort));
        Assert.Equal("steamcommunity.com", byPort.Domain);
        Assert.Equal("rule_0001", byPort.RuleId);

        Assert.True(nat.TryLookupByOriginalDestination(IPAddress.Parse("198.18.0.10"), out var byFakeIp));
        Assert.Equal("steamcommunity.com", byFakeIp.Domain);
        Assert.Equal("rule_0001", byFakeIp.RuleId);

        nat.RecordInboundSynAckTtl(targetIp, 28443, 54001, 54);
        Assert.Equal((byte)54, session.ObservedInboundTtl);
    }

    private static byte[] BuildDnsQuery(string domain, ushort qtype, ushort txId)
    {
        using var ms = new MemoryStream();
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], txId);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x0100);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 1);
        ms.Write(header);

        foreach (var label in domain.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }

        ms.WriteByte(0x00);
        Span<byte> tail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(tail[0..2], qtype);
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..4], 1);
        ms.Write(tail);
        return ms.ToArray();
    }

    private static byte[] WrapInIpv4Udp(byte[] payload, byte[] srcIp, byte[] dstIp, ushort srcPort, ushort dstPort)
    {
        var totalLen = 20 + 8 + payload.Length;
        var pkt = new byte[totalLen];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        pkt[8] = 64;
        pkt[9] = 17;
        srcIp.CopyTo(pkt, 12);
        dstIp.CopyTo(pkt, 16);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24, 2), (ushort)(8 + payload.Length));
        payload.CopyTo(pkt, 28);
        return pkt;
    }

    private sealed class EmptyRuleEngine : IRuleEngine
    {
        public IRuleSnapshot CurrentSnapshot => throw new NotSupportedException();
        public bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? rule)
        {
            rule = null;
            return false;
        }
        public IReadOnlyList<RuleDocument> GetAllRules() => [];
        public RuleDocument? GetRuleById(string id) => null;
        public Task<IRuleSnapshot> ReloadAsync(CancellationToken cancellationToken = default) => Task.FromResult(CurrentSnapshot);
        public Task<RuleDocument> SaveUserOverrideAsync(RuleDocument rule, CancellationToken cancellationToken = default) => Task.FromResult(rule);
        public Task<bool> DeleteUserOverrideAsync(string id, CancellationToken cancellationToken = default) => Task.FromResult(false);
    }

    private sealed class EmptyEdgeOptimizer : IEdgeOptimizer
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
