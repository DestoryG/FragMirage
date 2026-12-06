using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Engine.Frag;
using FragMirage.Ingress;
using FragMirage.Ingress.Windows;
using Xunit;

namespace FragMirage.Tests;

public sealed class FragEngineTests
{
    /// <summary>
    /// Constructs a realistic TLS 1.3 ClientHello with a 32-byte legacy session ID,
    /// multiple cipher suites, a preceding extension (EC Point Formats), SNI extension,
    /// and a trailing supported_versions (TLS 1.3) extension.
    /// </summary>
    private static byte[] BuildRealisticTls13ClientHello(string hostname)
    {
        var hostBytes = Encoding.ASCII.GetBytes(hostname);
        using var extStream = new MemoryStream();

        // Preceding extension: ec_point_formats (0x000b)
        extStream.Write([0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);

        // SNI extension (0x0000)
        var listLen = 3 + hostBytes.Length;
        var extDataLen = 2 + listLen;
        extStream.Write([0x00, 0x00]);
        extStream.Write([(byte)(extDataLen >> 8), (byte)(extDataLen & 0xFF)]);
        extStream.Write([(byte)(listLen >> 8), (byte)(listLen & 0xFF)]);
        extStream.WriteByte(0x00); // host_name
        extStream.Write([(byte)(hostBytes.Length >> 8), (byte)(hostBytes.Length & 0xFF)]);
        extStream.Write(hostBytes);

        // Trailing extension: supported_versions (0x002b) -> TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
        extStream.Write([0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

        var extensions = extStream.ToArray();

        using var body = new MemoryStream();
        body.Write([0x03, 0x03]); // Legacy TLS 1.2 version
        body.Write(Enumerable.Repeat((byte)0xA5, 32).ToArray()); // Client Random
        body.WriteByte(32); // 32-byte legacy session ID (TLS 1.3 middlebox compat)
        body.Write(Enumerable.Repeat((byte)0x5A, 32).ToArray());
        // 4 cipher suites (8 bytes)
        body.Write([0x00, 0x08, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xC0, 0x2F]);
        body.Write([0x01, 0x00]); // Compression methods
        body.Write([(byte)(extensions.Length >> 8), (byte)(extensions.Length & 0xFF)]);
        body.Write(extensions);

        var bodyBytes = body.ToArray();
        var handshakeLen = 4 + bodyBytes.Length;

        using var record = new MemoryStream();
        record.Write([0x16, 0x03, 0x01, (byte)(handshakeLen >> 8), (byte)(handshakeLen & 0xFF)]);
        record.Write([0x01, (byte)((bodyBytes.Length >> 16) & 0xFF), (byte)((bodyBytes.Length >> 8) & 0xFF), (byte)(bodyBytes.Length & 0xFF)]);
        record.Write(bodyBytes);

        return record.ToArray();
    }

    private static byte[] BuildIpv4TcpPacket(byte[] tcpPayload, uint seqNum = 0x10002000, byte ttl = 64)
    {
        var totalLen = 20 + 20 + tcpPayload.Length;
        var pkt = new byte[totalLen];

        // IPv4 Header
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        pkt[8] = ttl;
        pkt[9] = (byte)IpProtocol.Tcp;
        // Src IP: 192.168.1.100, Dst IP: 104.16.10.20
        new byte[] { 192, 168, 1, 100 }.CopyTo(pkt, 12);
        new byte[] { 104, 16, 10, 20 }.CopyTo(pkt, 16);

        // TCP Header
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), 54321); // SrcPort
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), 443);   // DstPort
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(24, 4), seqNum);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(28, 4), 0x20003000);
        pkt[32] = 0x50; // Data offset = 5 (20 bytes)
        pkt[33] = (byte)(TcpFlags.Ack | TcpFlags.Psh);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(34, 2), 65535);

        tcpPayload.CopyTo(pkt, 40);
        PacketHeaderSpan.RecalculateChecksums(pkt);
        return pkt;
    }

    [Fact]
    public void TlsClientHelloParser_ExtractsExactSniOffsetAndLength_ForTls13()
    {
        const string host = "steamcommunity.com";
        var clientHello = BuildRealisticTls13ClientHello(host);

        Assert.True(TlsClientHelloParser.TryExtractSni(clientHello, out var sni, out var offset, out var length));
        Assert.Equal(host, sni);
        Assert.Equal(host.Length, length);
        Assert.Equal(host, Encoding.ASCII.GetString(clientHello, offset, length));
    }

    [Fact]
    public void TlsRecordSplitter_L1_ProducesTwoValidRecordsReassemblingToOriginalHandshake()
    {
        var clientHello = BuildRealisticTls13ClientHello("github.com");
        var output = new byte[clientHello.Length + 5];

        Assert.True(TlsRecordSplitter.TrySplit(clientHello, output, out var written, out var firstRecLen));
        Assert.Equal(clientHello.Length + 5, written);

        // Validate Record 1 header
        Assert.Equal(0x16, output[0]);
        Assert.Equal(0x03, output[1]);
        var rec1BodyLen = BinaryPrimitives.ReadUInt16BigEndian(output.AsSpan(3, 2));
        Assert.Equal(5 + rec1BodyLen, firstRecLen);

        // Validate Record 2 header
        Assert.Equal(0x16, output[firstRecLen]);
        Assert.Equal(0x03, output[firstRecLen + 1]);
        var rec2BodyLen = BinaryPrimitives.ReadUInt16BigEndian(output.AsSpan(firstRecLen + 3, 2));
        Assert.Equal(written, firstRecLen + 5 + rec2BodyLen);

        // Reassemble the two record bodies and verify byte-for-byte identity with original handshake body
        var reassembled = new byte[rec1BodyLen + rec2BodyLen];
        output.AsSpan(5, rec1BodyLen).CopyTo(reassembled);
        output.AsSpan(firstRecLen + 5, rec2BodyLen).CopyTo(reassembled.AsSpan(rec1BodyLen));
        Assert.Equal(clientHello[5..], reassembled);
    }

    [Fact]
    public void PacketFragManipulator_L2AndL3_SplitWithExactSeqContinuityAndDisorder()
    {
        const uint baseSeq = 0x10002000;
        var clientHello = BuildRealisticTls13ClientHello("discord.com");
        Assert.True(TlsClientHelloParser.TryParse(clientHello, out var sniOffset, out _));
        var expectedSplit = sniOffset + 2;

        var origPacket = BuildIpv4TcpPacket(clientHello, baseSeq);
        var buf0 = new byte[512];
        var buf1 = new byte[512];
        var buf2 = new byte[512];

        // L2: Seg1 then Seg2
        Assert.True(PacketFragManipulator.TryManipulate(
            origPacket,
            FragStrategy.L2_TcpSplitSni,
            FakePacketMode.BadSum,
            buf0, buf1, buf2,
            out var l2Res));

        Assert.Equal(2, l2Res.PacketCount);
        Assert.True(PacketHeaderSpan.TryParse(buf0.AsSpan(0, l2Res.Packet0Length), out var p0));
        Assert.True(PacketHeaderSpan.TryParse(buf1.AsSpan(0, l2Res.Packet1Length), out var p1));

        Assert.Equal(baseSeq, p0.TcpSeqNum);
        Assert.Equal(expectedSplit, p0.PayloadLength);
        Assert.Equal(baseSeq + (uint)expectedSplit, p1.TcpSeqNum);
        Assert.Equal(clientHello.Length - expectedSplit, p1.PayloadLength);

        // Reassembled payload matches original ClientHello byte-for-byte
        var reassembled = new byte[p0.PayloadLength + p1.PayloadLength];
        buf0.AsSpan(p0.PayloadOffset, p0.PayloadLength).CopyTo(reassembled);
        buf1.AsSpan(p1.PayloadOffset, p1.PayloadLength).CopyTo(reassembled.AsSpan(p0.PayloadLength));
        Assert.Equal(clientHello, reassembled);

        // L3: Seg2 emitted FIRST, Seg1 emitted SECOND
        Assert.True(PacketFragManipulator.TryManipulate(
            origPacket,
            FragStrategy.L3_TcpDisorderSni,
            FakePacketMode.BadSum,
            buf0, buf1, buf2,
            out var l3Res));

        Assert.Equal(2, l3Res.PacketCount);
        Assert.True(PacketHeaderSpan.TryParse(buf0.AsSpan(0, l3Res.Packet0Length), out var d0));
        Assert.True(PacketHeaderSpan.TryParse(buf1.AsSpan(0, l3Res.Packet1Length), out var d1));

        Assert.Equal(baseSeq + (uint)expectedSplit, d0.TcpSeqNum);
        Assert.Equal(baseSeq, d1.TcpSeqNum);
    }

    [Fact]
    public void PacketFragManipulator_L4_BadSumInvertsChecksum_AndAutoTtlClampsHopEstimate()
    {
        var clientHello = BuildRealisticTls13ClientHello("steamcommunity.com");
        var origPacket = BuildIpv4TcpPacket(clientHello, seqNum: 0x33445566);
        var buf0 = new byte[512];
        var buf1 = new byte[512];
        var buf2 = new byte[512];

        // L4 BadSum
        Assert.True(PacketFragManipulator.TryManipulate(
            origPacket,
            FragStrategy.L4_FakePacketDisorder,
            FakePacketMode.BadSum,
            buf0, buf1, buf2,
            out var badSumRes));

        Assert.Equal(3, badSumRes.PacketCount);
        var decoyBad = buf0.AsSpan(0, badSumRes.Packet0Length).ToArray();
        Assert.True(PacketHeaderSpan.TryParse(decoyBad, out var badInfo));

        // Decoy carries benign SNI "www.bing.com"
        Assert.True(TlsClientHelloParser.TryExtractSni(
            decoyBad.AsSpan(badInfo.PayloadOffset, badInfo.PayloadLength),
            out var decoySni, out _, out _));
        Assert.Equal("www.bing.com", decoySni);

        // Verify TCP checksum is exact bitwise inverse (^ 0xFFFF) of valid checksum
        var embeddedBadSum = PacketHeaderSpan.GetTcpChecksum(decoyBad, badInfo.IpHeaderLength);
        var recalcCopy = (byte[])decoyBad.Clone();
        PacketHeaderSpan.RecalculateChecksums(recalcCopy);
        var validSum = PacketHeaderSpan.GetTcpChecksum(recalcCopy, badInfo.IpHeaderLength);
        Assert.Equal((ushort)(validSum ^ 0xFFFF), embeddedBadSum);

        // L4 AutoTtl (observed inbound TTL 54 -> initial 64 -> 10 hops -> Clamp(10-2, 3, 14) = 8)
        Assert.True(PacketFragManipulator.TryManipulate(
            origPacket,
            FragStrategy.L4_FakePacketDisorder,
            FakePacketMode.AutoTtl,
            buf0, buf1, buf2,
            out var autoTtlRes,
            observedInboundTtl: 54));

        Assert.Equal(3, autoTtlRes.PacketCount);
        Assert.True(PacketHeaderSpan.TryParse(buf0.AsSpan(0, autoTtlRes.Packet0Length), out var ttlInfo));
        Assert.Equal((byte)8, ttlInfo.TtlOrHopLimit);

        // L4 Md5Sig (RFC 2385 TCP Option 19: +20-byte TCP option header, valid checksums, full-length padded decoy)
        var md5Buf0 = new byte[1024];
        Assert.True(PacketFragManipulator.TryManipulate(
            origPacket,
            FragStrategy.L4_FakePacketDisorder,
            FakePacketMode.Md5Sig,
            md5Buf0, buf1, buf2,
            out var md5Res));

        Assert.Equal(3, md5Res.PacketCount);
        var md5Pkt = md5Buf0.AsSpan(0, md5Res.Packet0Length).ToArray();
        Assert.True(PacketHeaderSpan.TryParse(md5Pkt, out var md5Info));
        Assert.Equal(40, md5Info.PayloadOffset - md5Info.IpHeaderLength); // 20B base TCP hdr + 20B MD5SIG option
        Assert.True(md5Info.PayloadLength >= clientHello.Length); // Padded decoy covers entire ClientHello & SNI
        var md5Copy = (byte[])md5Pkt.Clone();
        PacketHeaderSpan.RecalculateChecksums(md5Copy);
        Assert.Equal(
            PacketHeaderSpan.GetTcpChecksum(md5Copy, md5Info.IpHeaderLength),
            PacketHeaderSpan.GetTcpChecksum(md5Pkt, md5Info.IpHeaderLength));
    }

    [Fact]
    public void QuicPacketHandler_RejectIcmp_BuildsValidSwappedIcmpv4AndIcmpv6PortUnreachable()
    {
        // Build outbound IPv4 UDP/443 packet
        var udp4 = new byte[20 + 8 + 32];
        udp4[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(udp4.AsSpan(2, 2), (ushort)udp4.Length);
        udp4[8] = 64;
        udp4[9] = (byte)IpProtocol.Udp;
        new byte[] { 10, 0, 0, 5 }.CopyTo(udp4, 12);     // Src
        new byte[] { 172, 64, 10, 1 }.CopyTo(udp4, 16);  // Dst
        BinaryPrimitives.WriteUInt16BigEndian(udp4.AsSpan(20, 2), 55000);
        BinaryPrimitives.WriteUInt16BigEndian(udp4.AsSpan(22, 2), 443);
        BinaryPrimitives.WriteUInt16BigEndian(udp4.AsSpan(24, 2), 40);
        PacketHeaderSpan.RecalculateChecksums(udp4);

        var outBuf = new byte[256];
        var action = QuicPacketHandler.Handle(udp4, QuicPolicy.RejectIcmp, outBuf, out var icmpLen);
        Assert.Equal(QuicAction.DropAndInjectInboundIcmp, action);
        Assert.Equal(20 + 8 + 28, icmpLen);

        // Verify swapped IPs and ICMPv4 Type 3 Code 3
        Assert.Equal(new byte[] { 172, 64, 10, 1 }, outBuf[12..16]);
        Assert.Equal(new byte[] { 10, 0, 0, 5 }, outBuf[16..20]);
        Assert.Equal((byte)IpProtocol.IcmpV4, outBuf[9]);
        Assert.Equal((byte)3, outBuf[20]); // Type = Dest Unreachable
        Assert.Equal((byte)3, outBuf[21]); // Code = Port Unreachable

        // Verify ICMP checksum validates to 0
        Assert.Equal((ushort)0, PacketHeaderSpan.ComputeChecksum(outBuf.AsSpan(20, icmpLen - 20)));

        // Verify FragInitial creates short-TTL (TTL=3) 64-byte UDP decoy
        var decoyAction = QuicPacketHandler.Handle(udp4, QuicPolicy.FragInitial, outBuf, out var decoyLen);
        Assert.Equal(QuicAction.PrependDecoyAndPass, decoyAction);
        Assert.Equal(20 + 8 + 64, decoyLen);
        Assert.Equal((byte)3, outBuf[8]);

        // Verify IPv6 ICMPv6 Type 1 Code 4
        var udp6 = new byte[40 + 8 + 16];
        udp6[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(udp6.AsSpan(4, 2), 24);
        udp6[6] = (byte)IpProtocol.Udp;
        udp6[7] = 64;
        udp6[23] = 1;  // Src ::1
        udp6[39] = 2;  // Dst ::2
        BinaryPrimitives.WriteUInt16BigEndian(udp6.AsSpan(40, 2), 55000);
        BinaryPrimitives.WriteUInt16BigEndian(udp6.AsSpan(42, 2), 443);
        BinaryPrimitives.WriteUInt16BigEndian(udp6.AsSpan(44, 2), 24);

        var action6 = QuicPacketHandler.Handle(udp6, QuicPolicy.RejectIcmp, outBuf, out var icmp6Len);
        Assert.Equal(QuicAction.DropAndInjectInboundIcmp, action6);
        Assert.True(icmp6Len > 48);
        Assert.Equal((byte)IpProtocol.IcmpV6, outBuf[6]);
        Assert.Equal((byte)1, outBuf[40]); // Type = Dest Unreachable
        Assert.Equal((byte)4, outBuf[41]); // Code = Port Unreachable
        Assert.Equal((byte)2, outBuf[23]); // Swapped Src = old Dst
        Assert.Equal((byte)1, outBuf[39]); // Swapped Dst = old Src
    }

    [Fact]
    public async Task FragAutoTuner_SelectsLightest100PercentStrategy_AndPersistsUserOverride()
    {
        var rule = new RuleDocument
        {
            Id = "rule_tune",
            Priority = 100,
            Enabled = true,
            Match = new RuleMatch { Domains = ["github.com"] },
            IpOptimization = new IpOptimizationConfig
            {
                Enabled = true,
                Provider = IpOptimizationProvider.Static,
                PoolKey = "fastly_github_edge",
                StaticFallbackIps = ["140.82.121.4"]
            }
        };

        var ruleEngine = new RecordingRuleEngine(rule);
        var edgeOpt = new StubEdgeOptimizer("fastly_github_edge", IPAddress.Parse("140.82.121.4"));
        var socketFactory = new DaemonSocketFactory(new SelfPortRegistry());

        var l3Attempt = 0;
        var l2Attempt = 0;
        var prober = new DelegateStrategyProber((candidate) =>
        {
            return candidate.Strategy switch
            {
                FragStrategy.L1_TlsRecordSplit => (false, 0),
                FragStrategy.L2_TcpSplitSni => (++l2Attempt < 3) ? (true, 30.0) : (false, 0), // 2/3 -> fails 100% bar
                FragStrategy.L3_TcpDisorderSni => (true, new[] { 45.0, 38.0, 52.0 }[l3Attempt++]), // 3/3 -> median 45.0
                _ => (true, 20.0)
            };
        });

        var tuner = new FragAutoTuner(edgeOpt, socketFactory, ruleEngine, prober);
        var progressEvents = new List<FragAutoTuneProgress>();

        var result = await tuner.TuneAsync(rule, p => progressEvents.Add(p));

        Assert.True(result.Success);
        Assert.Equal(FragStrategy.L3_TcpDisorderSni, result.SelectedStrategy);
        Assert.Equal(45.0, result.MedianTtfbMs);
        Assert.True(progressEvents.Count >= 7); // 1 (L1) + 3 (L2) + 3 (L3)
        Assert.NotNull(ruleEngine.SavedOverride);
        Assert.Equal(FragStrategy.L3_TcpDisorderSni, ruleEngine.SavedOverride!.Connection.FragOptions.LockedStrategy);
    }

    [Fact]
    public void WinDivertAddress_HasExact80ByteAbiLayout_AndWorkingBitfieldProperties()
    {
        Assert.Equal(80, Marshal.SizeOf<WinDivertAddress>());

        var addr = new WinDivertAddress
        {
            Outbound = true,
            IPv6 = true,
            Loopback = false
        };

        Assert.True(addr.Outbound);
        Assert.True(addr.IPv6);
        Assert.False(addr.Loopback);
        Assert.Equal((byte)(0x02 | 0x10), addr.Flags);
    }

    private sealed class DelegateStrategyProber(Func<FragStrategyCandidate, (bool, double)> handler) : IFragStrategyProber
    {
        public Task<(bool Success, double TtfbMs)> ProbeOnceAsync(
            IPAddress targetIp,
            int port,
            string hostName,
            FragStrategyCandidate candidate,
            TimeSpan timeout,
            CancellationToken cancellationToken)
            => Task.FromResult(handler(candidate));
    }

    private sealed class RecordingRuleEngine(RuleDocument rule) : IRuleEngine
    {
        public RuleDocument? SavedOverride { get; private set; }
        public IRuleSnapshot CurrentSnapshot => throw new NotSupportedException();
        public bool TryMatchDomain(ReadOnlySpan<char> domain, [NotNullWhen(true)] out RuleDocument? matched)
        {
            matched = rule;
            return true;
        }
        public IReadOnlyList<RuleDocument> GetAllRules() => [rule];
        public RuleDocument? GetRuleById(string id) => rule;
        public Task<IRuleSnapshot> ReloadAsync(CancellationToken cancellationToken = default) => Task.FromResult(CurrentSnapshot);
        public Task<RuleDocument> SaveUserOverrideAsync(RuleDocument updated, CancellationToken cancellationToken = default)
        {
            SavedOverride = updated;
            return Task.FromResult(updated);
        }
        public Task<bool> DeleteUserOverrideAsync(string id, CancellationToken cancellationToken = default) => Task.FromResult(false);
    }

    private sealed class StubEdgeOptimizer(string poolKey, IPAddress ip) : IEdgeOptimizer
    {
        public IPAddress? GetBestIp(string key) => string.Equals(key, poolKey, StringComparison.OrdinalIgnoreCase) ? ip : null;
        public IReadOnlyList<EdgeEndpointScore> GetTopEndpoints(string key, int count = 4)
            => [new EdgeEndpointScore { IpAddress = ip.ToString(), RttMs = 20, TtfbMs = 30, Score = 24 }];
        public IReadOnlyList<EdgePoolStatus> GetAllPools() => [];
        public void RegisterPool(EdgePoolDefinition definition) { }
        public void SyncPoolsFromRules(IReadOnlyList<RuleDocument> rules) { }
        public void ReportFailure(string key, IPAddress failedIp) { }
        public Task<EdgePoolStatus> RefreshPoolAsync(string key, CancellationToken cancellationToken = default)
            => Task.FromResult(new EdgePoolStatus { PoolKey = key, ActiveBestIp = ip.ToString() });
    }
}
