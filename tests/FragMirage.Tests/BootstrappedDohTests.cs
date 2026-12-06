using System.Buffers.Binary;
using System.Net;
using System.Text;
using FragMirage.EdgeOpt;
using Xunit;

namespace FragMirage.Tests;

public sealed class BootstrappedDohTests
{
    [Fact]
    public async Task TlsFragmentingStream_SplitsFirstClientHelloIntoTwoValidTlsRecords_AndPassesSubsequentWritesUntouched()
    {
        const string sniHost = "cloudflare-dns.com";
        var clientHello = BuildSampleTlsClientHello(sniHost);
        var appData1 = new byte[] { 0x17, 0x03, 0x03, 0x00, 0x05, 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
        var appData2 = Encoding.UTF8.GetBytes("subsequent-encrypted-stream-payload-12345");

        using var recorder = new RecordingStream();
        await using (var fragStream = new TlsFragmentingStream(recorder, fragEngine: null, enableFragmentation: true, leaveOpen: true))
        {
            await fragStream.WriteAsync(clientHello);
            Assert.True(fragStream.DidFragmentClientHello);

            await fragStream.WriteAsync(appData1);
            await fragStream.WriteAsync(appData2);
        }

        // First ClientHello must be split into 2 separate writes, followed by 2 untouched writes
        Assert.Equal(4, recorder.Chunks.Count);

        var rec1 = recorder.Chunks[0];
        var rec2 = recorder.Chunks[1];

        Assert.Equal(0x16, rec1[0]);
        Assert.Equal(0x03, rec1[1]);
        var rec1PayloadLen = BinaryPrimitives.ReadUInt16BigEndian(rec1.AsSpan(3, 2));
        Assert.Equal(rec1.Length - 5, rec1PayloadLen);

        Assert.Equal(0x16, rec2[0]);
        Assert.Equal(0x03, rec2[1]);
        var rec2PayloadLen = BinaryPrimitives.ReadUInt16BigEndian(rec2.AsSpan(3, 2));
        Assert.Equal(rec2.Length - 5, rec2PayloadLen);

        // Neither fragmented record should contain the unbroken SNI string
        Assert.DoesNotContain(sniHost, Encoding.ASCII.GetString(rec1), StringComparison.Ordinal);
        Assert.DoesNotContain(sniHost, Encoding.ASCII.GetString(rec2), StringComparison.Ordinal);

        // Reassembling the two TLS record payloads must equal the exact original ClientHello handshake body
        var reassembledBody = new byte[rec1PayloadLen + rec2PayloadLen];
        Buffer.BlockCopy(rec1, 5, reassembledBody, 0, rec1PayloadLen);
        Buffer.BlockCopy(rec2, 5, reassembledBody, rec1PayloadLen, rec2PayloadLen);
        Assert.Equal(clientHello.AsSpan(5).ToArray(), reassembledBody);

        // Subsequent writes must pass through untouched byte-for-byte
        Assert.Equal(appData1, recorder.Chunks[2]);
        Assert.Equal(appData2, recorder.Chunks[3]);
    }

    [Fact]
    public async Task TlsFragmentingStream_WhenDisabledForPureIpEndpoint_PassesClientHelloUntouched()
    {
        var clientHello = BuildSampleTlsClientHello("101.101.101.101");

        using var recorder = new RecordingStream();
        await using (var fragStream = new TlsFragmentingStream(recorder, fragEngine: null, enableFragmentation: false, leaveOpen: true))
        {
            await fragStream.WriteAsync(clientHello);
            Assert.False(fragStream.DidFragmentClientHello);
        }

        Assert.Single(recorder.Chunks);
        Assert.Equal(clientHello, recorder.Chunks[0]);
    }

    [Fact]
    public async Task BootstrappedDohClient_IsolatesCleanAndEcsPools_PrependsDynamicCloudflareIps_AndRacesWithCooldown()
    {
        var dynamicCfIps = new[]
        {
            IPAddress.Parse("104.16.10.1"),
            IPAddress.Parse("104.16.10.2"),
            IPAddress.Parse("104.16.10.3")
        };

        var callsByHost = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        using var client = new BootstrappedDohClient(
            customTransport: async (endpoint, wireQuery, ct) =>
            {
                lock (callsByHost)
                {
                    callsByHost[endpoint.Url.Host] = callsByHost.GetValueOrDefault(endpoint.Url.Host) + 1;
                }

                // Make primary Cloudflare fail, while TWNIC succeeds quickly
                if (endpoint.Url.Host.Contains("cloudflare", StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                await Task.Delay(5, ct);
                return BuildMinimalDnsAResponse(IPAddress.Parse("210.140.131.145"));
            },
            cloudflareDynamicIpProvider: () => dynamicCfIps,
            failureCooldown: TimeSpan.FromMinutes(2),
            failureThreshold: 2);

        // 1. Verify strict pool isolation: EcsPool MUST NOT contain Cloudflare 1.1.1.1 / cloudflare-dns.com
        var cleanEndpoints = client.GetPoolEndpoints(DohPoolKind.Clean);
        var ecsEndpoints = client.GetPoolEndpoints(DohPoolKind.Ecs);

        Assert.Contains(cleanEndpoints, e => e.Url.Host == "cloudflare-dns.com" && e.UseDynamicCloudflarePool);
        Assert.Contains(cleanEndpoints, e => e.Url.Host == "101.101.101.101" && e.IsIpEndpoint);
        Assert.DoesNotContain(ecsEndpoints, e => e.Url.Host.Contains("cloudflare", StringComparison.OrdinalIgnoreCase) || e.Url.Host == "1.1.1.1");
        Assert.Contains(ecsEndpoints, e => e.Url.Host == "dns11.quad9.net");
        Assert.Contains(ecsEndpoints, e => e.Url.Host == "doh.opendns.com");

        // 2. Verify dynamic Top-3 Cloudflare Anycast IPs are prepended ahead of static fallback IPs
        var cfEndpoint = cleanEndpoints.First(e => e.UseDynamicCloudflarePool);
        var resolvedBootstrap = client.ResolveBootstrapIps(cfEndpoint);
        Assert.Equal(IPAddress.Parse("104.16.10.1"), resolvedBootstrap[0]);
        Assert.Equal(IPAddress.Parse("104.16.10.2"), resolvedBootstrap[1]);
        Assert.Equal(IPAddress.Parse("104.16.10.3"), resolvedBootstrap[2]);
        Assert.Contains(IPAddress.Parse("104.16.248.249"), resolvedBootstrap);

        // 3. Verify Happy Eyeballs racing succeeds even when primary fails, and demotes failing primary after 2 failures
        var ips1 = await client.QueryARecordsAsync("i.pximg.net");
        var ips2 = await client.QueryARecordsAsync("i.pximg.net");
        Assert.Contains(IPAddress.Parse("210.140.131.145"), ips1);
        Assert.Contains(IPAddress.Parse("210.140.131.145"), ips2);

        // 3rd call: Cloudflare is now cooled down, so it should NOT be called; TWNIC + IIJ are raced instead
        var cfCountBefore3rd = callsByHost.GetValueOrDefault("cloudflare-dns.com");
        var ips3 = await client.QueryARecordsAsync("i.pximg.net");
        Assert.Contains(IPAddress.Parse("210.140.131.145"), ips3);
        Assert.Equal(cfCountBefore3rd, callsByHost.GetValueOrDefault("cloudflare-dns.com"));

        // 4. Verify custom endpoint with bootstrap IP registration
        client.AddCustomEndpoint(DohPoolKind.Clean, "https://dns.custom.example/dns-query", [IPAddress.Parse("9.9.9.9")], "My Custom DoH");
        Assert.Contains(client.GetPoolEndpoints(DohPoolKind.Clean), e => e.Url.Host == "dns.custom.example");
    }

    private static byte[] BuildSampleTlsClientHello(string sniHost)
    {
        var hostBytes = Encoding.ASCII.GetBytes(sniHost);

        // SNI extension body: listLen(2) + type(1) + nameLen(2) + hostBytes
        var sniListLen = 1 + 2 + hostBytes.Length;
        var sniExtPayloadLen = 2 + sniListLen;

        // Extensions total: extType(2) + extLen(2) + sniExtPayloadLen
        var extensionsLen = 4 + sniExtPayloadLen;

        // ClientHello body: version(2) + random(32) + sessionIdLen(1) + cipherSuites(4) + compMethods(2) + extTotalLen(2) + extensions
        var clientHelloBodyLen = 2 + 32 + 1 + 4 + 2 + 2 + extensionsLen;
        var handshakeLen = 4 + clientHelloBodyLen;
        var totalLen = 5 + handshakeLen;

        var buf = new byte[totalLen];
        var pos = 0;

        // TLS Record Header
        buf[pos++] = 0x16; // Handshake
        buf[pos++] = 0x03;
        buf[pos++] = 0x01; // TLS 1.0 record layer
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), (ushort)handshakeLen);
        pos += 2;

        // Handshake Header (ClientHello)
        buf[pos++] = 0x01;
        buf[pos++] = (byte)((clientHelloBodyLen >> 16) & 0xFF);
        buf[pos++] = (byte)((clientHelloBodyLen >> 8) & 0xFF);
        buf[pos++] = (byte)(clientHelloBodyLen & 0xFF);

        // Client Version TLS 1.2 + 32-byte Random
        buf[pos++] = 0x03;
        buf[pos++] = 0x03;
        pos += 32;

        // Session ID length = 0
        buf[pos++] = 0x00;

        // Cipher Suites: 2 bytes length (2) + TLS_AES_128_GCM_SHA256 (0x1301)
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), 2);
        pos += 2;
        buf[pos++] = 0x13;
        buf[pos++] = 0x01;

        // Compression methods: 1 byte length (1) + null (0x00)
        buf[pos++] = 0x01;
        buf[pos++] = 0x00;

        // Extensions length
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), (ushort)extensionsLen);
        pos += 2;

        // SNI Extension (type 0x0000)
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), 0x0000);
        pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), (ushort)sniExtPayloadLen);
        pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), (ushort)sniListLen);
        pos += 2;
        buf[pos++] = 0x00; // host_name
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), (ushort)hostBytes.Length);
        pos += 2;
        hostBytes.CopyTo(buf.AsSpan(pos));

        return buf;
    }

    private static byte[] BuildMinimalDnsAResponse(IPAddress ip)
    {
        using var ms = new MemoryStream(64);
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], 1);
        ms.Write(header);

        ms.WriteByte(0x00);
        Span<byte> rr = stackalloc byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(rr[0..2], DnsWireCodec.TypeA);
        BinaryPrimitives.WriteUInt16BigEndian(rr[2..4], DnsWireCodec.ClassIn);
        BinaryPrimitives.WriteUInt32BigEndian(rr[4..8], 60);
        BinaryPrimitives.WriteUInt16BigEndian(rr[8..10], 4);
        ms.Write(rr);
        ms.Write(ip.GetAddressBytes());
        return ms.ToArray();
    }

    private sealed class RecordingStream : Stream
    {
        public List<byte[]> Chunks { get; } = [];

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set { } }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => 0;
        public override long Seek(long offset, SeekOrigin origin) => 0;
        public override void SetLength(long value) { }

        public override void Write(byte[] buffer, int offset, int count)
            => Chunks.Add(buffer.AsSpan(offset, count).ToArray());

        public override void Write(ReadOnlySpan<byte> buffer)
            => Chunks.Add(buffer.ToArray());

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Chunks.Add(buffer.ToArray());
            return ValueTask.CompletedTask;
        }
    }
}
