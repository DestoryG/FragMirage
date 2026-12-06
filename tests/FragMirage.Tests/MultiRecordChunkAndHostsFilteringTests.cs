using System.Buffers.Binary;
using System.Text;
using FragMirage.Contracts.Rules;
using FragMirage.Engine.Frag;
using FragMirage.Ingress;
using FragMirage.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class MultiRecordChunkAndHostsFilteringTests
{
    [Theory]
    [InlineData("exhentai.org")]
    [InlineData("www.nexusmods.com")]
    [InlineData("www.pixiv.net")]
    public void TlsRecordSplitter_MultiRecordChunk_ReassemblesBitForBitIdenticalHandshake(string sniHost)
    {
        var originalClientHello = BuildSyntheticClientHello(sniHost);
        var origPayloadLen = BinaryPrimitives.ReadUInt16BigEndian(originalClientHello.AsSpan(3, 2));
        var origHandshakePayload = originalClientHello.AsSpan(5, origPayloadLen).ToArray();

        var options = new MultiRecordChunkOptions(
            SniMinChunkSize: 4,
            SniMaxChunkSize: 12,
            NonSensitiveMinChunkSize: 32,
            NonSensitiveMaxChunkSize: 64,
            MinJitterDelayMs: 0,
            MaxJitterDelayMs: 0,
            EnableJitterPacing: false,
            RandomSeed: 12345);

        var dest = new byte[TlsRecordSplitter.EstimateMaxMultiRecordBufferSize(originalClientHello.Length, options)];
        var recLengths = new int[TlsRecordSplitter.EstimateMaxRecordCount(originalClientHello.Length, options)];

        var ok = TlsRecordSplitter.TrySplitMultiRecord(
            originalClientHello,
            dest,
            recLengths,
            out var bytesWritten,
            out var recordCount,
            options);

        Assert.True(ok);
        Assert.True(recordCount >= 4, $"Expected at least 4 micro-records, got {recordCount}.");
        Assert.True(bytesWritten > originalClientHello.Length);

        // Validate every generated 0x16 TLS record header & reassemble payload
        var reassembled = new List<byte>(origPayloadLen);
        var sniBytes = Encoding.ASCII.GetBytes(sniHost);
        var offset = 0;

        for (var i = 0; i < recordCount; i++)
        {
            var recLen = recLengths[i];
            Assert.True(recLen > TlsRecordSplitter.TlsRecordHeaderLength);

            var recSpan = dest.AsSpan(offset, recLen);
            Assert.Equal(0x16, recSpan[0]);
            Assert.Equal(originalClientHello[1], recSpan[1]);
            Assert.Equal(originalClientHello[2], recSpan[2]);

            var payloadLen = BinaryPrimitives.ReadUInt16BigEndian(recSpan.Slice(3, 2));
            Assert.Equal(recLen - TlsRecordSplitter.TlsRecordHeaderLength, payloadLen);

            var chunkPayload = recSpan.Slice(TlsRecordSplitter.TlsRecordHeaderLength, payloadLen);
            // Because SNI is sliced into 4..12 byte chunks, no single record may contain the full SNI string
            // (for hostnames > 12 chars) or if <= 12 chars, we still verify byte-exact reassembly.
            if (sniBytes.Length > options.SniMaxChunkSize)
            {
                Assert.True(chunkPayload.IndexOf(sniBytes) < 0,
                    $"Record #{i} unexpectedly contained the entire unbroken SNI '{sniHost}'.");
            }

            reassembled.AddRange(chunkPayload.ToArray());
            offset += recLen;
        }

        Assert.Equal(bytesWritten, offset);
        Assert.Equal(origHandshakePayload, reassembled.ToArray());
    }

    [Fact]
    public async Task TlsFragmentingStream_FragmentsFirstClientHelloAndPassesThroughSubsequentWrites()
    {
        var originalClientHello = BuildSyntheticClientHello("exhentai.org");
        var origPayloadLen = BinaryPrimitives.ReadUInt16BigEndian(originalClientHello.AsSpan(3, 2));
        var origHandshakePayload = originalClientHello.AsSpan(5, origPayloadLen).ToArray();
        var followUpAppData = new byte[] { 0x17, 0x03, 0x03, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF };

        using var sink = new MemoryStream();
        var options = new MultiRecordChunkOptions(4, 12, 32, 64, 0, 0, EnableJitterPacing: false, RandomSeed: 7);
        await using (var fragStream = new TlsFragmentingStream(sink, options, leaveInnerOpen: true))
        {
            await fragStream.WriteAsync(originalClientHello);
            await fragStream.WriteAsync(followUpAppData);
        }

        var written = sink.ToArray();
        // Trailing bytes must be the untouched follow-up application data record
        Assert.Equal(followUpAppData, written[^followUpAppData.Length..]);

        // Reassemble all leading 0x16 records and verify bit-for-bit match with original handshake
        var handshakeRegion = written.AsSpan(0, written.Length - followUpAppData.Length);
        var reassembled = new List<byte>();
        var pos = 0;
        var count = 0;
        while (pos < handshakeRegion.Length)
        {
            Assert.Equal(0x16, handshakeRegion[pos]);
            var len = BinaryPrimitives.ReadUInt16BigEndian(handshakeRegion.Slice(pos + 3, 2));
            reassembled.AddRange(handshakeRegion.Slice(pos + 5, len).ToArray());
            pos += 5 + len;
            count++;
        }

        Assert.True(count >= 4);
        Assert.Equal(origHandshakePayload, reassembled.ToArray());
    }

    private static byte[] BuildSyntheticClientHello(string sniHost)
    {
        var sniBytes = Encoding.ASCII.GetBytes(sniHost);

        // SNI extension: type(2) + extLen(2) + listLen(2) + nameType(1) + nameLen(2) + name
        var sniExtLen = 2 + 1 + 2 + sniBytes.Length;
        var sniExt = new byte[4 + sniExtLen];
        BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(0, 2), 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(2, 2), (ushort)sniExtLen);
        BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(4, 2), (ushort)(1 + 2 + sniBytes.Length));
        sniExt[6] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(7, 2), (ushort)sniBytes.Length);
        sniBytes.CopyTo(sniExt.AsSpan(9));

        // Add a trailing dummy extension (supported_versions 0x002b) + padding so payload has bytes after SNI
        var padExt = new byte[4 + 48];
        BinaryPrimitives.WriteUInt16BigEndian(padExt.AsSpan(0, 2), 0x0015);
        BinaryPrimitives.WriteUInt16BigEndian(padExt.AsSpan(2, 2), 48);

        var totalExtLen = sniExt.Length + padExt.Length;

        using var hs = new MemoryStream();
        // ClientVersion TLS 1.2
        hs.Write([0x03, 0x03]);
        // 32-byte Random
        var random = new byte[32];
        for (var i = 0; i < 32; i++) random[i] = (byte)(i + 1);
        hs.Write(random);
        // Session ID (32 bytes)
        hs.WriteByte(32);
        hs.Write(new byte[32]);
        // Cipher Suites (16 bytes)
        hs.Write([0x00, 0x10]);
        hs.Write(new byte[16]);
        // Compression Methods
        hs.Write([0x01, 0x00]);
        // Extensions
        var extLenBuf = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(extLenBuf, (ushort)totalExtLen);
        hs.Write(extLenBuf);
        hs.Write(sniExt);
        hs.Write(padExt);

        var body = hs.ToArray();
        var handshakeLen = body.Length;
        var recordPayloadLen = 4 + handshakeLen;
        var record = new byte[5 + recordPayloadLen];
        record[0] = 0x16;
        record[1] = 0x03;
        record[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3, 2), (ushort)recordPayloadLen);
        record[5] = 0x01; // ClientHello
        record[6] = (byte)((handshakeLen >> 16) & 0xFF);
        record[7] = (byte)((handshakeLen >> 8) & 0xFF);
        record[8] = (byte)(handshakeLen & 0xFF);
        body.CopyTo(record.AsSpan(9));

        return record;
    }
}
