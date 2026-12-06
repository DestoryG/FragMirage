using System.Buffers.Binary;
using System.Text;
using FragMirage.Contracts.Rules;

namespace FragMirage.Engine.Frag;

public delegate void PacketChecksumCalculator(Span<byte> packet);

public readonly record struct PacketFragResult(
    int PacketCount,
    int Packet0Length,
    int Packet1Length,
    int Packet2Length);

/// <summary>
/// Zero-allocation packet-level TLS/TCP segmentation engine supporting:
/// - L1_TlsRecordSplit
/// - L2_TcpSplitSni
/// - L3_TcpDisorderSni
/// - L4_FakePacketDisorder (BadSum / AutoTtl)
/// </summary>
public static class PacketFragManipulator
{
    private const string DefaultDecoyHost = "www.bing.com";

    /// <summary>
    /// Estimates hop count from an observed inbound SYN-ACK TTL and computes a bounded low-TTL value
    /// that reliably crosses domestic border DPI (~6–7 hops) while expiring on the cross-border hop (8)
    /// before reaching overseas Anycast edges (9+ hops), even under asymmetric BGP return routing.
    /// </summary>
    public static byte ComputeAutoTtl(byte? observedInboundTtl)
    {
        if (!observedInboundTtl.HasValue || observedInboundTtl.Value == 0)
        {
            return 8;
        }

        var inbound = observedInboundTtl.Value;
        var initialTtl = inbound <= 64 ? 64 : inbound <= 128 ? 128 : 255;
        var estimatedHops = Math.Max(1, initialTtl - inbound);
        if (estimatedHops <= 6)
        {
            return (byte)Math.Clamp(estimatedHops - 1, 3, 6);
        }

        return 8;
    }

    /// <summary>
    /// Transforms an outbound TCP ClientHello packet into 1 to 3 output packets written directly
    /// into caller-provided buffers (zero heap allocations).
    /// </summary>
    public static bool TryManipulate(
        ReadOnlySpan<byte> originalPacket,
        FragStrategy strategy,
        FakePacketMode fakePacketMode,
        Span<byte> outPacket0,
        Span<byte> outPacket1,
        Span<byte> outPacket2,
        out PacketFragResult result,
        byte? observedInboundTtl = null,
        PacketChecksumCalculator? checksumCalculator = null,
        byte? customFakeTtl = null)
    {
        result = default;

        if (!PacketHeaderSpan.TryParse(originalPacket, out var info) ||
            info.Protocol != IpProtocol.Tcp ||
            info.PayloadLength < 43)
        {
            return false;
        }

        var payload = originalPacket.Slice(info.PayloadOffset, info.PayloadLength);
        if (!TlsClientHelloParser.TryParse(payload, out var sniOffset, out var sniLength))
        {
            return false;
        }

        var calc = checksumCalculator ?? PacketHeaderSpan.RecalculateChecksums;

        if (strategy == FragStrategy.L1_TlsRecordSplit)
        {
            var headerLen = info.PayloadOffset;
            if (outPacket0.Length < headerLen + info.PayloadLength + TlsRecordSplitter.TlsRecordHeaderLength)
            {
                return false;
            }

            originalPacket[..headerLen].CopyTo(outPacket0);
            if (!TlsRecordSplitter.TrySplit(payload, outPacket0[headerLen..], out var written, out _))
            {
                return false;
            }

            var totalLen = headerLen + written;
            var pkt0 = outPacket0[..totalLen];
            PacketHeaderSpan.SetIpLength(pkt0, info.IpVersion, totalLen);
            calc(pkt0);

            result = new PacketFragResult(1, totalLen, 0, 0);
            return true;
        }

        var splitOffset = Math.Clamp(sniOffset + 2, 1, info.PayloadLength - 1);
        var seg1PayloadLen = splitOffset;
        var seg2PayloadLen = info.PayloadLength - splitOffset;
        var seg1TotalLen = info.PayloadOffset + seg1PayloadLen;
        var seg2TotalLen = info.PayloadOffset + seg2PayloadLen;

        if (strategy == FragStrategy.L2_TcpSplitSni)
        {
            if (outPacket0.Length < seg1TotalLen || outPacket1.Length < seg2TotalLen)
            {
                return false;
            }

            BuildSegment(originalPacket, info, 0, seg1PayloadLen, clearPsh: true, ipIdDelta: 0, outPacket0[..seg1TotalLen], calc);
            BuildSegment(originalPacket, info, splitOffset, seg2PayloadLen, clearPsh: false, ipIdDelta: 1, outPacket1[..seg2TotalLen], calc);

            result = new PacketFragResult(2, seg1TotalLen, seg2TotalLen, 0);
            return true;
        }

        if (strategy == FragStrategy.L3_TcpDisorderSni)
        {
            if (outPacket0.Length < seg2TotalLen || outPacket1.Length < seg1TotalLen)
            {
                return false;
            }

            // Emit Segment 2 first, followed by Segment 1 with distinct IPv4 IDs
            BuildSegment(originalPacket, info, splitOffset, seg2PayloadLen, clearPsh: false, ipIdDelta: 0, outPacket0[..seg2TotalLen], calc);
            BuildSegment(originalPacket, info, 0, seg1PayloadLen, clearPsh: true, ipIdDelta: 1, outPacket1[..seg1TotalLen], calc);

            result = new PacketFragResult(2, seg2TotalLen, seg1TotalLen, 0);
            return true;
        }

        if (strategy == FragStrategy.L4_FakePacketDisorder)
        {
            var origTcpHdrLen = info.PayloadOffset - info.IpHeaderLength;
            var useMd5Opt = fakePacketMode == FakePacketMode.Md5Sig && origTcpHdrLen + 20 <= 60;
            var extraTcpOptLen = useMd5Opt ? 20 : 0;

            var desiredDecoyLen = Math.Clamp(info.PayloadLength, 64, Math.Min(1380, outPacket0.Length - info.PayloadOffset - extraTcpOptLen));
            Span<byte> decoyPayload = stackalloc byte[1408];
            var decoyPayloadLen = BuildBenignClientHello(DefaultDecoyHost, decoyPayload, desiredDecoyLen);
            var decoyTotalLen = info.PayloadOffset + extraTcpOptLen + decoyPayloadLen;

            if (outPacket0.Length < decoyTotalLen ||
                outPacket1.Length < seg2TotalLen ||
                outPacket2.Length < seg1TotalLen)
            {
                return false;
            }

            // Packet 0: Decoy ClientHello with BadSum, AutoTtl, WrongSeq, or Md5Sig (RFC 2385 TCP Option 19)
            var pkt0 = outPacket0[..decoyTotalLen];
            originalPacket[..info.PayloadOffset].CopyTo(pkt0);

            if (useMd5Opt)
            {
                // Append 20-byte aligned TCP Option 19: NOP(1), NOP(1), Kind=19, Len=18, 16-byte fake MD5 digest.
                // Linux/Cloudflare kernels unconditionally drop segments carrying unexpected/invalid TCP_MD5SIG,
                // while valid IP/TCP checksums and normal TTL pass intermediate stateful DPI regardless of hop count.
                var optSpan = pkt0.Slice(info.PayloadOffset, 20);
                optSpan[0] = 0x01; // NOP
                optSpan[1] = 0x01; // NOP
                optSpan[2] = 19;   // TCPOPT_MD5SIG
                optSpan[3] = 18;   // Length = 18
                for (var i = 4; i < 20; i++)
                {
                    optSpan[i] = (byte)(0x5A ^ (i * 17));
                }

                var newDataOffsetWords = (origTcpHdrLen + 20) / 4;
                var dataOffByteIdx = info.IpHeaderLength + 12;
                pkt0[dataOffByteIdx] = (byte)((newDataOffsetWords << 4) | (pkt0[dataOffByteIdx] & 0x0F));
            }

            decoyPayload[..decoyPayloadLen].CopyTo(pkt0[(info.PayloadOffset + extraTcpOptLen)..]);
            PacketHeaderSpan.SetIpLength(pkt0, info.IpVersion, decoyTotalLen);

            if (fakePacketMode == FakePacketMode.AutoTtl)
            {
                var autoTtl = customFakeTtl is > 0 ? customFakeTtl.Value : ComputeAutoTtl(observedInboundTtl);
                PacketHeaderSpan.SetTtlOrHopLimit(pkt0, info.IpVersion, autoTtl);
                calc(pkt0);
            }
            else if (fakePacketMode == FakePacketMode.WrongSeq)
            {
                var origAck = BinaryPrimitives.ReadUInt32BigEndian(pkt0.Slice(info.IpHeaderLength + 8, 4));
                BinaryPrimitives.WriteUInt32BigEndian(pkt0.Slice(info.IpHeaderLength + 8, 4), unchecked(origAck - 66000u));
                if (customFakeTtl is > 0)
                {
                    PacketHeaderSpan.SetTtlOrHopLimit(pkt0, info.IpVersion, customFakeTtl.Value);
                }

                calc(pkt0);
            }
            else if (fakePacketMode == FakePacketMode.Md5Sig)
            {
                if (customFakeTtl is > 0)
                {
                    PacketHeaderSpan.SetTtlOrHopLimit(pkt0, info.IpVersion, customFakeTtl.Value);
                }

                calc(pkt0);
            }
            else
            {
                // BadSum: compute valid checksums first, then deliberately invert TCP checksum
                calc(pkt0);
                var validTcpSum = PacketHeaderSpan.GetTcpChecksum(pkt0, info.IpHeaderLength);
                PacketHeaderSpan.SetTcpChecksum(pkt0, info.IpHeaderLength, (ushort)(validTcpSum ^ 0xFFFF));
            }

            // Packet 1: Real Segment 2 (disordered) with distinct IPv4 ID
            BuildSegment(originalPacket, info, splitOffset, seg2PayloadLen, clearPsh: false, ipIdDelta: 1, outPacket1[..seg2TotalLen], calc);

            // Packet 2: Real Segment 1 with distinct IPv4 ID
            BuildSegment(originalPacket, info, 0, seg1PayloadLen, clearPsh: true, ipIdDelta: 2, outPacket2[..seg1TotalLen], calc);

            result = new PacketFragResult(3, decoyTotalLen, seg2TotalLen, seg1TotalLen);
            return true;
        }

        return false;
    }

    private static void BuildSegment(
        ReadOnlySpan<byte> originalPacket,
        in ParsedPacketInfo info,
        int payloadStart,
        int payloadLen,
        bool clearPsh,
        ushort ipIdDelta,
        Span<byte> destination,
        PacketChecksumCalculator calc)
    {
        originalPacket[..info.PayloadOffset].CopyTo(destination);
        originalPacket.Slice(info.PayloadOffset + payloadStart, payloadLen).CopyTo(destination[info.PayloadOffset..]);

        PacketHeaderSpan.SetIpLength(destination, info.IpVersion, destination.Length);
        if (info.IpVersion == 4 && ipIdDelta != 0)
        {
            var origId = BinaryPrimitives.ReadUInt16BigEndian(destination.Slice(4, 2));
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(4, 2), unchecked((ushort)(origId + ipIdDelta)));
        }

        PacketHeaderSpan.SetTcpSeqNum(destination, info.IpHeaderLength, unchecked(info.TcpSeqNum + (uint)payloadStart));

        if (clearPsh)
        {
            PacketHeaderSpan.SetTcpFlags(destination, info.IpHeaderLength, info.TcpFlags & ~TcpFlags.Psh);
        }

        calc(destination);
    }

    /// <summary>
    /// Builds a syntactically valid TLS 1.2 ClientHello carrying a benign SNI hostname,
    /// optionally padded with an RFC 7685 Padding extension (0x0015) so the decoy covers the
    /// full TCP sequence range of the real ClientHello including its SNI offset.
    /// </summary>
    public static int BuildBenignClientHello(string sniHost, Span<byte> destination, int targetMinLength = 0)
    {
        var hostLen = Encoding.ASCII.GetByteCount(sniHost);
        var sniListLen = 3 + hostLen;
        var sniExtDataLen = 2 + sniListLen;
        var baseExtensionsLen = 4 + sniExtDataLen;

        // Base total length without padding extension
        var baseBodyLen = 2 + 32 + 1 + 4 + 2 + 2 + baseExtensionsLen;
        var baseTotalLen = 5 + 4 + baseBodyLen;

        // Add RFC 7685 TLS Padding Extension (type 0x0015) when targetMinLength exceeds baseTotalLen
        var padExtDataLen = 0;
        var includePadExt = false;
        if (targetMinLength > baseTotalLen && destination.Length >= baseTotalLen + 4)
        {
            includePadExt = true;
            var maxPad = destination.Length - (baseTotalLen + 4);
            padExtDataLen = Math.Clamp(targetMinLength - (baseTotalLen + 4), 0, maxPad);
        }

        var extensionsTotalLen = baseExtensionsLen + (includePadExt ? 4 + padExtDataLen : 0);
        var bodyLen = 2 + 32 + 1 + 4 + 2 + 2 + extensionsTotalLen;
        var handshakeTotalLen = 4 + bodyLen;
        var totalLen = 5 + handshakeTotalLen;

        if (destination.Length < totalLen)
        {
            throw new ArgumentException("Destination span is too small for ClientHello.", nameof(destination));
        }

        var pos = 0;

        // TLS Record Header
        destination[pos++] = 0x16;
        destination[pos++] = 0x03;
        destination[pos++] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), (ushort)handshakeTotalLen);
        pos += 2;

        // Handshake Header (ClientHello = 0x01)
        destination[pos++] = 0x01;
        destination[pos++] = (byte)((bodyLen >> 16) & 0xFF);
        destination[pos++] = (byte)((bodyLen >> 8) & 0xFF);
        destination[pos++] = (byte)(bodyLen & 0xFF);

        // Client Version TLS 1.2
        destination[pos++] = 0x03;
        destination[pos++] = 0x03;

        // 32-byte deterministic benign random
        destination.Slice(pos, 32).Fill(0x42);
        pos += 32;

        // Session ID length = 0
        destination[pos++] = 0x00;

        // Cipher Suites: 1 suite (TLS_AES_128_GCM_SHA256 = 0x1301)
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), 2);
        pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), 0x1301);
        pos += 2;

        // Compression Methods: 1 method (null = 0x00)
        destination[pos++] = 0x01;
        destination[pos++] = 0x00;

        // Extensions length
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), (ushort)extensionsTotalLen);
        pos += 2;

        // SNI Extension (0x0000)
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), 0x0000);
        pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), (ushort)sniExtDataLen);
        pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), (ushort)sniListLen);
        pos += 2;
        destination[pos++] = 0x00; // host_name
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), (ushort)hostLen);
        pos += 2;
        Encoding.ASCII.GetBytes(sniHost, destination.Slice(pos, hostLen));
        pos += hostLen;

        // Optional RFC 7685 Padding Extension (0x0015)
        if (includePadExt)
        {
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), 0x0015);
            pos += 2;
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(pos, 2), (ushort)padExtDataLen);
            pos += 2;
            destination.Slice(pos, padExtDataLen).Clear();
            pos += padExtDataLen;
        }

        return pos;
    }
}
