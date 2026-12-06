using System.Buffers.Binary;
using FragMirage.Contracts.Interfaces;

namespace FragMirage.Ingress.Windows;

/// <summary>
/// Parses outbound UDP/53 DNS queries and synthesizes inbound IPv4/UDP DNS responses
/// (A record with TTL=10s for FakeIP, or empty NOERROR for AAAA queries).
/// </summary>
public static class ScopedDnsResponder
{
    public const ushort QTypeA = 1;
    public const ushort QTypeAaaa = 28;
    public const uint FakeIpTtlSeconds = 10;

    public static bool TryParseQuery(
        ReadOnlySpan<byte> dnsPayload,
        out ushort transactionId,
        out ushort qtype,
        out string qname,
        out int questionEndOffset)
    {
        transactionId = 0;
        qtype = 0;
        qname = string.Empty;
        questionEndOffset = 0;

        if (dnsPayload.Length < 17)
        {
            return false;
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(dnsPayload.Slice(2, 2));
        // Must be a standard query (QR == 0, Opcode == 0)
        if ((flags & 0xF800) != 0)
        {
            return false;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(dnsPayload.Slice(4, 2));
        if (qdCount < 1)
        {
            return false;
        }

        transactionId = BinaryPrimitives.ReadUInt16BigEndian(dnsPayload.Slice(0, 2));

        var pos = 12;
        Span<char> nameChars = stackalloc char[256];
        var charLen = 0;

        while (pos < dnsPayload.Length)
        {
            var labelLen = dnsPayload[pos++];
            if (labelLen == 0)
            {
                break;
            }

            if ((labelLen & 0xC0) != 0 || pos + labelLen > dnsPayload.Length)
            {
                return false;
            }

            if (charLen > 0)
            {
                if (charLen >= nameChars.Length)
                {
                    return false;
                }

                nameChars[charLen++] = '.';
            }

            if (charLen + labelLen > nameChars.Length)
            {
                return false;
            }

            for (var i = 0; i < labelLen; i++)
            {
                nameChars[charLen++] = (char)dnsPayload[pos++];
            }
        }

        if (charLen == 0 || pos + 4 > dnsPayload.Length)
        {
            return false;
        }

        qtype = BinaryPrimitives.ReadUInt16BigEndian(dnsPayload.Slice(pos, 2));
        var qclass = BinaryPrimitives.ReadUInt16BigEndian(dnsPayload.Slice(pos + 2, 2));
        if (qclass != 1) // IN
        {
            return false;
        }

        questionEndOffset = pos + 4;
        qname = new string(nameChars[..charLen]);
        return true;
    }

    /// <summary>
    /// Synthesizes an inbound IPv4/UDP DNS response packet from an outbound IPv4/UDP DNS query packet.
    /// </summary>
    public static bool TryBuildInboundIpv4Response(
        ReadOnlySpan<byte> outboundIpUdpPacket,
        int ipHeaderLen,
        ReadOnlySpan<byte> dnsQuery,
        int questionEndOffset,
        ushort qtype,
        uint fakeIpHostOrder,
        Span<byte> destination,
        out int bytesWritten,
        SpanChecksumCalculator? checksumCalculator = null)
    {
        bytesWritten = 0;

        if (ipHeaderLen < 20 || outboundIpUdpPacket.Length < ipHeaderLen + 8 || questionEndOffset > dnsQuery.Length)
        {
            return false;
        }

        var includeARecord = qtype == QTypeA;
        var dnsResponseLen = questionEndOffset + (includeARecord ? 16 : 0);
        var udpLen = 8 + dnsResponseLen;
        var totalLen = 20 + udpLen;

        if (destination.Length < totalLen)
        {
            return false;
        }

        var pkt = destination[..totalLen];
        pkt[..20].Clear();

        // IPv4 Header (20 bytes) with Src/Dst swapped
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(2, 2), (ushort)totalLen);
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        outboundIpUdpPacket.Slice(16, 4).CopyTo(pkt.Slice(12, 4)); // New Src = Old Dst (DNS server)
        outboundIpUdpPacket.Slice(12, 4).CopyTo(pkt.Slice(16, 4)); // New Dst = Old Src (Client)

        // UDP Header (8 bytes) with Src/Dst ports swapped
        var udpOut = pkt.Slice(20, 8);
        outboundIpUdpPacket.Slice(ipHeaderLen + 2, 2).CopyTo(udpOut.Slice(0, 2)); // SrcPort = 53
        outboundIpUdpPacket.Slice(ipHeaderLen, 2).CopyTo(udpOut.Slice(2, 2));     // DstPort = ClientPort
        BinaryPrimitives.WriteUInt16BigEndian(udpOut.Slice(4, 2), (ushort)udpLen);
        udpOut[6] = 0;
        udpOut[7] = 0;

        // DNS Response Payload
        var dnsOut = pkt.Slice(28, dnsResponseLen);
        dnsQuery[..questionEndOffset].CopyTo(dnsOut);

        // Flags: QR=1, RD=1, RA=1, RCODE=0 -> 0x8180
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(4, 2), 1);                              // QDCOUNT = 1
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(6, 2), (ushort)(includeARecord ? 1 : 0)); // ANCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(8, 2), 0);                              // NSCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(10, 2), 0);                             // ARCOUNT = 0

        if (includeARecord)
        {
            var ans = dnsOut.Slice(questionEndOffset, 16);
            ans[0] = 0xC0;
            ans[1] = 0x0C; // Name pointer to QNAME at offset 12
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(2, 2), QTypeA);
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(4, 2), 1); // CLASS IN
            BinaryPrimitives.WriteUInt32BigEndian(ans.Slice(6, 4), FakeIpTtlSeconds);
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(10, 2), 4); // RDLENGTH = 4
            BinaryPrimitives.WriteUInt32BigEndian(ans.Slice(12, 4), fakeIpHostOrder);
        }

        if (checksumCalculator is not null)
        {
            checksumCalculator(pkt);
        }
        else
        {
            ComputeIpv4AndUdpChecksums(pkt);
        }

        bytesWritten = totalLen;
        return true;
    }

    /// <summary>
    /// Synthesizes an inbound IPv6/UDP DNS response packet from an outbound IPv6/UDP DNS query packet
    /// so Windows IPv6 DNS resolvers cannot leak polluted A/AAAA records for matched domains.
    /// </summary>
    public static bool TryBuildInboundIpv6Response(
        ReadOnlySpan<byte> outboundIpUdpPacket,
        int ipHeaderLen,
        ReadOnlySpan<byte> dnsQuery,
        int questionEndOffset,
        ushort qtype,
        uint fakeIpHostOrder,
        Span<byte> destination,
        out int bytesWritten,
        SpanChecksumCalculator? checksumCalculator = null)
    {
        bytesWritten = 0;

        if (ipHeaderLen < 40 || outboundIpUdpPacket.Length < ipHeaderLen + 8 || questionEndOffset > dnsQuery.Length)
        {
            return false;
        }

        var includeARecord = qtype == QTypeA;
        var dnsResponseLen = questionEndOffset + (includeARecord ? 16 : 0);
        var udpLen = 8 + dnsResponseLen;
        var totalLen = 40 + udpLen;

        if (destination.Length < totalLen)
        {
            return false;
        }

        var pkt = destination[..totalLen];
        pkt[..40].Clear();

        // IPv6 Header (40 bytes) with Src/Dst swapped
        pkt[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(4, 2), (ushort)udpLen);
        pkt[6] = 17; // Next Header = UDP
        pkt[7] = 64; // Hop Limit
        outboundIpUdpPacket.Slice(24, 16).CopyTo(pkt.Slice(8, 16));  // New Src = Old Dst (DNS server)
        outboundIpUdpPacket.Slice(8, 16).CopyTo(pkt.Slice(24, 16));  // New Dst = Old Src (Client)

        // UDP Header (8 bytes) with Src/Dst ports swapped
        var udpOut = pkt.Slice(40, 8);
        outboundIpUdpPacket.Slice(ipHeaderLen + 2, 2).CopyTo(udpOut.Slice(0, 2)); // SrcPort = 53
        outboundIpUdpPacket.Slice(ipHeaderLen, 2).CopyTo(udpOut.Slice(2, 2));     // DstPort = ClientPort
        BinaryPrimitives.WriteUInt16BigEndian(udpOut.Slice(4, 2), (ushort)udpLen);
        udpOut[6] = 0;
        udpOut[7] = 0;

        // DNS Response Payload
        var dnsOut = pkt.Slice(48, dnsResponseLen);
        dnsQuery[..questionEndOffset].CopyTo(dnsOut);

        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(6, 2), (ushort)(includeARecord ? 1 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(dnsOut.Slice(10, 2), 0);

        if (includeARecord)
        {
            var ans = dnsOut.Slice(questionEndOffset, 16);
            ans[0] = 0xC0;
            ans[1] = 0x0C;
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(2, 2), QTypeA);
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(4, 2), 1);
            BinaryPrimitives.WriteUInt32BigEndian(ans.Slice(6, 4), FakeIpTtlSeconds);
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(10, 2), 4);
            BinaryPrimitives.WriteUInt32BigEndian(ans.Slice(12, 4), fakeIpHostOrder);
        }

        if (checksumCalculator is not null)
        {
            checksumCalculator(pkt);
        }

        bytesWritten = totalLen;
        return true;
    }

    private static void ComputeIpv4AndUdpChecksums(Span<byte> pkt)
    {
        // IPv4 Header Checksum
        pkt[10] = 0;
        pkt[11] = 0;
        var ipSum = ComputeOnesComplement(pkt[..20]);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(10, 2), ipSum);

        // UDP Checksum over IPv4 pseudo-header + UDP segment
        var udp = pkt[20..];
        udp[6] = 0;
        udp[7] = 0;

        uint sum = 0;
        sum = Accumulate(sum, pkt.Slice(12, 8));
        sum += 17u; // UDP protocol
        sum += (uint)udp.Length;
        sum = Accumulate(sum, udp);

        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        var udpSum = (ushort)(~sum & 0xFFFF);
        if (udpSum == 0)
        {
            udpSum = 0xFFFF;
        }

        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(6, 2), udpSum);
    }

    private static ushort ComputeOnesComplement(ReadOnlySpan<byte> data)
    {
        var sum = Accumulate(0, data);
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)(~sum & 0xFFFF);
    }

    private static uint Accumulate(uint sum, ReadOnlySpan<byte> data)
    {
        var i = 0;
        while (i + 1 < data.Length)
        {
            sum += (uint)((data[i] << 8) | data[i + 1]);
            i += 2;
        }

        if (i < data.Length)
        {
            sum += (uint)(data[i] << 8);
        }

        return sum;
    }
}
