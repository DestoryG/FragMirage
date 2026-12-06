using System.Buffers.Binary;

namespace FragMirage.Engine.Frag;

public enum IpProtocol : byte
{
    IcmpV4 = 1,
    Tcp = 6,
    Udp = 17,
    IcmpV6 = 58
}

[Flags]
public enum TcpFlags : byte
{
    None = 0,
    Fin = 0x01,
    Syn = 0x02,
    Rst = 0x04,
    Psh = 0x08,
    Ack = 0x10,
    Urg = 0x20
}

public readonly record struct ParsedPacketInfo(
    byte IpVersion,
    int IpHeaderLength,
    int TotalPacketLength,
    IpProtocol Protocol,
    byte TtlOrHopLimit,
    int TransportHeaderLength,
    int PayloadOffset,
    int PayloadLength,
    ushort SourcePort,
    ushort DestinationPort,
    uint TcpSeqNum,
    uint TcpAckNum,
    TcpFlags TcpFlags);

/// <summary>
/// Zero-allocation Span&lt;byte&gt; reader/writer and RFC 1071 checksum calculator for IPv4, IPv6,
/// TCP, UDP, ICMPv4, and ICMPv6 packets.
/// </summary>
public static class PacketHeaderSpan
{
    public const int Ipv4MinHeaderLength = 20;
    public const int Ipv6HeaderLength = 40;
    public const int TcpMinHeaderLength = 20;
    public const int UdpHeaderLength = 8;
    public const int IcmpHeaderLength = 8;

    public static bool TryParse(ReadOnlySpan<byte> packet, out ParsedPacketInfo info)
    {
        info = default;
        if (packet.Length < Ipv4MinHeaderLength)
        {
            return false;
        }

        var version = (byte)(packet[0] >> 4);
        int ipHeaderLen;
        int totalLen;
        IpProtocol protocol;
        byte ttl;

        if (version == 4)
        {
            ipHeaderLen = (packet[0] & 0x0F) * 4;
            if (ipHeaderLen < Ipv4MinHeaderLength || ipHeaderLen > packet.Length)
            {
                return false;
            }

            totalLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
            if (totalLen < ipHeaderLen || totalLen > packet.Length)
            {
                totalLen = packet.Length;
            }

            ttl = packet[8];
            protocol = (IpProtocol)packet[9];
        }
        else if (version == 6)
        {
            if (packet.Length < Ipv6HeaderLength)
            {
                return false;
            }

            ipHeaderLen = Ipv6HeaderLength;
            var payloadLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
            totalLen = Math.Min(packet.Length, Ipv6HeaderLength + payloadLen);
            protocol = (IpProtocol)packet[6];
            ttl = packet[7];
        }
        else
        {
            return false;
        }

        ushort srcPort = 0;
        ushort dstPort = 0;
        uint tcpSeq = 0;
        uint tcpAck = 0;
        var tcpFlags = TcpFlags.None;
        var transportLen = 0;

        if (protocol == IpProtocol.Tcp)
        {
            if (ipHeaderLen + TcpMinHeaderLength > totalLen)
            {
                return false;
            }

            var tcp = packet.Slice(ipHeaderLen);
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(tcp.Slice(0, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(tcp.Slice(2, 2));
            tcpSeq = BinaryPrimitives.ReadUInt32BigEndian(tcp.Slice(4, 4));
            tcpAck = BinaryPrimitives.ReadUInt32BigEndian(tcp.Slice(8, 4));
            transportLen = (tcp[12] >> 4) * 4;
            if (transportLen < TcpMinHeaderLength || ipHeaderLen + transportLen > totalLen)
            {
                return false;
            }

            tcpFlags = (TcpFlags)(tcp[13] & 0x3F);
        }
        else if (protocol == IpProtocol.Udp)
        {
            if (ipHeaderLen + UdpHeaderLength > totalLen)
            {
                return false;
            }

            var udp = packet.Slice(ipHeaderLen);
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(0, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(2, 2));
            transportLen = UdpHeaderLength;
        }
        else if (protocol is IpProtocol.IcmpV4 or IpProtocol.IcmpV6)
        {
            if (ipHeaderLen + IcmpHeaderLength > totalLen)
            {
                return false;
            }

            transportLen = IcmpHeaderLength;
        }

        var payloadOffset = ipHeaderLen + transportLen;
        var payloadLength = Math.Max(0, totalLen - payloadOffset);

        info = new ParsedPacketInfo(
            version,
            ipHeaderLen,
            totalLen,
            protocol,
            ttl,
            transportLen,
            payloadOffset,
            payloadLength,
            srcPort,
            dstPort,
            tcpSeq,
            tcpAck,
            tcpFlags);

        return true;
    }

    public static void SetIpLength(Span<byte> packet, byte ipVersion, int totalPacketLength)
    {
        if (ipVersion == 4)
        {
            BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(2, 2), (ushort)totalPacketLength);
        }
        else if (ipVersion == 6)
        {
            BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(4, 2), (ushort)(totalPacketLength - Ipv6HeaderLength));
        }
    }

    public static void SetTtlOrHopLimit(Span<byte> packet, byte ipVersion, byte ttl)
    {
        if (ipVersion == 4)
        {
            packet[8] = ttl;
        }
        else if (ipVersion == 6)
        {
            packet[7] = ttl;
        }
    }

    public static void SetTcpSeqNum(Span<byte> packet, int ipHeaderLen, uint seqNum)
        => BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(ipHeaderLen + 4, 4), seqNum);

    public static ushort GetTcpChecksum(ReadOnlySpan<byte> packet, int ipHeaderLen)
        => BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ipHeaderLen + 16, 2));

    public static void SetTcpChecksum(Span<byte> packet, int ipHeaderLen, ushort checksum)
        => BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ipHeaderLen + 16, 2), checksum);

    public static void SetTcpFlags(Span<byte> packet, int ipHeaderLen, TcpFlags flags)
        => packet[ipHeaderLen + 13] = (byte)((packet[ipHeaderLen + 13] & 0xC0) | ((byte)flags & 0x3F));

    /// <summary>
    /// Pure-managed zero-allocation RFC 1071 checksum recalculation for IPv4, TCP, UDP, ICMPv4, and ICMPv6.
    /// Used as a cross-platform default when WinDivertHelperCalcChecksums is not injected.
    /// </summary>
    public static void RecalculateChecksums(Span<byte> packet)
    {
        if (!TryParse(packet, out var info))
        {
            return;
        }

        var slice = packet[..info.TotalPacketLength];

        if (info.IpVersion == 4)
        {
            // IPv4 Header Checksum
            slice[10] = 0;
            slice[11] = 0;
            var ipSum = ComputeChecksum(slice[..info.IpHeaderLength]);
            BinaryPrimitives.WriteUInt16BigEndian(slice.Slice(10, 2), ipSum);
        }

        var transport = slice[info.IpHeaderLength..];

        switch (info.Protocol)
        {
            case IpProtocol.Tcp:
                transport[16] = 0;
                transport[17] = 0;
                var tcpSum = ComputeTransportChecksum(slice, info.IpVersion, IpProtocol.Tcp, transport);
                BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(16, 2), tcpSum);
                break;

            case IpProtocol.Udp:
                BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(4, 2), (ushort)transport.Length);
                transport[6] = 0;
                transport[7] = 0;
                var udpSum = ComputeTransportChecksum(slice, info.IpVersion, IpProtocol.Udp, transport);
                if (udpSum == 0)
                {
                    udpSum = 0xFFFF;
                }

                BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(6, 2), udpSum);
                break;

            case IpProtocol.IcmpV4:
                transport[2] = 0;
                transport[3] = 0;
                var icmp4Sum = ComputeChecksum(transport);
                BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(2, 2), icmp4Sum);
                break;

            case IpProtocol.IcmpV6:
                transport[2] = 0;
                transport[3] = 0;
                var icmp6Sum = ComputeTransportChecksum(slice, 6, IpProtocol.IcmpV6, transport);
                BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(2, 2), icmp6Sum);
                break;
        }
    }

    public static ushort ComputeChecksum(ReadOnlySpan<byte> data)
    {
        uint sum = AccumulateOnesComplement(0, data);
        return FinalizeChecksum(sum);
    }

    private static ushort ComputeTransportChecksum(
        ReadOnlySpan<byte> packet,
        byte ipVersion,
        IpProtocol protocol,
        ReadOnlySpan<byte> transportSegment)
    {
        uint sum = 0;

        if (ipVersion == 4)
        {
            // IPv4 pseudo-header: SrcIP (4) + DstIP (4) + 0x00 + Proto + Length (2)
            sum = AccumulateOnesComplement(sum, packet.Slice(12, 8));
            sum += (uint)protocol;
            sum += (uint)transportSegment.Length;
        }
        else
        {
            // IPv6 pseudo-header: SrcIP (16) + DstIP (16) + Length (4) + NextHeader (1)
            sum = AccumulateOnesComplement(sum, packet.Slice(8, 32));
            var len = (uint)transportSegment.Length;
            sum += len >> 16;
            sum += len & 0xFFFF;
            sum += (uint)protocol;
        }

        sum = AccumulateOnesComplement(sum, transportSegment);
        return FinalizeChecksum(sum);
    }

    private static uint AccumulateOnesComplement(uint sum, ReadOnlySpan<byte> data)
    {
        var i = 0;
        var len = data.Length;
        while (i + 1 < len)
        {
            sum += (uint)((data[i] << 8) | data[i + 1]);
            i += 2;
        }

        if (i < len)
        {
            sum += (uint)(data[i] << 8);
        }

        return sum;
    }

    private static ushort FinalizeChecksum(uint sum)
    {
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)(~sum & 0xFFFF);
    }
}
