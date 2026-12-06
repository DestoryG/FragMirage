using System.Buffers.Binary;
using System.Security.Cryptography;
using FragMirage.Contracts.Rules;

namespace FragMirage.Engine.Frag;

public enum QuicAction
{
    Pass,
    DropAndInjectInboundIcmp,
    PrependDecoyAndPass
}

/// <summary>
/// Handles outbound UDP/443 (QUIC) packets according to rule QuicPolicy without heap allocations.
/// </summary>
public static class QuicPacketHandler
{
    private const byte IcmpV4DestUnreachableType = 3;
    private const byte IcmpV4PortUnreachableCode = 3;
    private const byte IcmpV6DestUnreachableType = 1;
    private const byte IcmpV6PortUnreachableCode = 4;
    private const int DecoyUdpPayloadSize = 64;

    public static QuicAction Handle(
        ReadOnlySpan<byte> outboundUdpPacket,
        QuicPolicy policy,
        Span<byte> generatedPacketBuffer,
        out int generatedLength,
        PacketChecksumCalculator? checksumCalculator = null)
    {
        generatedLength = 0;

        if (policy == QuicPolicy.Pass)
        {
            return QuicAction.Pass;
        }

        if (!PacketHeaderSpan.TryParse(outboundUdpPacket, out var info) || info.Protocol != IpProtocol.Udp)
        {
            return QuicAction.Pass;
        }

        var calc = checksumCalculator ?? PacketHeaderSpan.RecalculateChecksums;

        if (policy == QuicPolicy.RejectIcmp)
        {
            if (TryBuildPortUnreachableIcmp(outboundUdpPacket, info, generatedPacketBuffer, out generatedLength, calc))
            {
                return QuicAction.DropAndInjectInboundIcmp;
            }

            return QuicAction.Pass;
        }

        if (policy == QuicPolicy.FragInitial)
        {
            if (TryBuildShortTtlUdpDecoy(outboundUdpPacket, info, generatedPacketBuffer, out generatedLength, calc))
            {
                return QuicAction.PrependDecoyAndPass;
            }

            return QuicAction.Pass;
        }

        return QuicAction.Pass;
    }

    /// <summary>
    /// Builds an inbound ICMPv4 (Type 3, Code 3) or ICMPv6 (Type 1, Code 4) Port Unreachable message
    /// with source and destination IP addresses swapped, embedding the original header + payload prefix.
    /// </summary>
    public static bool TryBuildPortUnreachableIcmp(
        ReadOnlySpan<byte> originalPacket,
        in ParsedPacketInfo info,
        Span<byte> destination,
        out int bytesWritten,
        PacketChecksumCalculator? checksumCalculator = null)
    {
        bytesWritten = 0;
        var calc = checksumCalculator ?? PacketHeaderSpan.RecalculateChecksums;

        if (info.IpVersion == 4)
        {
            // RFC 792: original IP header + at least first 8 bytes of original datagram (UDP header)
            var quotedLen = Math.Min(info.TotalPacketLength, info.IpHeaderLength + 8);
            var totalLen = PacketHeaderSpan.Ipv4MinHeaderLength + PacketHeaderSpan.IcmpHeaderLength + quotedLen;
            if (destination.Length < totalLen)
            {
                return false;
            }

            var pkt = destination[..totalLen];
            pkt[..PacketHeaderSpan.Ipv4MinHeaderLength].Clear();

            pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
            pkt[1] = 0x00;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(2, 2), (ushort)totalLen);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(4, 2), 0); // Identification
            BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(6, 2), 0); // Flags/Fragment
            pkt[8] = 64; // TTL
            pkt[9] = (byte)IpProtocol.IcmpV4;

            // Swap Src and Dst IPv4 addresses
            originalPacket.Slice(16, 4).CopyTo(pkt.Slice(12, 4)); // New Src = Old Dst
            originalPacket.Slice(12, 4).CopyTo(pkt.Slice(16, 4)); // New Dst = Old Src

            // ICMPv4 Header (8 bytes)
            var icmpOffset = PacketHeaderSpan.Ipv4MinHeaderLength;
            pkt[icmpOffset] = IcmpV4DestUnreachableType;
            pkt[icmpOffset + 1] = IcmpV4PortUnreachableCode;
            pkt.Slice(icmpOffset + 2, 6).Clear(); // Checksum (2) + Unused (4)

            // Quoted original datagram
            originalPacket[..quotedLen].CopyTo(pkt[(icmpOffset + PacketHeaderSpan.IcmpHeaderLength)..]);

            calc(pkt);
            bytesWritten = totalLen;
            return true;
        }

        if (info.IpVersion == 6)
        {
            var quotedLen = Math.Min(info.TotalPacketLength, Math.Min(info.IpHeaderLength + 16, 1280 - 48));
            var icmpTotalLen = PacketHeaderSpan.IcmpHeaderLength + quotedLen;
            var totalLen = PacketHeaderSpan.Ipv6HeaderLength + icmpTotalLen;
            if (destination.Length < totalLen)
            {
                return false;
            }

            var pkt = destination[..totalLen];
            pkt[..PacketHeaderSpan.Ipv6HeaderLength].Clear();

            pkt[0] = 0x60; // IPv6
            BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(4, 2), (ushort)icmpTotalLen);
            pkt[6] = (byte)IpProtocol.IcmpV6;
            pkt[7] = 64; // Hop Limit

            // Swap Src (8..24) and Dst (24..40) IPv6 addresses
            originalPacket.Slice(24, 16).CopyTo(pkt.Slice(8, 16));
            originalPacket.Slice(8, 16).CopyTo(pkt.Slice(24, 16));

            var icmpOffset = PacketHeaderSpan.Ipv6HeaderLength;
            pkt[icmpOffset] = IcmpV6DestUnreachableType;
            pkt[icmpOffset + 1] = IcmpV6PortUnreachableCode;
            pkt.Slice(icmpOffset + 2, 6).Clear();

            originalPacket[..quotedLen].CopyTo(pkt[(icmpOffset + PacketHeaderSpan.IcmpHeaderLength)..]);

            calc(pkt);
            bytesWritten = totalLen;
            return true;
        }

        return false;
    }

    private static bool TryBuildShortTtlUdpDecoy(
        ReadOnlySpan<byte> originalPacket,
        in ParsedPacketInfo info,
        Span<byte> destination,
        out int bytesWritten,
        PacketChecksumCalculator calc)
    {
        bytesWritten = 0;
        var totalLen = info.PayloadOffset + DecoyUdpPayloadSize;
        if (destination.Length < totalLen)
        {
            return false;
        }

        var pkt = destination[..totalLen];
        originalPacket[..info.PayloadOffset].CopyTo(pkt);
        RandomNumberGenerator.Fill(pkt[info.PayloadOffset..]);

        PacketHeaderSpan.SetIpLength(pkt, info.IpVersion, totalLen);
        PacketHeaderSpan.SetTtlOrHopLimit(pkt, info.IpVersion, ttl: 3);

        var udpLen = (ushort)(PacketHeaderSpan.UdpHeaderLength + DecoyUdpPayloadSize);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.Slice(info.IpHeaderLength + 4, 2), udpLen);

        calc(pkt);
        bytesWritten = totalLen;
        return true;
    }
}
