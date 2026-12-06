using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace FragMirage.EdgeOpt;

/// <summary>
/// Zero-dependency binary DNS Wire Format encoder/decoder supporting RFC 1035, RFC 6891 (EDNS0 OPT),
/// and RFC 7871 (EDNS0 Client Subnet, Option Code 8).
/// </summary>
public static class DnsWireCodec
{
    public const ushort TypeA = 1;
    public const ushort TypeOpt = 41;
    public const ushort ClassIn = 1;
    public const ushort EdnsOptionClientSubnet = 8;
    public const ushort AddressFamilyIpv4 = 1;

    /// <summary>
    /// Builds a standard RFC 1035 DNS wire query without EDNS0 Client Subnet (used by CleanDoh).
    /// </summary>
    public static byte[] BuildStandardQuery(
        string qname,
        ushort qtype = TypeA,
        ushort transactionId = 0)
    {
        if (string.IsNullOrWhiteSpace(qname))
        {
            throw new ArgumentException("Query domain name must not be empty.", nameof(qname));
        }

        using var ms = new MemoryStream(64);

        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x0100); // RD = 1
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 1);      // QDCOUNT = 1
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], 0);      // ANCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(header[8..10], 0);     // NSCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(header[10..12], 0);    // ARCOUNT = 0
        ms.Write(header);

        WriteDomainName(ms, qname);
        Span<byte> qMeta = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qMeta[0..2], qtype);
        BinaryPrimitives.WriteUInt16BigEndian(qMeta[2..4], ClassIn);
        ms.Write(qMeta);

        return ms.ToArray();
    }

    /// <summary>
    /// Builds a DNS query message in wire format with an RFC 7871 EDNS0 Client Subnet (IPv4) option.
    /// </summary>
    public static byte[] BuildQueryWithEcs(
        string qname,
        IPAddress clientSubnet,
        byte sourcePrefixLength = 24,
        ushort qtype = TypeA,
        ushort transactionId = 0)
    {
        if (string.IsNullOrWhiteSpace(qname))
        {
            throw new ArgumentException("Query domain name must not be empty.", nameof(qname));
        }

        if (clientSubnet.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("Only IPv4 client subnets (Family=1) are supported.", nameof(clientSubnet));
        }

        if (sourcePrefixLength > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(sourcePrefixLength), "IPv4 prefix length must be between 0 and 32.");
        }

        var addrByteCount = (sourcePrefixLength + 7) / 8;
        Span<byte> rawIp = stackalloc byte[4];
        clientSubnet.TryWriteBytes(rawIp, out _);

        // Mask trailing bits beyond sourcePrefixLength per RFC 7871 Section 6
        Span<byte> maskedIp = stackalloc byte[4];
        rawIp.CopyTo(maskedIp);
        if (sourcePrefixLength < 32)
        {
            var remainingBits = sourcePrefixLength % 8;
            if (remainingBits != 0)
            {
                var lastByteIndex = sourcePrefixLength / 8;
                maskedIp[lastByteIndex] &= (byte)(0xFF << (8 - remainingBits));
            }

            for (var i = addrByteCount; i < 4; i++)
            {
                maskedIp[i] = 0;
            }
        }

        using var ms = new MemoryStream(128);

        // 1. DNS Header (12 bytes)
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0x0100); // RD = 1 (Standard Query)
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 1);      // QDCOUNT = 1
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], 0);      // ANCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(header[8..10], 0);     // NSCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(header[10..12], 1);    // ARCOUNT = 1 (OPT RR)
        ms.Write(header);

        // 2. Question Section
        WriteDomainName(ms, qname);
        Span<byte> qMeta = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qMeta[0..2], qtype);
        BinaryPrimitives.WriteUInt16BigEndian(qMeta[2..4], ClassIn);
        ms.Write(qMeta);

        // 3. Additional Section: OPT RR (RFC 6891) + ECS Option (RFC 7871)
        var ecsOptionLength = (ushort)(4 + addrByteCount);
        var optRdLength = (ushort)(4 + ecsOptionLength);

        ms.WriteByte(0x00); // NAME = root

        Span<byte> optHeader = stackalloc byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(optHeader[0..2], TypeOpt);     // TYPE = 41 (OPT)
        BinaryPrimitives.WriteUInt16BigEndian(optHeader[2..4], 1232);        // UDP payload size
        BinaryPrimitives.WriteUInt32BigEndian(optHeader[4..8], 0);           // Extended RCODE / Version / Z
        BinaryPrimitives.WriteUInt16BigEndian(optHeader[8..10], optRdLength);
        ms.Write(optHeader);

        Span<byte> ecsHeader = stackalloc byte[8];
        BinaryPrimitives.WriteUInt16BigEndian(ecsHeader[0..2], EdnsOptionClientSubnet); // Option Code = 8
        BinaryPrimitives.WriteUInt16BigEndian(ecsHeader[2..4], ecsOptionLength);
        BinaryPrimitives.WriteUInt16BigEndian(ecsHeader[4..6], AddressFamilyIpv4);      // Family = 1 (IPv4)
        ecsHeader[6] = sourcePrefixLength;                                              // Source Prefix-Length
        ecsHeader[7] = 0;                                                               // Scope Prefix-Length = 0
        ms.Write(ecsHeader);

        if (addrByteCount > 0)
        {
            ms.Write(maskedIp[..addrByteCount]);
        }

        return ms.ToArray();
    }

    /// <summary>
    /// Extracts all IPv4 A records from the Answer section of a binary DNS response.
    /// </summary>
    public static IReadOnlyList<IPAddress> ParseARecords(ReadOnlySpan<byte> message)
    {
        if (message.Length < 12)
        {
            return [];
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(message[2..4]);
        var isResponse = (flags & 0x8000) != 0;
        var rcode = flags & 0x000F;
        if (!isResponse || rcode != 0)
        {
            return [];
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(message[4..6]);
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(message[6..8]);

        var offset = 12;

        // Skip Question records
        for (var i = 0; i < qdCount; i++)
        {
            if (!TrySkipName(message, ref offset) || offset + 4 > message.Length)
            {
                return [];
            }

            offset += 4; // QTYPE + QCLASS
        }

        var results = new List<IPAddress>(anCount);

        // Parse Answer records
        for (var i = 0; i < anCount; i++)
        {
            if (!TrySkipName(message, ref offset) || offset + 10 > message.Length)
            {
                break;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(offset, 2));
            var @class = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(offset + 2, 2));
            var rdLength = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > message.Length)
            {
                break;
            }

            if (type == TypeA && @class == ClassIn && rdLength == 4)
            {
                results.Add(new IPAddress(message.Slice(offset, 4)));
            }

            offset += rdLength;
        }

        return results;
    }

    /// <summary>
    /// Inspects the Additional section of a DNS message and parses the RFC 7871 ECS option if present.
    /// </summary>
    public static bool TryParseEcsOption(
        ReadOnlySpan<byte> message,
        out IPAddress? clientSubnet,
        out byte sourcePrefixLength,
        out byte scopePrefixLength)
    {
        clientSubnet = null;
        sourcePrefixLength = 0;
        scopePrefixLength = 0;

        if (message.Length < 12)
        {
            return false;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(message[4..6]);
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(message[6..8]);
        var nsCount = BinaryPrimitives.ReadUInt16BigEndian(message[8..10]);
        var arCount = BinaryPrimitives.ReadUInt16BigEndian(message[10..12]);

        var offset = 12;

        for (var i = 0; i < qdCount; i++)
        {
            if (!TrySkipName(message, ref offset) || offset + 4 > message.Length)
            {
                return false;
            }

            offset += 4;
        }

        var skipRrCount = anCount + nsCount;
        for (var i = 0; i < skipRrCount; i++)
        {
            if (!TrySkipResourceRecord(message, ref offset))
            {
                return false;
            }
        }

        for (var i = 0; i < arCount; i++)
        {
            if (!TrySkipName(message, ref offset) || offset + 10 > message.Length)
            {
                return false;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(offset, 2));
            var rdLength = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > message.Length)
            {
                return false;
            }

            if (type == TypeOpt)
            {
                var optEnd = offset + rdLength;
                var optPos = offset;

                while (optPos + 4 <= optEnd)
                {
                    var optCode = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(optPos, 2));
                    var optLen = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(optPos + 2, 2));
                    optPos += 4;

                    if (optPos + optLen > optEnd)
                    {
                        return false;
                    }

                    if (optCode == EdnsOptionClientSubnet && optLen >= 4)
                    {
                        var family = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(optPos, 2));
                        if (family == AddressFamilyIpv4)
                        {
                            sourcePrefixLength = message[optPos + 2];
                            scopePrefixLength = message[optPos + 3];
                            var addrBytesLen = Math.Min(4, optLen - 4);
                            Span<byte> ipBytes = stackalloc byte[4];
                            message.Slice(optPos + 4, addrBytesLen).CopyTo(ipBytes);
                            clientSubnet = new IPAddress(ipBytes);
                            return true;
                        }
                    }

                    optPos += optLen;
                }
            }

            offset += rdLength;
        }

        return false;
    }

    private static void WriteDomainName(MemoryStream ms, string domain)
    {
        var trimmed = domain.Trim().TrimEnd('.');
        var labels = trimmed.Split('.', StringSplitOptions.RemoveEmptyEntries);
        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length is 0 or > 63)
            {
                throw new ArgumentException($"Invalid DNS label '{label}' in domain '{domain}'.", nameof(domain));
            }

            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }

        ms.WriteByte(0x00);
    }

    private static bool TrySkipResourceRecord(ReadOnlySpan<byte> message, ref int offset)
    {
        if (!TrySkipName(message, ref offset) || offset + 10 > message.Length)
        {
            return false;
        }

        var rdLength = BinaryPrimitives.ReadUInt16BigEndian(message.Slice(offset + 8, 2));
        offset += 10;
        if (offset + rdLength > message.Length)
        {
            return false;
        }

        offset += rdLength;
        return true;
    }

    private static bool TrySkipName(ReadOnlySpan<byte> message, ref int offset)
    {
        var guard = 0;
        while (offset < message.Length)
        {
            if (++guard > 128)
            {
                return false;
            }

            var len = message[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                // Compression pointer (2 bytes) terminates the name in-place
                if (offset + 2 > message.Length)
                {
                    return false;
                }

                offset += 2;
                return true;
            }

            if ((len & 0xC0) != 0)
            {
                return false;
            }

            offset += 1 + len;
        }

        return false;
    }
}
