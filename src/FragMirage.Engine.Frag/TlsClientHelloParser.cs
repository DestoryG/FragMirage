using System.Buffers.Binary;
using System.Text;

namespace FragMirage.Engine.Frag;

/// <summary>
/// Zero-allocation TLS 1.0–1.3 ClientHello parser that locates the Server Name Indication (SNI)
/// extension host_name byte offset and length directly within a TCP payload span.
/// </summary>
public static class TlsClientHelloParser
{
    private const byte ContentTypeHandshake = 0x16;
    private const byte HandshakeTypeClientHello = 0x01;
    private const ushort ExtensionServerName = 0x0000;
    private const byte NameTypeHostName = 0x00;

    /// <summary>
    /// Parses a TLS ClientHello payload without heap allocations.
    /// Returns true if a valid TLS ClientHello with a host_name SNI extension is found.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<byte> payload, out int sniOffset, out int sniLength)
    {
        sniOffset = 0;
        sniLength = 0;

        // Minimum TLS Record Header (5) + Handshake Header (4) + Version (2) + Random (32) = 43 bytes
        if (payload.Length < 43)
        {
            return false;
        }

        // TLS Record Header: ContentType = 0x16 (Handshake), LegacyVersion = 0x03 0x00..0x04
        if (payload[0] != ContentTypeHandshake || payload[1] != 0x03 || payload[2] > 0x04)
        {
            return false;
        }

        var recordLength = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(3, 2));
        var recordEnd = Math.Min(payload.Length, 5 + recordLength);

        var pos = 5;
        if (pos + 4 > recordEnd)
        {
            return false;
        }

        // Handshake Header: HandshakeType = 0x01 (ClientHello), 3-byte uint24 length
        if (payload[pos] != HandshakeTypeClientHello)
        {
            return false;
        }

        var handshakeLength = (payload[pos + 1] << 16) | (payload[pos + 2] << 8) | payload[pos + 3];
        pos += 4;

        var handshakeEnd = Math.Min(recordEnd, pos + handshakeLength);

        // ClientVersion (2 bytes) + Random (32 bytes)
        pos += 2 + 32;
        if (pos + 1 > handshakeEnd)
        {
            return false;
        }

        // Session ID (1-byte length prefix)
        var sessionIdLength = payload[pos];
        pos += 1 + sessionIdLength;
        if (pos + 2 > handshakeEnd)
        {
            return false;
        }

        // Cipher Suites (2-byte length prefix)
        var cipherSuitesLength = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
        pos += 2 + cipherSuitesLength;
        if (pos + 1 > handshakeEnd)
        {
            return false;
        }

        // Compression Methods (1-byte length prefix)
        var compressionMethodsLength = payload[pos];
        pos += 1 + compressionMethodsLength;
        if (pos + 2 > handshakeEnd)
        {
            return false;
        }

        // Extensions (2-byte total length prefix)
        var extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
        pos += 2;
        var extensionsEnd = Math.Min(handshakeEnd, pos + extensionsLength);

        while (pos + 4 <= extensionsEnd)
        {
            var extType = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
            var extLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extensionsEnd)
            {
                return false;
            }

            if (extType == ExtensionServerName)
            {
                if (extLen < 5)
                {
                    return false;
                }

                var listLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
                var listEnd = Math.Min(pos + extLen, pos + 2 + listLen);
                var namePos = pos + 2;

                while (namePos + 3 <= listEnd)
                {
                    var nameType = payload[namePos];
                    var nameLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(namePos + 1, 2));
                    namePos += 3;

                    if (namePos + nameLen > listEnd)
                    {
                        return false;
                    }

                    if (nameType == NameTypeHostName && nameLen > 0)
                    {
                        sniOffset = namePos;
                        sniLength = nameLen;
                        return true;
                    }

                    namePos += nameLen;
                }

                return false;
            }

            pos += extLen;
        }

        return false;
    }

    public static bool TryExtractSni(
        ReadOnlySpan<byte> payload,
        out string sni,
        out int sniOffset,
        out int sniLength)
    {
        if (TryParse(payload, out sniOffset, out sniLength))
        {
            sni = Encoding.ASCII.GetString(payload.Slice(sniOffset, sniLength));
            return true;
        }

        sni = string.Empty;
        return false;
    }
}
