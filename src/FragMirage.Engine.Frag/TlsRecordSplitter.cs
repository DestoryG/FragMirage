using System.Buffers.Binary;

namespace FragMirage.Engine.Frag;

/// <summary>
/// Configuration for <c>L1_MultiRecordChunk</c> stream-layer micro-record fragmentation.
/// Splits the SNI-bearing region of a TLS ClientHello into tiny randomized 0x16 records
/// (default 4–12 bytes) and non-sensitive regions into 32–64 byte records, with optional
/// inter-record jitter pacing.
/// </summary>
public readonly record struct MultiRecordChunkOptions(
    int SniMinChunkSize = 4,
    int SniMaxChunkSize = 12,
    int NonSensitiveMinChunkSize = 32,
    int NonSensitiveMaxChunkSize = 64,
    int MinJitterDelayMs = 1,
    int MaxJitterDelayMs = 3,
    bool EnableJitterPacing = true,
    int? RandomSeed = null)
{
    public static MultiRecordChunkOptions Default => new(4, 12, 32, 64, 1, 3, true, null);
}

/// <summary>
/// Implements L1_TlsRecordSplit and L1_MultiRecordChunk: splits a single TLS Handshake Record (0x16)
/// into two or many valid TLS Handshake Records without corrupting the handshake byte stream.
/// Usable in both stream-layer proxies (LocalProxy / SniPeekConnectionMiddleware / Mirage upstream)
/// and packet interceptors (WinDivert).
/// </summary>
public static class TlsRecordSplitter
{
    public const int TlsRecordHeaderLength = 5;

    /// <summary>
    /// Splits the first TLS Handshake Record in <paramref name="input"/> into two valid TLS records
    /// written into <paramref name="destination"/>. Requires <c>destination.Length >= input.Length + 5</c>.
    /// </summary>
    public static bool TrySplit(
        ReadOnlySpan<byte> input,
        Span<byte> destination,
        out int bytesWritten,
        out int firstRecordLength)
    {
        bytesWritten = 0;
        firstRecordLength = 0;

        if (!TlsClientHelloParser.TryParse(input, out var sniOffset, out var sniLength))
        {
            return false;
        }

        var splitIndex = sniOffset + Math.Max(1, sniLength / 2);
        return TrySplitAtOffset(input, splitIndex, destination, out bytesWritten, out firstRecordLength);
    }

    /// <summary>
    /// Splits the first TLS Handshake Record in <paramref name="input"/> into multiple valid 0x16
    /// TLS records (<c>L1_MultiRecordChunk</c>). The SNI region is fragmented into tiny randomized chunks
    /// (default 4–12 bytes) while leading/trailing non-sensitive handshake bytes use 32–64 byte chunks.
    /// Trailing bytes after the first TLS record (if any) are copied verbatim as the final slice.
    /// </summary>
    public static bool TrySplitMultiRecord(
        ReadOnlySpan<byte> input,
        Span<byte> destination,
        Span<int> recordLengths,
        out int bytesWritten,
        out int recordCount,
        MultiRecordChunkOptions? options = null)
    {
        bytesWritten = 0;
        recordCount = 0;

        if (input.Length < TlsRecordHeaderLength + 2 || input[0] != 0x16 || input[1] != 0x03)
        {
            return false;
        }

        var origPayloadLen = BinaryPrimitives.ReadUInt16BigEndian(input.Slice(3, 2));
        if (origPayloadLen < 2 || TlsRecordHeaderLength + origPayloadLen > input.Length)
        {
            return false;
        }

        if (!TlsClientHelloParser.TryParse(input, out var sniOffset, out var sniLength))
        {
            return false;
        }

        var opts = options ?? MultiRecordChunkOptions.Default;
        var sniMin = Math.Max(1, opts.SniMinChunkSize);
        var sniMax = Math.Max(sniMin, opts.SniMaxChunkSize);
        var nonSensMin = Math.Max(1, opts.NonSensitiveMinChunkSize);
        var nonSensMax = Math.Max(nonSensMin, opts.NonSensitiveMaxChunkSize);

        var rng = opts.RandomSeed.HasValue ? new Random(opts.RandomSeed.Value) : Random.Shared;

        var verMajor = input[1];
        var verMinor = input[2];
        var payload = input.Slice(TlsRecordHeaderLength, origPayloadLen);

        // Sensitive SNI window relative to the handshake payload (excluding 5-byte TLS record header)
        var sniStart = Math.Clamp(sniOffset - TlsRecordHeaderLength, 0, origPayloadLen);
        var sniEnd = Math.Clamp(sniStart + sniLength, sniStart, origPayloadLen);

        var cursor = 0;
        var writePos = 0;
        var count = 0;

        while (cursor < origPayloadLen)
        {
            int chunkLen;
            if (cursor < sniStart)
            {
                var remainingBeforeSni = sniStart - cursor;
                var target = rng.Next(nonSensMin, nonSensMax + 1);
                chunkLen = Math.Min(target, remainingBeforeSni);
            }
            else if (cursor < sniEnd)
            {
                var remainingSni = sniEnd - cursor;
                var target = rng.Next(sniMin, sniMax + 1);
                chunkLen = Math.Min(target, remainingSni);
            }
            else
            {
                var remainingAfterSni = origPayloadLen - cursor;
                var target = rng.Next(nonSensMin, nonSensMax + 1);
                chunkLen = Math.Min(target, remainingAfterSni);
            }

            var totalRecLen = TlsRecordHeaderLength + chunkLen;
            if (count >= recordLengths.Length || writePos + totalRecLen > destination.Length)
            {
                return false;
            }

            destination[writePos] = 0x16;
            destination[writePos + 1] = verMajor;
            destination[writePos + 2] = verMinor;
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(writePos + 3, 2), (ushort)chunkLen);
            payload.Slice(cursor, chunkLen).CopyTo(destination.Slice(writePos + TlsRecordHeaderLength));

            recordLengths[count++] = totalRecLen;
            writePos += totalRecLen;
            cursor += chunkLen;
        }

        // Preserve any trailing records after the first TLS record untouched
        var trailingOffset = TlsRecordHeaderLength + origPayloadLen;
        var trailingLen = input.Length - trailingOffset;
        if (trailingLen > 0)
        {
            if (count >= recordLengths.Length || writePos + trailingLen > destination.Length)
            {
                return false;
            }

            input.Slice(trailingOffset, trailingLen).CopyTo(destination.Slice(writePos));
            recordLengths[count++] = trailingLen;
            writePos += trailingLen;
        }

        bytesWritten = writePos;
        recordCount = count;
        return count > 1;
    }

    /// <summary>
    /// Computes a safe upper bound on destination buffer size required for <see cref="TrySplitMultiRecord"/>.
    /// </summary>
    public static int EstimateMaxMultiRecordBufferSize(int inputLength, MultiRecordChunkOptions? options = null)
    {
        var opts = options ?? MultiRecordChunkOptions.Default;
        var minChunk = Math.Max(1, Math.Min(opts.SniMinChunkSize, opts.NonSensitiveMinChunkSize));
        var maxRecords = (inputLength / minChunk) + 8;
        return inputLength + (maxRecords * TlsRecordHeaderLength);
    }

    /// <summary>
    /// Computes a safe upper bound on the number of records produced by <see cref="TrySplitMultiRecord"/>.
    /// </summary>
    public static int EstimateMaxRecordCount(int inputLength, MultiRecordChunkOptions? options = null)
    {
        var opts = options ?? MultiRecordChunkOptions.Default;
        var minChunk = Math.Max(1, Math.Min(opts.SniMinChunkSize, opts.NonSensitiveMinChunkSize));
        return (inputLength / minChunk) + 8;
    }

    /// <summary>
    /// Splits the first TLS Handshake Record in <paramref name="input"/> at <paramref name="splitOffsetInInput"/>
    /// (absolute byte offset within <paramref name="input"/>, strictly inside the first record's body).
    /// </summary>
    public static bool TrySplitAtOffset(
        ReadOnlySpan<byte> input,
        int splitOffsetInInput,
        Span<byte> destination,
        out int bytesWritten,
        out int firstRecordLength)
    {
        bytesWritten = 0;
        firstRecordLength = 0;

        if (input.Length < TlsRecordHeaderLength + 2 || input[0] != 0x16 || input[1] != 0x03)
        {
            return false;
        }

        var origPayloadLen = BinaryPrimitives.ReadUInt16BigEndian(input.Slice(3, 2));
        if (TlsRecordHeaderLength + origPayloadLen > input.Length)
        {
            return false;
        }

        var part1PayloadLen = splitOffsetInInput - TlsRecordHeaderLength;
        if (part1PayloadLen <= 0 || part1PayloadLen >= origPayloadLen)
        {
            return false;
        }

        var part2PayloadLen = origPayloadLen - part1PayloadLen;
        var trailingOffset = TlsRecordHeaderLength + origPayloadLen;
        var trailingLen = input.Length - trailingOffset;
        var totalRequired = input.Length + TlsRecordHeaderLength;

        if (destination.Length < totalRequired)
        {
            return false;
        }

        var verMajor = input[1];
        var verMinor = input[2];

        // Record 1
        destination[0] = 0x16;
        destination[1] = verMajor;
        destination[2] = verMinor;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(3, 2), (ushort)part1PayloadLen);
        input.Slice(TlsRecordHeaderLength, part1PayloadLen).CopyTo(destination.Slice(TlsRecordHeaderLength));

        // Record 2
        var rec2Start = TlsRecordHeaderLength + part1PayloadLen;
        destination[rec2Start] = 0x16;
        destination[rec2Start + 1] = verMajor;
        destination[rec2Start + 2] = verMinor;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(rec2Start + 3, 2), (ushort)part2PayloadLen);
        input.Slice(TlsRecordHeaderLength + part1PayloadLen, part2PayloadLen)
            .CopyTo(destination.Slice(rec2Start + TlsRecordHeaderLength));

        // Copy any trailing records untouched
        if (trailingLen > 0)
        {
            input.Slice(trailingOffset, trailingLen)
                .CopyTo(destination.Slice(rec2Start + TlsRecordHeaderLength + part2PayloadLen));
        }

        firstRecordLength = rec2Start;
        bytesWritten = totalRequired;
        return true;
    }
}
