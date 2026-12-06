using System.Buffers;
using System.Buffers.Binary;
using FragMirage.Contracts.Interfaces;

namespace FragMirage.EdgeOpt;

/// <summary>
/// Stream wrapper used by <see cref="BootstrappedDohClient"/> to bypass stateless SNI DPI on
/// self-originated Daemon sockets (which bypass WinDivert via SelfPortRegistry).
/// On the first write, if the payload is a TLS Handshake ClientHello (0x16 0x03), splits it
/// into two valid TLS Handshake Records at the midpoint of the SNI extension (L1_TlsRecordSplit)
/// and flushes each record separately. All subsequent writes and reads pass through untouched.
/// </summary>
public sealed class TlsFragmentingStream : Stream
{
    private const int TlsRecordHeaderLength = 5;
    private const byte ContentTypeHandshake = 0x16;
    private const byte HandshakeTypeClientHello = 0x01;
    private const ushort ExtensionServerName = 0x0000;
    private const byte NameTypeHostName = 0x00;

    private readonly Stream _inner;
    private readonly IFragEngine? _fragEngine;
    private readonly bool _enableFragmentation;
    private readonly bool _leaveOpen;
    private bool _firstWriteHandled;

    public TlsFragmentingStream(
        Stream inner,
        IFragEngine? fragEngine = null,
        bool enableFragmentation = true,
        bool leaveOpen = false)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _fragEngine = fragEngine;
        _enableFragmentation = enableFragmentation;
        _leaveOpen = leaveOpen;
    }

    public bool DidFragmentClientHello { get; private set; }

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => _inner.CanSeek;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => _inner.Length;
    public override long Position
    {
        get => _inner.Position;
        set => _inner.Position = value;
    }

    public override void Flush() => _inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

    public override int Read(Span<byte> buffer) => _inner.Read(buffer);

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _inner.ReadAsync(buffer, offset, count, cancellationToken);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.ReadAsync(buffer, cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);

    public override void SetLength(long value) => _inner.SetLength(value);

    public override void Write(byte[] buffer, int offset, int count)
        => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (!_firstWriteHandled && _enableFragmentation && buffer.Length > 0)
        {
            _firstWriteHandled = true;
            if (TrySplitFirstClientHello(buffer, out var rented, out var totalLen, out var firstRecLen))
            {
                try
                {
                    DidFragmentClientHello = true;
                    _inner.Write(rented.AsSpan(0, firstRecLen));
                    _inner.Flush();
                    _inner.Write(rented.AsSpan(firstRecLen, totalLen - firstRecLen));
                    _inner.Flush();
                    return;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(rented);
                }
            }
        }

        _inner.Write(buffer);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!_firstWriteHandled && _enableFragmentation && buffer.Length > 0)
        {
            _firstWriteHandled = true;
            if (TrySplitFirstClientHello(buffer.Span, out var rented, out var totalLen, out var firstRecLen))
            {
                try
                {
                    DidFragmentClientHello = true;
                    await _inner.WriteAsync(rented.AsMemory(0, firstRecLen), cancellationToken).ConfigureAwait(false);
                    await _inner.FlushAsync(cancellationToken).ConfigureAwait(false);
                    await _inner.WriteAsync(rented.AsMemory(firstRecLen, totalLen - firstRecLen), cancellationToken).ConfigureAwait(false);
                    await _inner.FlushAsync(cancellationToken).ConfigureAwait(false);
                    return;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(rented);
                }
            }
        }

        await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
    }

    private bool TrySplitFirstClientHello(
        ReadOnlySpan<byte> input,
        out byte[] rentedBuffer,
        out int bytesWritten,
        out int firstRecordLength)
    {
        rentedBuffer = [];
        bytesWritten = 0;
        firstRecordLength = 0;

        if (input.Length < 43 || input[0] != ContentTypeHandshake || input[1] != 0x03)
        {
            return false;
        }

        var rented = ArrayPool<byte>.Shared.Rent(input.Length + TlsRecordHeaderLength);
        var dest = rented.AsSpan(0, input.Length + TlsRecordHeaderLength);

        var splitOk = _fragEngine is not null
            ? _fragEngine.TrySplitTlsRecordL1(input, dest, out bytesWritten, out firstRecordLength)
            : TrySplitTlsRecordL1BuiltIn(input, dest, out bytesWritten, out firstRecordLength);

        if (splitOk)
        {
            rentedBuffer = rented;
            return true;
        }

        ArrayPool<byte>.Shared.Return(rented);
        return false;
    }

    /// <summary>
    /// Built-in zero-allocation L1 TLS ClientHello SNI splitter used when no <see cref="IFragEngine"/> is supplied.
    /// </summary>
    internal static bool TrySplitTlsRecordL1BuiltIn(
        ReadOnlySpan<byte> input,
        Span<byte> destination,
        out int bytesWritten,
        out int firstRecordLength)
    {
        bytesWritten = 0;
        firstRecordLength = 0;

        if (!TryLocateSni(input, out var sniOffset, out var sniLength))
        {
            return false;
        }

        var origPayloadLen = BinaryPrimitives.ReadUInt16BigEndian(input.Slice(3, 2));
        if (TlsRecordHeaderLength + origPayloadLen > input.Length)
        {
            return false;
        }

        var splitOffset = sniOffset + Math.Max(1, sniLength / 2);
        var part1PayloadLen = splitOffset - TlsRecordHeaderLength;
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
        destination[0] = ContentTypeHandshake;
        destination[1] = verMajor;
        destination[2] = verMinor;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(3, 2), (ushort)part1PayloadLen);
        input.Slice(TlsRecordHeaderLength, part1PayloadLen).CopyTo(destination.Slice(TlsRecordHeaderLength));

        // Record 2
        var rec2Start = TlsRecordHeaderLength + part1PayloadLen;
        destination[rec2Start] = ContentTypeHandshake;
        destination[rec2Start + 1] = verMajor;
        destination[rec2Start + 2] = verMinor;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(rec2Start + 3, 2), (ushort)part2PayloadLen);
        input.Slice(TlsRecordHeaderLength + part1PayloadLen, part2PayloadLen)
            .CopyTo(destination.Slice(rec2Start + TlsRecordHeaderLength));

        if (trailingLen > 0)
        {
            input.Slice(trailingOffset, trailingLen)
                .CopyTo(destination.Slice(rec2Start + TlsRecordHeaderLength + part2PayloadLen));
        }

        firstRecordLength = rec2Start;
        bytesWritten = totalRequired;
        return true;
    }

    private static bool TryLocateSni(ReadOnlySpan<byte> payload, out int sniOffset, out int sniLength)
    {
        sniOffset = 0;
        sniLength = 0;

        if (payload.Length < 43 || payload[0] != ContentTypeHandshake || payload[1] != 0x03 || payload[2] > 0x04)
        {
            return false;
        }

        var recordLength = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(3, 2));
        var recordEnd = Math.Min(payload.Length, 5 + recordLength);

        var pos = 5;
        if (pos + 4 > recordEnd || payload[pos] != HandshakeTypeClientHello)
        {
            return false;
        }

        var handshakeLength = (payload[pos + 1] << 16) | (payload[pos + 2] << 8) | payload[pos + 3];
        pos += 4;
        var handshakeEnd = Math.Min(recordEnd, pos + handshakeLength);

        pos += 2 + 32; // Version + Random
        if (pos + 1 > handshakeEnd)
        {
            return false;
        }

        pos += 1 + payload[pos]; // Session ID
        if (pos + 2 > handshakeEnd)
        {
            return false;
        }

        pos += 2 + BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2)); // Cipher Suites
        if (pos + 1 > handshakeEnd)
        {
            return false;
        }

        pos += 1 + payload[pos]; // Compression Methods
        if (pos + 2 > handshakeEnd)
        {
            return false;
        }

        var extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
        pos += 2;
        var extEnd = Math.Min(handshakeEnd, pos + extTotalLen);

        while (pos + 4 <= extEnd)
        {
            var extType = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos, 2));
            var extLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(pos + 2, 2));
            pos += 4;
            if (pos + extLen > extEnd)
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

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_leaveOpen)
        {
            _inner.Dispose();
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (!_leaveOpen)
        {
            await _inner.DisposeAsync().ConfigureAwait(false);
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }
}
