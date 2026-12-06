using System.Buffers;
using System.Net.Sockets;

namespace FragMirage.Engine.Frag;

/// <summary>
/// Stream wrapper that intercepts the initial TLS ClientHello write and fragments it using
/// <c>L1_MultiRecordChunk</c> (<see cref="TlsRecordSplitter.TrySplitMultiRecord"/>), enforcing
/// <c>Socket.NoDelay = true</c> and optional 1–3ms inter-record jitter pacing so each micro-record
/// is transmitted in its own TCP segment even in driverless user-space modes.
/// </summary>
public sealed class TlsFragmentingStream : Stream
{
    private readonly Stream _inner;
    private readonly bool _leaveInnerOpen;
    private readonly MultiRecordChunkOptions _options;
    private bool _firstWritePending = true;

    public TlsFragmentingStream(
        Stream inner,
        MultiRecordChunkOptions? options = null,
        bool leaveInnerOpen = false,
        Socket? underlyingSocket = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _options = options ?? MultiRecordChunkOptions.Default;
        _leaveInnerOpen = leaveInnerOpen;

        var sock = underlyingSocket ?? (inner as NetworkStream)?.Socket;
        if (sock is not null)
        {
            try
            {
                sock.NoDelay = true;
            }
            catch
            {
                // Ignore if socket is not TCP or already closed
            }
        }
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.ReadAsync(buffer, cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count)
    {
        WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_firstWritePending)
        {
            _firstWritePending = false;
            if (await TryWriteFragmentedAsync(_inner, buffer, _options, cancellationToken).ConfigureAwait(false))
            {
                return;
            }
        }

        await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Attempts to fragment <paramref name="firstPacket"/> with <c>L1_MultiRecordChunk</c> and write
    /// each 0x16 micro-record to <paramref name="destination"/> with TCP_NODELAY flushing and optional jitter pacing.
    /// Returns <c>true</c> if fragmented and written, or <c>false</c> if the payload was not a valid TLS ClientHello
    /// (in which case nothing is written to <paramref name="destination"/>).
    /// </summary>
    public static async ValueTask<bool> TryWriteFragmentedAsync(
        Stream destination,
        ReadOnlyMemory<byte> firstPacket,
        MultiRecordChunkOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var opts = options ?? MultiRecordChunkOptions.Default;
        var span = firstPacket.Span;
        if (span.Length < 43 || span[0] != 0x16 || span[1] != 0x03)
        {
            return false;
        }

        if (destination is NetworkStream ns)
        {
            try
            {
                ns.Socket.NoDelay = true;
            }
            catch
            {
                // Ignore if socket does not support NoDelay
            }
        }

        var maxBufSize = TlsRecordSplitter.EstimateMaxMultiRecordBufferSize(span.Length, opts);
        var maxRecs = TlsRecordSplitter.EstimateMaxRecordCount(span.Length, opts);

        var fragmentedBuf = ArrayPool<byte>.Shared.Rent(maxBufSize);
        var recLengths = ArrayPool<int>.Shared.Rent(maxRecs);

        try
        {
            if (!TlsRecordSplitter.TrySplitMultiRecord(
                    span,
                    fragmentedBuf.AsSpan(0, maxBufSize),
                    recLengths.AsSpan(0, maxRecs),
                    out _,
                    out var recordCount,
                    opts))
            {
                return false;
            }

            var rng = opts.RandomSeed.HasValue ? new Random(opts.RandomSeed.Value) : Random.Shared;
            var minDelay = Math.Max(0, opts.MinJitterDelayMs);
            var maxDelay = Math.Max(minDelay, opts.MaxJitterDelayMs);

            var offset = 0;
            for (var i = 0; i < recordCount; i++)
            {
                var len = recLengths[i];
                await destination.WriteAsync(fragmentedBuf.AsMemory(offset, len), cancellationToken).ConfigureAwait(false);
                await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
                offset += len;

                if (opts.EnableJitterPacing && maxDelay > 0 && i + 1 < recordCount)
                {
                    var delayMs = minDelay == maxDelay ? minDelay : rng.Next(minDelay, maxDelay + 1);
                    if (delayMs > 0)
                    {
                        await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
                    }
                }
            }

            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(fragmentedBuf);
            ArrayPool<int>.Shared.Return(recLengths);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_leaveInnerOpen)
        {
            _inner.Dispose();
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (!_leaveInnerOpen)
        {
            await _inner.DisposeAsync().ConfigureAwait(false);
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }
}
