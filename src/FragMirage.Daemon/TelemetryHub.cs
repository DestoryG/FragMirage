using System.Collections.Concurrent;
using System.Threading.Channels;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;

namespace FragMirage.Daemon;

/// <summary>
/// Coalesces high-rate telemetry events into <= 20fps (50ms window) batches and fans them out
/// to connected SSE subscribers without blocking packet-processing hot paths.
/// </summary>
public sealed class TelemetryHub : ITelemetrySink, IAsyncDisposable
{
    private const int MaxEventsPerBatch = 128;
    private static readonly TimeSpan CoalesceWindow = TimeSpan.FromMilliseconds(50);

    private readonly Channel<TelemetryEventDto> _ingest = Channel.CreateBounded<TelemetryEventDto>(
        new BoundedChannelOptions(2048)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

    private readonly ConcurrentDictionary<Guid, Channel<TelemetryBatchDto>> _subscribers = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _pumpTask;

    public TelemetryHub()
    {
        _pumpTask = Task.Run(() => CoalesceLoopAsync(_cts.Token));
    }

    public void Publish(TelemetryEventDto telemetryEvent)
    {
        _ingest.Writer.TryWrite(telemetryEvent);
    }

    public (Guid SubscriptionId, ChannelReader<TelemetryBatchDto> Reader) Subscribe()
    {
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<TelemetryBatchDto>(new BoundedChannelOptions(32)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = true
        });

        _subscribers[id] = channel;
        return (id, channel.Reader);
    }

    public void Unsubscribe(Guid subscriptionId)
    {
        if (_subscribers.TryRemove(subscriptionId, out var channel))
        {
            channel.Writer.TryComplete();
        }
    }

    private async Task CoalesceLoopAsync(CancellationToken ct)
    {
        var buffer = new List<TelemetryEventDto>(MaxEventsPerBatch);
        using var timer = new PeriodicTimer(CoalesceWindow);

        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                buffer.Clear();
                while (buffer.Count < MaxEventsPerBatch && _ingest.Reader.TryRead(out var item))
                {
                    buffer.Add(item);
                }

                if (buffer.Count == 0 || _subscribers.IsEmpty)
                {
                    continue;
                }

                var batch = new TelemetryBatchDto
                {
                    EmittedAt = DateTimeOffset.UtcNow,
                    Events = buffer.ToArray()
                };

                foreach (var sub in _subscribers.Values)
                {
                    sub.Writer.TryWrite(batch);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Graceful shutdown
        }
    }

    private int _disposed;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _cts.CancelAsync().ConfigureAwait(false);
        _ingest.Writer.TryComplete();

        try
        {
            await _pumpTask.ConfigureAwait(false);
        }
        catch
        {
            // Expected
        }

        foreach (var sub in _subscribers.Values)
        {
            sub.Writer.TryComplete();
        }

        _subscribers.Clear();
        _cts.Dispose();
    }
}
