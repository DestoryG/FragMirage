using FragMirage.Contracts.Interfaces;

namespace FragMirage.Ingress;

/// <summary>
/// Lock-free O(1) registry of Daemon-originated local ports backed by a 65536-element
/// atomic expiration-timestamp array.
/// </summary>
public sealed class SelfPortRegistry : ISelfPortRegistry
{
    private const int PortSpaceSize = 65536;

    private readonly long[] _expirationTimestamps = new long[PortSpaceSize];
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _defaultTtl;

    public SelfPortRegistry(TimeProvider? timeProvider = null, TimeSpan? defaultTtl = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _defaultTtl = defaultTtl ?? TimeSpan.FromMinutes(2);
    }

    public void RegisterPort(ushort localPort, TimeSpan? ttl = null)
    {
        var effectiveTtl = ttl ?? _defaultTtl;
        if (effectiveTtl <= TimeSpan.Zero)
        {
            Volatile.Write(ref _expirationTimestamps[localPort], 0);
            return;
        }

        var now = _timeProvider.GetTimestamp();
        var deltaTicks = (long)(effectiveTtl.TotalSeconds * _timeProvider.TimestampFrequency);
        if (deltaTicks < 1)
        {
            deltaTicks = 1;
        }

        // Guard against zero sentinel value if a synthetic clock happens to wrap around 0
        var expiry = unchecked(now + deltaTicks);
        if (expiry == 0)
        {
            expiry = 1;
        }

        Volatile.Write(ref _expirationTimestamps[localPort], expiry);
    }

    public void UnregisterPort(ushort localPort)
    {
        Volatile.Write(ref _expirationTimestamps[localPort], 0);
    }

    public bool IsSelfPort(ushort localPort)
    {
        var expiry = Volatile.Read(ref _expirationTimestamps[localPort]);
        if (expiry == 0)
        {
            return false;
        }

        var now = _timeProvider.GetTimestamp();
        return now < expiry;
    }
}
