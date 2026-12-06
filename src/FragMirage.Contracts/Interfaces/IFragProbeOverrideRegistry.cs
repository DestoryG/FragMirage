using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Interfaces;

/// <summary>
/// Thread-safe registry allowing FragAutoTuner to attach a temporary L2–L4 FragOptions strategy
/// to a specific SelfPortRegistry-registered probe source port so WinDivertInterceptor applies
/// real packet-level fragmentation/disorder/decoy injection to that probe's TLS ClientHello
/// without risking loopback storms or NAT interference.
/// </summary>
public interface IFragProbeOverrideRegistry
{
    void Register(ushort localPort, FragOptions options);
    void Unregister(ushort localPort);
    bool TryGet(ushort localPort, [NotNullWhen(true)] out FragOptions? options);
}

public sealed class FragProbeOverrideRegistry : IFragProbeOverrideRegistry
{
    private readonly ConcurrentDictionary<ushort, FragOptions> _overrides = new();

    public void Register(ushort localPort, FragOptions options)
    {
        if (localPort != 0 && options is not null)
        {
            _overrides[localPort] = options;
        }
    }

    public void Unregister(ushort localPort)
    {
        if (localPort != 0)
        {
            _overrides.TryRemove(localPort, out _);
        }
    }

    public bool TryGet(ushort localPort, [NotNullWhen(true)] out FragOptions? options)
        => _overrides.TryGetValue(localPort, out options);
}
