namespace FragMirage.Contracts.Interfaces;

/// <summary>
/// Lock-free registry of local ephemeral ports opened by the Daemon itself so transparent
/// packet interceptors (WinDivert / nfqueue) immediately bypass self-originated traffic.
/// </summary>
public interface ISelfPortRegistry
{
    void RegisterPort(ushort localPort, TimeSpan? ttl = null);
    void UnregisterPort(ushort localPort);
    bool IsSelfPort(ushort localPort);
}
