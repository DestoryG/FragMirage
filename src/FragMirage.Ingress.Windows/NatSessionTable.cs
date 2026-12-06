using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Rules;

namespace FragMirage.Ingress.Windows;

public sealed class NatSession
{
    public required uint ClientIp { get; init; }
    public required ushort ClientPort { get; init; }
    public required uint OriginalFakeIp { get; init; }
    public required ushort OriginalDstPort { get; init; }
    public required uint TargetIp { get; init; }
    public required ushort TargetPort { get; init; }
    public required string Domain { get; init; }
    public required string RuleId { get; init; }
    public required ConnectionEngine Engine { get; init; }
    public uint OriginalIfIdx { get; init; }
    public uint OriginalSubIfIdx { get; init; }
    public bool IsLoopbackRedirect { get; init; }

    public byte? ObservedInboundTtl;
    public volatile bool ClientHelloProcessed;
    public uint ClientHelloSeq;
    public long LastActivityTicks;
}

/// <summary>
/// Tracks stateful bidirectional NAT sessions for FakeIP connections, provides inbound SYN-ACK TTL
/// correlation for L4 AutoTtl, and implements <see cref="INatSessionLookup"/> so Mirage (Kestrel/YARP)
/// can look up the original (Domain, RuleId) by client source port or original FakeIP.
/// </summary>
public sealed class NatSessionTable : INatSessionLookup
{
    private readonly ConcurrentDictionary<ushort, NatSession> _byClientPort = new();

    public int Count => _byClientPort.Count;

    public NatSession GetOrCreate(
        uint clientIp,
        ushort clientPort,
        uint originalFakeIp,
        ushort originalDstPort,
        uint targetIp,
        ushort targetPort,
        string domain,
        string ruleId,
        ConnectionEngine engine,
        uint originalIfIdx = 0,
        uint originalSubIfIdx = 0,
        bool isLoopbackRedirect = false)
    {
        var now = Environment.TickCount64;
        if (_byClientPort.TryGetValue(clientPort, out var existing) &&
            existing.OriginalFakeIp == originalFakeIp &&
            existing.OriginalDstPort == originalDstPort &&
            existing.TargetIp == targetIp &&
            existing.TargetPort == targetPort)
        {
            Volatile.Write(ref existing.LastActivityTicks, now);
            return existing;
        }

        var session = new NatSession
        {
            ClientIp = clientIp,
            ClientPort = clientPort,
            OriginalFakeIp = originalFakeIp,
            OriginalDstPort = originalDstPort,
            TargetIp = targetIp,
            TargetPort = targetPort,
            Domain = domain,
            RuleId = ruleId,
            Engine = engine,
            OriginalIfIdx = originalIfIdx,
            OriginalSubIfIdx = originalSubIfIdx,
            IsLoopbackRedirect = isLoopbackRedirect,
            LastActivityTicks = now
        };

        _byClientPort[clientPort] = session;
        return session;
    }

    public bool TryGetByClientPort(ushort clientPort, [NotNullWhen(true)] out NatSession? session)
    {
        if (_byClientPort.TryGetValue(clientPort, out session))
        {
            Volatile.Write(ref session.LastActivityTicks, Environment.TickCount64);
            return true;
        }

        return false;
    }

    public bool TryGetInboundMatch(
        uint serverIp,
        ushort serverPort,
        ushort clientPort,
        [NotNullWhen(true)] out NatSession? session)
    {
        if (_byClientPort.TryGetValue(clientPort, out session) &&
            session.TargetIp == serverIp &&
            session.TargetPort == serverPort)
        {
            Volatile.Write(ref session.LastActivityTicks, Environment.TickCount64);
            return true;
        }

        session = null;
        return false;
    }

    public void RecordInboundSynAckTtl(uint serverIp, ushort serverPort, ushort clientPort, byte inboundTtl)
    {
        if (TryGetInboundMatch(serverIp, serverPort, clientPort, out var session))
        {
            session.ObservedInboundTtl = inboundTtl;
        }
    }

    public bool TryLookupByClientPort(ushort clientSourcePort, out NatSessionMetadata metadata)
    {
        if (TryGetByClientPort(clientSourcePort, out var session))
        {
            metadata = new NatSessionMetadata(session.Domain, session.RuleId);
            return true;
        }

        metadata = default;
        return false;
    }

    public bool TryLookupByOriginalDestination(IPAddress originalDestIp, out NatSessionMetadata metadata)
    {
        if (originalDestIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var hostOrderIp = FakeIpTable.ToHostOrderUInt32(originalDestIp);
            foreach (var session in _byClientPort.Values)
            {
                if (session.OriginalFakeIp == hostOrderIp)
                {
                    metadata = new NatSessionMetadata(session.Domain, session.RuleId);
                    return true;
                }
            }
        }

        metadata = default;
        return false;
    }

    public bool TryResolveDomain(IPEndPoint remoteEndPoint, [NotNullWhen(true)] out string? domain)
    {
        if (remoteEndPoint is not null &&
            _byClientPort.TryGetValue((ushort)remoteEndPoint.Port, out var session) &&
            !string.IsNullOrWhiteSpace(session.Domain))
        {
            domain = session.Domain;
            return true;
        }

        domain = null;
        return false;
    }

    public void EvictExpired(TimeSpan maxIdle)
    {
        var cutoff = Environment.TickCount64 - (long)maxIdle.TotalMilliseconds;
        foreach (var kvp in _byClientPort)
        {
            if (Volatile.Read(ref kvp.Value.LastActivityTicks) < cutoff)
            {
                _byClientPort.TryRemove(kvp.Key, out _);
            }
        }
    }

    public void Clear() => _byClientPort.Clear();
}
