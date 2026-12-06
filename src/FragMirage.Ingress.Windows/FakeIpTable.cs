using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using FragMirage.Contracts.Rules;

namespace FragMirage.Ingress.Windows;

public sealed record FakeIpMapping(
    uint FakeIpHostOrder,
    string Domain,
    string RuleId,
    ConnectionEngine Engine,
    string PoolKey,
    DateTimeOffset AllocatedAt);

/// <summary>
/// Manages circular allocation and bidirectional lookup for the RFC 2544 Scoped FakeIP range
/// 198.18.0.0/15 (198.18.0.2 – 198.19.255.254).
/// </summary>
public sealed class FakeIpTable
{
    public const uint BaseNetwork = 0xC6120000u; // 198.18.0.0
    public const uint NetworkMask = 0xFFFE0000u; // /15
    private const uint FirstUsableOffset = 2u;
    private const uint PoolSize = 131_068u;      // 198.18.0.2 .. 198.19.255.253

    private readonly ConcurrentDictionary<string, FakeIpMapping> _byDomain = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<uint, FakeIpMapping> _byIp = new();
    private readonly object _allocLock = new();
    private uint _cursor;

    public int Count => _byIp.Count;

    public static bool IsFakeIp(uint ipv4HostOrder)
        => (ipv4HostOrder & NetworkMask) == BaseNetwork;

    public static bool IsFakeIp(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        return IsFakeIp(BinaryPrimitives.ReadUInt32BigEndian(bytes));
    }

    public static IPAddress ToIPAddress(uint ipv4HostOrder)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, ipv4HostOrder);
        return new IPAddress(bytes);
    }

    public static uint ToHostOrderUInt32(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public FakeIpMapping AllocateOrGet(string domain, RuleDocument rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var normalized = domain.Trim().TrimEnd('.').ToLowerInvariant();

        if (_byDomain.TryGetValue(normalized, out var existing))
        {
            if (string.Equals(existing.RuleId, rule.Id, StringComparison.OrdinalIgnoreCase) &&
                existing.Engine == rule.Connection.Engine &&
                string.Equals(existing.PoolKey, rule.IpOptimization.PoolKey, StringComparison.OrdinalIgnoreCase))
            {
                return existing;
            }

            // Rule metadata changed for this domain -> update mapping in place keeping same FakeIP
            var updated = existing with
            {
                RuleId = rule.Id,
                Engine = rule.Connection.Engine,
                PoolKey = rule.IpOptimization.PoolKey,
                AllocatedAt = DateTimeOffset.UtcNow
            };
            _byDomain[normalized] = updated;
            _byIp[updated.FakeIpHostOrder] = updated;
            return updated;
        }

        lock (_allocLock)
        {
            if (_byDomain.TryGetValue(normalized, out existing))
            {
                return existing;
            }

            var ip = BaseNetwork + FirstUsableOffset + (_cursor % PoolSize);
            _cursor = (_cursor + 1) % PoolSize;

            // If ring wrapped around and slot was occupied by an older domain, evict the stale reverse entry
            if (_byIp.TryGetValue(ip, out var evicted))
            {
                _byDomain.TryRemove(evicted.Domain, out _);
            }

            var mapping = new FakeIpMapping(
                ip,
                normalized,
                rule.Id,
                rule.Connection.Engine,
                rule.IpOptimization.PoolKey,
                DateTimeOffset.UtcNow);

            _byIp[ip] = mapping;
            _byDomain[normalized] = mapping;
            return mapping;
        }
    }

    public bool TryLookupByIp(uint ipv4HostOrder, [NotNullWhen(true)] out FakeIpMapping? mapping)
        => _byIp.TryGetValue(ipv4HostOrder, out mapping);

    public bool TryLookupByDomain(string domain, [NotNullWhen(true)] out FakeIpMapping? mapping)
    {
        var normalized = domain.Trim().TrimEnd('.').ToLowerInvariant();
        return _byDomain.TryGetValue(normalized, out mapping);
    }

    public void Clear()
    {
        lock (_allocLock)
        {
            _byDomain.Clear();
            _byIp.Clear();
            _cursor = 0;
        }
    }
}
