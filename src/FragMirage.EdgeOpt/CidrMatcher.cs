using System.Net;
using System.Net.Sockets;

namespace FragMirage.EdgeOpt;

/// <summary>
/// Dual-stack (IPv4 + IPv6) CIDR matcher used to enforce excludeCidrs blacklists
/// (e.g., AWS CloudFront China nodes and degraded Fastly IPv6 prefixes) before endpoint probing.
/// </summary>
public sealed class CidrMatcher
{
    private readonly List<CidrPrefix> _v4Prefixes = [];
    private readonly List<CidrPrefix> _v6Prefixes = [];

    public static CidrMatcher Empty { get; } = new([]);

    public CidrMatcher(IEnumerable<string> cidrStrings)
    {
        foreach (var raw in cidrStrings)
        {
            if (TryParsePrefix(raw, out var prefix))
            {
                if (prefix.Family == AddressFamily.InterNetwork)
                {
                    _v4Prefixes.Add(prefix);
                }
                else
                {
                    _v6Prefixes.Add(prefix);
                }
            }
        }
    }

    public int Count => _v4Prefixes.Count + _v6Prefixes.Count;

    public bool IsMatch(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        var list = address.AddressFamily == AddressFamily.InterNetwork ? _v4Prefixes : _v6Prefixes;
        if (list.Count == 0)
        {
            return false;
        }

        Span<byte> addrBytes = stackalloc byte[16];
        if (!address.TryWriteBytes(addrBytes, out var len))
        {
            return false;
        }

        var slice = addrBytes[..len];
        foreach (var prefix in list)
        {
            if (prefix.Contains(slice))
            {
                return true;
            }
        }

        return false;
    }

    public IReadOnlyList<IPAddress> FilterExcluded(IEnumerable<IPAddress> candidates)
    {
        var result = new List<IPAddress>();
        var dedup = new HashSet<IPAddress>();

        foreach (var ip in candidates)
        {
            if (!IsMatch(ip) && dedup.Add(ip))
            {
                result.Add(ip);
            }
        }

        return result;
    }

    /// <summary>
    /// Classifies an IPv4 address into Fastly's Modulo-4 tenant slice (fastly_a..fastly_d).
    /// Returns null if the IP does not belong to Fastly's primary /16 / /17 / GitHub /22 blocks.
    /// </summary>
    public static string? ClassifyFastlySlice(IPAddress ipv4)
    {
        if (ipv4.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        Span<byte> b = stackalloc byte[4];
        ipv4.TryWriteBytes(b, out _);

        // GitHub Pages / Fastly D dedicated block: 185.199.108.0/22
        if (b[0] == 185 && b[1] == 199 && b[2] >= 108 && b[2] <= 111)
        {
            return "fastly_d";
        }

        var isFastlyPrimary =
            (b[0] == 151 && b[1] == 101) ||
            (b[0] == 146 && b[1] == 75) ||
            (b[0] == 199 && b[1] == 232) ||
            (b[0] == 167 && b[1] == 82 && b[2] < 128);

        if (!isFastlyPrimary)
        {
            return null;
        }

        return (b[2] % 4) switch
        {
            1 => "fastly_a",
            2 => "fastly_b",
            3 => "fastly_c",
            _ => "fastly_d"
        };
    }

    private static bool TryParsePrefix(ReadOnlySpan<char> text, out CidrPrefix prefix)
    {
        prefix = default;
        text = text.Trim();
        var slash = text.IndexOf('/');
        if (slash <= 0 || slash >= text.Length - 1)
        {
            return false;
        }

        if (!IPAddress.TryParse(text[..slash], out var ip))
        {
            return false;
        }

        var maxBits = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (!byte.TryParse(text[(slash + 1)..], out var prefixLen) || prefixLen > maxBits)
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        var fullBytes = prefixLen / 8;
        var remBits = prefixLen % 8;
        var remMask = remBits == 0 ? (byte)0 : (byte)(0xFF << (8 - remBits));

        if (remBits > 0)
        {
            bytes[fullBytes] &= remMask;
        }

        for (var i = fullBytes + (remBits > 0 ? 1 : 0); i < bytes.Length; i++)
        {
            bytes[i] = 0;
        }

        prefix = new CidrPrefix(ip.AddressFamily, bytes, fullBytes, remMask);
        return true;
    }

    private readonly struct CidrPrefix(AddressFamily family, byte[] networkBytes, int fullBytes, byte remMask)
    {
        public AddressFamily Family { get; } = family;

        public bool Contains(ReadOnlySpan<byte> addrBytes)
        {
            if (addrBytes.Length != networkBytes.Length)
            {
                return false;
            }

            for (var i = 0; i < fullBytes; i++)
            {
                if (addrBytes[i] != networkBytes[i])
                {
                    return false;
                }
            }

            if (remMask != 0)
            {
                if ((addrBytes[fullBytes] & remMask) != networkBytes[fullBytes])
                {
                    return false;
                }
            }

            return true;
        }
    }
}
