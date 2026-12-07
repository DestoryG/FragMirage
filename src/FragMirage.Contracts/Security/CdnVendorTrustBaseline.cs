using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Security;

/// <summary>
/// Immutable compiled-in CDN trust baseline implementing Mirage Anti-MITM Gates 2, 3, and 4:
/// - Official BGP/ASN IPv4 supernet fences per <see cref="CdnVendor"/> (Gate 3).
/// - Official shared edge certificate SAN suffixes for <see cref="UpstreamCertPolicy.VendorSharedEdgeCert"/> (Gate 2).
/// - Trusted <c>Redirect302</c> host suffixes and <c>StaticRespond</c> content-type/size limits (Gate 4).
/// Never overridable by JSON or remote workshop payloads.
/// </summary>
public static class CdnVendorTrustBaseline
{
    public const int MaxCommunityStaticBodyBytes = 4096;

    private readonly record struct Ipv4Cidr(uint Network, uint Mask)
    {
        public bool Contains(uint ipHostOrder) => (ipHostOrder & Mask) == Network;

        public static Ipv4Cidr Parse(string cidr)
        {
            var slash = cidr.IndexOf('/');
            var ip = IPAddress.Parse(cidr.AsSpan(0, slash));
            var prefix = int.Parse(cidr.AsSpan(slash + 1));
            var ipVal = ToHostOrderUInt32(ip);
            var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
            return new Ipv4Cidr(ipVal & mask, mask);
        }
    }

    // Cloudflare AS13335 official IPv4 prefixes
    private static readonly Ipv4Cidr[] CloudflareSupernets = ParseCidrs(
    [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"
    ]);

    // Fastly AS54113 official IPv4 prefixes
    private static readonly Ipv4Cidr[] FastlySupernets = ParseCidrs(
    [
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
        "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
        "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
        "167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
        "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16"
    ]);

    // Akamai AS20940 / AS16625 core IPv4 edge supernets
    private static readonly Ipv4Cidr[] AkamaiSupernets = ParseCidrs(
    [
        "2.16.0.0/13", "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14", "23.72.0.0/13",
        "23.192.0.0/11", "69.192.0.0/16", "96.6.0.0/15", "96.16.0.0/15",
        "104.64.0.0/10", "172.224.0.0/12", "173.222.0.0/15",
        "184.24.0.0/13", "184.50.0.0/15", "184.84.0.0/14"
    ]);

    // AWS CloudFront AS16509 core IPv4 edge supernets
    private static readonly Ipv4Cidr[] CloudFrontSupernets = ParseCidrs(
    [
        "13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
        "18.64.0.0/14", "18.154.0.0/15", "18.160.0.0/12", "18.238.0.0/15", "18.244.0.0/15",
        "52.84.0.0/15", "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16", "54.239.128.0/18",
        "64.252.64.0/18", "65.8.0.0/15", "70.132.0.0/18", "99.84.0.0/15", "99.86.0.0/16",
        "108.138.0.0/15", "108.156.0.0/14", "130.176.0.0/16", "143.204.0.0/16",
        "144.220.0.0/16", "204.246.164.0/22", "205.251.192.0/18", "216.137.32.0/19"
    ]);

    private static readonly string[] AkamaiSharedCertPatterns =
    [
        "*.akamaihd.net", "*.akamaized.net", "*.akamai.net", "*.edgesuite.net", "a248.e.akamai.net"
    ];

    private static readonly string[] FastlySharedCertPatterns =
    [
        "*.ssl.fastly.net", "*.fastly.net", "default.ssl.fastly.net"
    ];

    private static readonly string[] CloudFrontSharedCertPatterns =
    [
        "*.cloudfront.net"
    ];

    private static readonly string[] TrustedRedirectSuffixes =
    [
        ".alikunlun.com",
        ".akamaihd.net",
        ".steamserver.net",
        ".steamstatic.com",
        ".cdn.ubi.com",
        ".xboxlive.com",
        ".epicgames.com"
    ];

    private static readonly string[] AkamaiSharedCertSuffixes =
    [
        ".akamaihd.net", ".akamaized.net", ".akamai.net", ".edgesuite.net"
    ];

    private static readonly string[] FastlySharedCertSuffixes =
    [
        ".ssl.fastly.net", ".fastly.net"
    ];

    private static readonly string[] CloudFrontSharedCertSuffixes =
    [
        ".cloudfront.net"
    ];

    /// <summary>
    /// Gate 2: Returns official compiled-in shared edge certificate SAN patterns for a vendor.
    /// Cloudflare intentionally returns empty because it requires <see cref="UpstreamCertPolicy.StrictTargetDomain"/>.
    /// </summary>
    public static IReadOnlyList<string> GetVendorSharedCertPatterns(CdnVendor vendor) => vendor switch
    {
        CdnVendor.Akamai => AkamaiSharedCertPatterns,
        CdnVendor.Fastly => FastlySharedCertPatterns,
        CdnVendor.CloudFront => CloudFrontSharedCertPatterns,
        _ => []
    };

    /// <summary>
    /// Gate 2: Checks whether a certificate SAN DNS name (including multi-level wildcard SANs such as
    /// <c>*.a.ssl.fastly.net</c>, <c>*.global.ssl.fastly.net</c>, or <c>default.ssl.fastly.net</c>)
    /// belongs to the official compiled-in shared edge certificate suffixes of <paramref name="vendor"/>.
    /// </summary>
    public static bool IsVendorSharedCertNameAllowed(CdnVendor vendor, string? certDnsName)
    {
        if (string.IsNullOrWhiteSpace(certDnsName))
        {
            return false;
        }

        var suffixes = vendor switch
        {
            CdnVendor.Akamai => AkamaiSharedCertSuffixes,
            CdnVendor.Fastly => FastlySharedCertSuffixes,
            CdnVendor.CloudFront => CloudFrontSharedCertSuffixes,
            _ => []
        };

        if (suffixes.Length == 0)
        {
            return false;
        }

        var normalized = certDnsName.Trim().TrimEnd('.').ToLowerInvariant();
        if (normalized.StartsWith("*.", StringComparison.Ordinal))
        {
            normalized = normalized[2..];
        }

        if (normalized.Length == 0 || normalized.Contains('*'))
        {
            return false;
        }

        foreach (var suffix in suffixes)
        {
            // Accept both "*.ssl.fastly.net" (normalized == "ssl.fastly.net" == suffix[1..])
            // and multi-level subdomains like "*.a.ssl.fastly.net" / "default.ssl.fastly.net" (EndsWith(".ssl.fastly.net"))
            if (string.Equals(normalized, suffix[1..], StringComparison.Ordinal) ||
                (normalized.EndsWith(suffix, StringComparison.Ordinal) && normalized.Length > suffix.Length))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Gate 3: Verifies whether <paramref name="ip"/> falls within the compiled-in ASN supernet fence
    /// for <paramref name="vendor"/>. Returns <c>true</c> if <paramref name="vendor"/> is <see cref="CdnVendor.None"/>.
    /// </summary>
    public static bool IsIpAllowedForVendor(CdnVendor vendor, IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);
        if (vendor == CdnVendor.None)
        {
            return true;
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var supernets = GetSupernets(vendor);
        if (supernets.Length == 0)
        {
            return false;
        }

        var hostOrder = ToHostOrderUInt32(ip);
        foreach (var net in supernets)
        {
            if (net.Contains(hostOrder))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Gate 3: Verifies that the entire IPv4 CIDR range falls inside a single compiled-in vendor supernet.
    /// </summary>
    public static bool IsCidrAllowedForVendor(CdnVendor vendor, string cidr)
    {
        if (vendor == CdnVendor.None)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var slash = cidr.IndexOf('/');
        if (slash <= 0 || slash >= cidr.Length - 1)
        {
            return false;
        }

        if (!IPAddress.TryParse(cidr.AsSpan(0, slash), out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(cidr.AsSpan(slash + 1), out var prefix) ||
            prefix < 0 || prefix > 32)
        {
            return false;
        }

        var supernets = GetSupernets(vendor);
        if (supernets.Length == 0)
        {
            return false;
        }

        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        var start = ToHostOrderUInt32(ip) & mask;
        var end = start | ~mask;

        foreach (var net in supernets)
        {
            if (net.Contains(start) && net.Contains(end))
            {
                return true;
            }
        }

        return false;
    }

    public static IReadOnlyList<string> FilterAllowedIps(
        CdnVendor vendor,
        IEnumerable<string>? rawIps,
        Action<string>? onViolation = null)
    {
        var result = new List<string>();
        if (rawIps is null)
        {
            return result;
        }

        foreach (var raw in rawIps)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (!IPAddress.TryParse(trimmed, out var ip))
            {
                continue;
            }

            if (IsIpAllowedForVendor(vendor, ip))
            {
                result.Add(ip.ToString());
            }
            else
            {
                onViolation?.Invoke($"[Security][Gate3] Dropped out-of-fence IP '{ip}' for vendor {vendor}.");
            }
        }

        return result;
    }

    public static IReadOnlyList<string> FilterAllowedCidrs(
        CdnVendor vendor,
        IEnumerable<string>? rawCidrs,
        Action<string>? onViolation = null)
    {
        var result = new List<string>();
        if (rawCidrs is null)
        {
            return result;
        }

        foreach (var raw in rawCidrs)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (IsCidrAllowedForVendor(vendor, trimmed))
            {
                result.Add(trimmed);
            }
            else
            {
                onViolation?.Invoke($"[Security][Gate3] Dropped out-of-fence CIDR '{trimmed}' for vendor {vendor}.");
            }
        }

        return result;
    }

    /// <summary>
    /// Gate 4: Checks whether a <c>Mirage</c> <c>Redirect302</c> target host matches the compiled-in trusted CDN suffixes.
    /// </summary>
    public static bool IsTrustedRedirectHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var suffix in TrustedRedirectSuffixes)
        {
            if (normalized.EndsWith(suffix, StringComparison.Ordinal) &&
                normalized.Length > suffix.Length)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Gate 4: Validates <c>Mirage</c> <c>StaticRespond</c> content-type and body length constraints
    /// (only <c>application/json</c> or <c>text/plain</c>, max 4 KB; blocks <c>text/html</c> and <c>application/javascript</c>).
    /// </summary>
    public static bool IsAllowedStaticRespond(MirageOptions options, out string? violationReason)
    {
        ArgumentNullException.ThrowIfNull(options);
        violationReason = null;

        if (!string.IsNullOrEmpty(options.StaticBody) &&
            Encoding.UTF8.GetByteCount(options.StaticBody) > MaxCommunityStaticBodyBytes)
        {
            violationReason = $"StaticRespond body exceeds {MaxCommunityStaticBodyBytes} bytes.";
            return false;
        }

        string? contentType = null;
        if (options.StaticHeaders is not null)
        {
            foreach (var (key, val) in options.StaticHeaders)
            {
                if (string.Equals(key, "Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    contentType = val;
                    break;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(contentType))
        {
            var mediaType = contentType.Split(';')[0].Trim();
            if (!string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(mediaType, "text/plain", StringComparison.OrdinalIgnoreCase))
            {
                violationReason = $"StaticRespond Content-Type '{mediaType}' is forbidden (only application/json or text/plain allowed).";
                return false;
            }
        }

        return true;
    }

    private static Ipv4Cidr[] GetSupernets(CdnVendor vendor) => vendor switch
    {
        CdnVendor.Cloudflare => CloudflareSupernets,
        CdnVendor.Fastly => FastlySupernets,
        CdnVendor.Akamai => AkamaiSupernets,
        CdnVendor.CloudFront => CloudFrontSupernets,
        _ => []
    };

    private static Ipv4Cidr[] ParseCidrs(string[] cidrs)
    {
        var parsed = new Ipv4Cidr[cidrs.Length];
        for (var i = 0; i < cidrs.Length; i++)
        {
            parsed[i] = Ipv4Cidr.Parse(cidrs[i]);
        }

        return parsed;
    }

    private static uint ToHostOrderUInt32(IPAddress ip)
    {
        Span<byte> bytes = stackalloc byte[4];
        ip.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }
}
