using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace FragMirage.EdgeOpt;

public readonly record struct Ipv4Cidr(uint Network, byte PrefixLength)
{
    public uint Mask => PrefixLength == 0 ? 0u : uint.MaxValue << (32 - PrefixLength);

    public uint Broadcast => Network | ~Mask;

    public int Slash24BlockCount => PrefixLength >= 24 ? 1 : 1 << (24 - PrefixLength);

    public bool Contains(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        var ipUint = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        return (ipUint & Mask) == Network;
    }

    public IPAddress GetIpInSlash24(int blockIndex, byte hostOctet)
    {
        if ((uint)blockIndex >= (uint)Slash24BlockCount)
        {
            throw new ArgumentOutOfRangeException(nameof(blockIndex));
        }

        uint value;
        if (PrefixLength <= 24)
        {
            var clampedHost = hostOctet is 0 or 255 ? (byte)1 : hostOctet;
            value = (Network + ((uint)blockIndex << 8)) | clampedHost;
        }
        else
        {
            var hostCount = 1u << (32 - PrefixLength);
            if (hostCount <= 2)
            {
                value = Network + (uint)(hostOctet % hostCount);
            }
            else
            {
                var usable = hostCount - 2;
                value = Network + 1u + (uint)(hostOctet % usable);
            }
        }

        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes);
    }

    public static bool TryParse(ReadOnlySpan<char> text, out Ipv4Cidr cidr)
    {
        cidr = default;
        text = text.Trim();
        var slashIndex = text.IndexOf('/');
        if (slashIndex <= 0 || slashIndex >= text.Length - 1)
        {
            return false;
        }

        if (!IPAddress.TryParse(text[..slashIndex], out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        if (!byte.TryParse(text[(slashIndex + 1)..], out var prefix) || prefix > 32)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        ip.TryWriteBytes(bytes, out _);
        var ipUint = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        cidr = new Ipv4Cidr(ipUint & mask, prefix);
        return true;
    }
}

/// <summary>
/// Samples candidate Anycast IPv4 addresses uniformly at /24 stride from built-in or externally
/// overridden Cloudflare / Fastly CIDR lists.
/// </summary>
public sealed class AnycastCidrScanner
{
    public static readonly IReadOnlyList<string> DefaultCloudflareCidrs =
    [
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22"
    ];

    public static readonly IReadOnlyList<string> DefaultFastlyCidrs =
    [
        "23.235.32.0/20",
        "43.249.72.0/22",
        "103.244.50.0/24",
        "103.245.222.0/23",
        "103.245.224.0/24",
        "104.156.80.0/20",
        "140.248.64.0/18",
        "140.248.128.0/17",
        "146.75.0.0/17",
        "151.101.0.0/16",
        "157.52.64.0/18",
        "167.82.0.0/17",
        "167.82.128.0/20",
        "167.82.160.0/20",
        "167.82.224.0/20",
        "172.111.64.0/18",
        "185.31.16.0/22",
        "199.27.72.0/21",
        "199.232.0.0/16"
    ];

    private readonly Dictionary<string, IReadOnlyList<Ipv4Cidr>> _customCidrOverrides = new(StringComparer.OrdinalIgnoreCase);

    public void RegisterCustomCidrs(string poolKeyOrVendor, IEnumerable<string> cidrStrings)
    {
        var parsed = ParseCidrs(cidrStrings);
        if (parsed.Count > 0)
        {
            _customCidrOverrides[poolKeyOrVendor] = parsed;
        }
    }

    public IReadOnlyList<Ipv4Cidr> LoadCidrsFromFile(string filePath)
    {
        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException($"CIDR override file not found: '{filePath}'.", filePath);
        }

        var content = File.ReadAllText(filePath);
        if (filePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
        {
            using var doc = JsonDocument.Parse(content);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var list = new List<string>();
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        list.Add(s);
                    }
                }
            }

            return ParseCidrs(list);
        }

        var lines = content
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static line => !line.StartsWith('#'));
        return ParseCidrs(lines);
    }

    public IReadOnlyList<IPAddress> SampleForPool(string poolKey, int sampleCount = 256, Random? random = null)
    {
        var cidrs = ResolveCidrsForPool(poolKey);
        return Sample(cidrs, sampleCount, random);
    }

    public IReadOnlyList<Ipv4Cidr> ResolveCidrsForPool(string poolKey)
    {
        if (_customCidrOverrides.TryGetValue(poolKey, out var exactOverride))
        {
            return exactOverride;
        }

        if (poolKey.Contains("fastly", StringComparison.OrdinalIgnoreCase))
        {
            return _customCidrOverrides.TryGetValue("fastly", out var fastlyOverride)
                ? fastlyOverride
                : ParseCidrs(DefaultFastlyCidrs);
        }

        if (poolKey.Contains("cloudflare", StringComparison.OrdinalIgnoreCase))
        {
            return _customCidrOverrides.TryGetValue("cloudflare", out var cfOverride)
                ? cfOverride
                : ParseCidrs(DefaultCloudflareCidrs);
        }

        return ParseCidrs(DefaultCloudflareCidrs);
    }

    public static IReadOnlyList<Ipv4Cidr> ParseCidrs(IEnumerable<string> cidrStrings)
    {
        var result = new List<Ipv4Cidr>();
        foreach (var raw in cidrStrings)
        {
            if (Ipv4Cidr.TryParse(raw, out var cidr))
            {
                result.Add(cidr);
            }
        }

        return result;
    }

    /// <summary>
    /// Parses IPv4 CIDRs from either a JSON string array or a newline-delimited plaintext/.list file.
    /// </summary>
    public static IReadOnlyList<Ipv4Cidr> ParseCidrText(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return [];
        }

        var trimmed = content.AsSpan().TrimStart();
        if (!trimmed.IsEmpty && trimmed[0] == '[')
        {
            using var doc = JsonDocument.Parse(content);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var list = new List<string>();
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        list.Add(s);
                    }
                }
            }

            return ParseCidrs(list);
        }

        var lines = content
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static line => !line.StartsWith('#'));
        return ParseCidrs(lines);
    }

    /// <summary>
    /// Expands IPv4 CIDRs into /24 (or narrower) blocks whose 3rd octet satisfies <c>thirdOctet % 4 == mod4Remainder</c>.
    /// Used to slice full upstream Fastly CIDR lists cleanly into Fastly A/B/C/D tenant pools.
    /// </summary>
    public static IReadOnlyList<Ipv4Cidr> FilterByThirdOctetMod4(
        IEnumerable<Ipv4Cidr> cidrs,
        int mod4Remainder)
    {
        if (mod4Remainder is < 0 or > 3)
        {
            throw new ArgumentOutOfRangeException(nameof(mod4Remainder), "ThirdOctetMod4Filter must be 0, 1, 2, or 3.");
        }

        var result = new List<Ipv4Cidr>();
        foreach (var cidr in cidrs)
        {
            if (cidr.PrefixLength >= 24)
            {
                var thirdOctet = (int)((cidr.Network >> 8) & 0xFF);
                if ((thirdOctet & 3) == mod4Remainder)
                {
                    result.Add(cidr);
                }
            }
            else
            {
                var blockCount = cidr.Slash24BlockCount;
                for (var b = 0; b < blockCount; b++)
                {
                    var blockNetwork = cidr.Network + ((uint)b << 8);
                    var thirdOctet = (int)((blockNetwork >> 8) & 0xFF);
                    if ((thirdOctet & 3) == mod4Remainder)
                    {
                        result.Add(new Ipv4Cidr(blockNetwork, 24));
                    }
                }
            }
        }

        return result;
    }

    /// <summary>
    /// Fetches an upstream plaintext/JSON CIDR list over the supplied HttpClient and optionally slices it
    /// by <paramref name="thirdOctetMod4Filter"/>.
    /// </summary>
    public static async Task<IReadOnlyList<Ipv4Cidr>> FetchUpstreamCidrsAsync(
        string upstreamCidrListUrl,
        HttpClient httpClient,
        int? thirdOctetMod4Filter = null,
        CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(upstreamCidrListUrl, UriKind.Absolute, out var uri))
        {
            return [];
        }

        try
        {
            using var response = await httpClient.GetAsync(uri, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return [];
            }

            var content = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var parsed = ParseCidrText(content);
            if (thirdOctetMod4Filter is int mod4 and >= 0 and <= 3)
            {
                return FilterByThirdOctetMod4(parsed, mod4);
            }

            return parsed;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    /// <summary>
    /// Uniformly samples up to <paramref name="sampleCount"/> IPv4 addresses across all /24 blocks
    /// of the supplied CIDRs using reservoir sampling, optionally filtered by 3rd-octet modulo 4.
    /// </summary>
    public static IReadOnlyList<IPAddress> Sample(
        IReadOnlyList<Ipv4Cidr> cidrs,
        int sampleCount = 256,
        Random? random = null,
        int? thirdOctetMod4Filter = null)
    {
        if (cidrs.Count == 0 || sampleCount <= 0)
        {
            return [];
        }

        if (thirdOctetMod4Filter is int invalid && invalid is < 0 or > 3)
        {
            throw new ArgumentOutOfRangeException(nameof(thirdOctetMod4Filter), "ThirdOctetMod4Filter must be 0, 1, 2, or 3.");
        }

        var rng = random ?? Random.Shared;
        var reservoir = new List<(Ipv4Cidr Cidr, int BlockIndex)>(Math.Min(sampleCount, 1024));
        long seenBlocks = 0;

        foreach (var cidr in cidrs)
        {
            var blockCount = cidr.Slash24BlockCount;
            for (var b = 0; b < blockCount; b++)
            {
                if (thirdOctetMod4Filter.HasValue)
                {
                    var blockNetwork = cidr.Network + ((uint)b << 8);
                    var thirdOctet = (int)((blockNetwork >> 8) & 0xFF);
                    if ((thirdOctet & 3) != thirdOctetMod4Filter.Value)
                    {
                        continue;
                    }
                }

                seenBlocks++;
                if (reservoir.Count < sampleCount)
                {
                    reservoir.Add((cidr, b));
                }
                else
                {
                    var replaceIndex = rng.NextInt64(seenBlocks);
                    if (replaceIndex < sampleCount)
                    {
                        reservoir[(int)replaceIndex] = (cidr, b);
                    }
                }
            }
        }

        var result = new List<IPAddress>(reservoir.Count);
        var dedup = new HashSet<IPAddress>();

        foreach (var (cidr, blockIndex) in reservoir)
        {
            var hostOctet = (byte)rng.Next(1, 255);
            var ip = cidr.GetIpInSlash24(blockIndex, hostOctet);
            if (dedup.Add(ip))
            {
                result.Add(ip);
            }
        }

        return result;
    }
}
