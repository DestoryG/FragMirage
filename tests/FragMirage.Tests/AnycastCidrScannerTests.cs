using System.Net;
using FragMirage.EdgeOpt;
using Xunit;

namespace FragMirage.Tests;

public sealed class AnycastCidrScannerTests : IDisposable
{
    private readonly string _tempDir;

    public AnycastCidrScannerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"FragMirageCidr_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void Ipv4Cidr_TryParseAndContains_MasksHostBitsCorrectly()
    {
        Assert.True(Ipv4Cidr.TryParse("104.16.5.99/22", out var cidr));
        Assert.Equal(4, cidr.Slash24BlockCount); // /22 = 4 x /24 blocks
        Assert.True(cidr.Contains(IPAddress.Parse("104.16.4.1")));
        Assert.True(cidr.Contains(IPAddress.Parse("104.16.7.254")));
        Assert.False(cidr.Contains(IPAddress.Parse("104.16.8.1")));
        Assert.False(Ipv4Cidr.TryParse("not-a-cidr", out _));
        Assert.False(Ipv4Cidr.TryParse("104.16.0.0/33", out _));
    }

    [Fact]
    public void SampleForPool_CloudflareAndFastly_StayWithinCidrRangesAndValidHostOctets()
    {
        var scanner = new AnycastCidrScanner();
        var cfCidrs = AnycastCidrScanner.ParseCidrs(AnycastCidrScanner.DefaultCloudflareCidrs);
        var fastlyCidrs = AnycastCidrScanner.ParseCidrs(AnycastCidrScanner.DefaultFastlyCidrs);

        var cfSamples = scanner.SampleForPool("cloudflare_anycast_edge", sampleCount: 128, random: new Random(42));
        Assert.Equal(128, cfSamples.Count);
        Assert.Equal(128, cfSamples.Distinct().Count());
        foreach (var ip in cfSamples)
        {
            Assert.Contains(cfCidrs, cidr => cidr.Contains(ip));
            var lastOctet = ip.GetAddressBytes()[3];
            Assert.InRange(lastOctet, (byte)1, (byte)254);
        }

        var fastlySamples = scanner.SampleForPool("fastly_github_edge", sampleCount: 128, random: new Random(42));
        Assert.Equal(128, fastlySamples.Count);
        Assert.Equal(128, fastlySamples.Distinct().Count());
        foreach (var ip in fastlySamples)
        {
            Assert.Contains(fastlyCidrs, cidr => cidr.Contains(ip));
        }
    }

    [Fact]
    public void LoadCidrsFromFile_SupportsTxtAndJsonFormats()
    {
        var txtPath = Path.Combine(_tempDir, "cidrs.txt");
        File.WriteAllText(txtPath, "# Comment\n104.16.0.0/22\n\n151.101.0.0/23\n");

        var jsonPath = Path.Combine(_tempDir, "cidrs.json");
        File.WriteAllText(jsonPath, "[\"172.64.0.0/22\", \"198.41.128.0/24\"]");

        var scanner = new AnycastCidrScanner();

        var fromTxt = scanner.LoadCidrsFromFile(txtPath);
        Assert.Equal(2, fromTxt.Count);
        Assert.Equal(4, fromTxt[0].Slash24BlockCount);
        Assert.Equal(2, fromTxt[1].Slash24BlockCount);

        var fromJson = scanner.LoadCidrsFromFile(jsonPath);
        Assert.Equal(2, fromJson.Count);
        Assert.Equal(4, fromJson[0].Slash24BlockCount);
        Assert.Equal(1, fromJson[1].Slash24BlockCount);
    }
}
