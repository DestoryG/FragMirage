using System.Diagnostics.CodeAnalysis;
using System.Net;
using FragMirage.Contracts.Interfaces;

namespace FragMirage.Ingress.Linux;

/// <summary>
/// Reserved Linux transparent interception plug-in boundary (<c>nftables</c> + <c>nfqueue</c>).
/// Uses <c>SO_MARK = 0x464d</c> (<see cref="TransparentInterceptorOptions.LinuxOutboundSocketMark"/>)
/// for outbound loopback-storm prevention and <c>SO_ORIGINAL_DST</c> FakeIP reverse-lookup via
/// <see cref="INatSessionLookup"/> for zero-change YARP/EdgeOpt integration in v1.1.
/// </summary>
public sealed class LinuxNfqueueInterceptor : ITransparentInterceptor, INatSessionLookup
{
    private const string UnsupportedMessage = "Linux nfqueue scheduled for v1.1";

    public string PlatformName => "Linux (nftables + nfqueue)";

    public bool IsSupported => false;

    public bool IsRunning => false;

    public Task StartAsync(TransparentInterceptorOptions options, CancellationToken cancellationToken = default)
        => throw new PlatformNotSupportedException(UnsupportedMessage);

    public Task StopAsync(CancellationToken cancellationToken = default)
        => throw new PlatformNotSupportedException(UnsupportedMessage);

    public bool TryLookupByClientPort(ushort clientSourcePort, out NatSessionMetadata metadata)
    {
        metadata = default;
        return false;
    }

    public bool TryLookupByOriginalDestination(IPAddress originalDestIp, out NatSessionMetadata metadata)
    {
        metadata = default;
        return false;
    }

    public bool TryResolveDomain(IPEndPoint remoteEndPoint, [NotNullWhen(true)] out string? domain)
    {
        domain = null;
        return false;
    }
}
