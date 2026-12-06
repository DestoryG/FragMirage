using System.Net;

namespace FragMirage.Contracts.Interfaces;

public sealed record TransparentInterceptorOptions
{
    /// <summary>
    /// Reserved Linux <c>SO_MARK</c> value (<c>0x464d</c> = ASCII "FM") applied by
    /// <c>DaemonSocketFactory</c> so nftables/nfqueue rules bypass Daemon's own outbound traffic.
    /// </summary>
    public const int LinuxOutboundSocketMark = 0x464d;

    public IPAddress MirageBindAddress { get; init; } = IPAddress.Loopback;
    public int MirageBindPort { get; init; } = 28443;
    public int MirageHttp80BindPort { get; init; } = 28080;
    public bool EnableScopedFakeIp { get; init; } = true;
    public bool BlockKnownDoHBootstrap { get; init; }
    public int WorkerThreadCount { get; init; } = 2;
    public int LinuxSocketMark { get; init; } = LinuxOutboundSocketMark;
}

public interface ITransparentInterceptor
{
    string PlatformName { get; }
    bool IsSupported { get; }
    bool IsRunning { get; }
    Task StartAsync(TransparentInterceptorOptions options, CancellationToken cancellationToken = default);
    Task StopAsync(CancellationToken cancellationToken = default);
}
