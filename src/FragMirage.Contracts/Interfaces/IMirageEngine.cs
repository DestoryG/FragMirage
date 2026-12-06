using System.Net;
using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Interfaces;

public sealed record MirageStartOptions
{
    public IPAddress ListenAddress { get; init; } = IPAddress.Loopback;
    public int ListenPort { get; init; } = 28443;
    public int? PlainHttpListenPort { get; init; } = 28080;
}

public interface IMirageEngine
{
    bool IsRunning { get; }
    IPEndPoint? ListenEndPoint { get; }
    Task StartAsync(MirageStartOptions options, CancellationToken cancellationToken = default);
    Task StopAsync(CancellationToken cancellationToken = default);
    Task ReloadRoutesAsync(IReadOnlyList<RuleDocument> rules, CancellationToken cancellationToken = default);
}
