using FragMirage.Contracts.Ipc;

namespace FragMirage.Contracts.Interfaces;

public interface IIngressOrchestrator
{
    IngressMode ActiveMode { get; }
    bool IsRunning { get; }
    Task StartAsync(IngressMode mode, CancellationToken cancellationToken = default);
    Task StopAsync(CancellationToken cancellationToken = default);
    Task SwitchModeAsync(IngressMode mode, CancellationToken cancellationToken = default);
}
