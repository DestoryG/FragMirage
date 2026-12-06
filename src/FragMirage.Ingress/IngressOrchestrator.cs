using System.Net;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;

namespace FragMirage.Ingress;

/// <summary>
/// Coordinates the transparent kernel/driver interception lifecycle (Windows WinDivert / Linux nfqueue)
/// alongside the internal Mirage Kestrel + YARP reverse proxy bound strictly to loopback high ports
/// (127.0.0.1:28443 HTTPS + 127.0.0.1:28080 HTTP-upgrade). Never binds port 443/80 or modifies hosts.
/// </summary>
public sealed class IngressOrchestrator : IIngressOrchestrator, IAsyncDisposable
{
    public static readonly IPAddress MirageLoopbackIp = IPAddress.Loopback;
    public const int MirageHighPort = 28443;
    public const int MirageHttp80HighPort = 28080;

    private readonly ITransparentInterceptor _transparentInterceptor;
    private readonly IMirageEngine _mirageEngine;
    private readonly ITelemetrySink? _telemetrySink;
    private readonly IDnsCacheFlusher? _dnsCacheFlusher;
    private readonly SemaphoreSlim _switchLock = new(1, 1);

    private IngressMode _activeMode = OperatingSystem.IsLinux() ? IngressMode.LinuxNfqueue : IngressMode.WinDivert;
    private volatile bool _isRunning;

    public IngressOrchestrator(
        ITransparentInterceptor transparentInterceptor,
        IMirageEngine mirageEngine,
        ITelemetrySink? telemetrySink = null,
        IDnsCacheFlusher? dnsCacheFlusher = null)
    {
        _transparentInterceptor = transparentInterceptor ?? throw new ArgumentNullException(nameof(transparentInterceptor));
        _mirageEngine = mirageEngine ?? throw new ArgumentNullException(nameof(mirageEngine));
        _telemetrySink = telemetrySink;
        _dnsCacheFlusher = dnsCacheFlusher;
    }

    public IngressMode ActiveMode => _activeMode;
    public bool IsRunning => _isRunning;

    public async Task StartAsync(IngressMode mode, CancellationToken cancellationToken = default)
    {
        await _switchLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_isRunning)
            {
                await StopCoreAsync(cancellationToken).ConfigureAwait(false);
            }

            await StartCoreAsync(mode, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _switchLock.Release();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _switchLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopCoreAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _switchLock.Release();
        }
    }

    public async Task SwitchModeAsync(IngressMode mode, CancellationToken cancellationToken = default)
    {
        await _switchLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_isRunning)
            {
                await StopCoreAsync(cancellationToken).ConfigureAwait(false);
            }

            await StartCoreAsync(mode, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _switchLock.Release();
        }
    }

    private async Task StartCoreAsync(IngressMode mode, CancellationToken cancellationToken)
    {
        await _mirageEngine.StartAsync(new MirageStartOptions
        {
            ListenAddress = MirageLoopbackIp,
            ListenPort = MirageHighPort,
            PlainHttpListenPort = MirageHttp80HighPort
        }, cancellationToken).ConfigureAwait(false);

        await _transparentInterceptor.StartAsync(new TransparentInterceptorOptions
        {
            MirageBindAddress = MirageLoopbackIp,
            MirageBindPort = MirageHighPort,
            MirageHttp80BindPort = MirageHttp80HighPort,
            EnableScopedFakeIp = true
        }, cancellationToken).ConfigureAwait(false);

        _activeMode = mode;
        _isRunning = true;

        var flushRes = _dnsCacheFlusher?.FlushSystemDnsCache();

        _telemetrySink?.Publish(new TelemetryEventDto
        {
            Kind = TelemetryEventKind.EngineStateChanged,
            Message = flushRes is not null
                ? $"Transparent ingress started ({_transparentInterceptor.PlatformName}). {flushRes.Message}"
                : $"Transparent ingress started ({_transparentInterceptor.PlatformName})."
        });
    }

    private async Task StopCoreAsync(CancellationToken cancellationToken)
    {
        _isRunning = false;

        try
        {
            if (_transparentInterceptor.IsRunning)
            {
                await _transparentInterceptor.StopAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            // Ensure Mirage cleanup continues
        }

        try
        {
            if (_mirageEngine.IsRunning)
            {
                await _mirageEngine.StopAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            // Best-effort cleanup
        }

        var flushRes = _dnsCacheFlusher?.FlushSystemDnsCache();

        _telemetrySink?.Publish(new TelemetryEventDto
        {
            Kind = TelemetryEventKind.EngineStateChanged,
            Message = flushRes is not null
                ? $"Transparent ingress stopped cleanly. {flushRes.Message}"
                : "Transparent ingress stopped cleanly."
        });
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _switchLock.Dispose();
    }
}
