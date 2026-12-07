using System.Collections.Concurrent;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.App.Services;
using FragMirage.Contracts.Ipc;

namespace FragMirage.App.ViewModels;

public sealed partial class MainWindowViewModel : ObservableObject, IDisposable
{
    private readonly DaemonIpcClient _ipc;
    private readonly DaemonServiceLauncher _serviceLauncher;
    private readonly ConcurrentQueue<TelemetryEventDto> _pendingTelemetry = new();
    private readonly DispatcherTimer _uiFlushTimer;
    private readonly CancellationTokenSource _cts = new();

    [ObservableProperty] private ObservableObject _currentPage;
    [ObservableProperty] private bool _isDaemonDisconnected = true;
    [ObservableProperty] private string _daemonBannerMessage = LocalizationService.Instance["Banner_DaemonOfflineMessage"];

    public MainWindowViewModel(DaemonIpcClient ipc, DaemonServiceLauncher serviceLauncher)
    {
        _ipc = ipc;
        _serviceLauncher = serviceLauncher;
        LocalizationService.Instance.LanguageChanged += _ =>
        {
            if (IsDaemonDisconnected)
            {
                DaemonBannerMessage = LocalizationService.Instance["Banner_DaemonOfflineMessage"];
            }
        };

        Dashboard = new DashboardViewModel(ipc);
        Rules = new RulesViewModel(ipc);
        Workshop = new WorkshopViewModel(ipc);
        EdgeOpt = new EdgeOptViewModel(ipc);
        Telemetry = new TelemetryViewModel();
        SettingsDoctor = new SettingsDoctorViewModel(ipc, serviceLauncher);
        About = new AboutViewModel();

        Workshop.WorkshopChanged += () =>
        {
            _ = Rules.RefreshRulesAsync();
            _ = EdgeOpt.RefreshPoolsListAsync();
        };

        Rules.RulesChanged += () =>
        {
            _ = EdgeOpt.RefreshPoolsListAsync();
            Dashboard.LoadedRuleCount = Rules.FilteredRules.Count;
            Dashboard.EnabledRuleCount = Rules.FilteredRules.Count(static r => r.Enabled);
        };

        EdgeOpt.PoolsChanged += () =>
        {
            Rules.SyncAvailablePoolKeys(EdgeOpt.Pools.Select(static p => p.PoolKey));
        };

        _currentPage = Dashboard;

        // Throttle incoming SSE telemetry updates on a 200ms UI flush timer so high packet rates never freeze the UI
        _uiFlushTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(200)
        };
        _uiFlushTimer.Tick += (_, _) => FlushTelemetryToUi();
    }

    public DashboardViewModel Dashboard { get; }
    public RulesViewModel Rules { get; }
    public WorkshopViewModel Workshop { get; }
    public EdgeOptViewModel EdgeOpt { get; }
    public TelemetryViewModel Telemetry { get; }
    public SettingsDoctorViewModel SettingsDoctor { get; }
    public AboutViewModel About { get; }

    public void StartBackgroundLoops()
    {
        _uiFlushTimer.Start();
        // Immediately load local JSON rules & EdgeOpt pools on startup without waiting for Daemon
        _ = LoadInitialLocalDataAsync();
        _ = Task.Run(() => StatusPollLoopAsync(_cts.Token));
        _ = Task.Run(() => TelemetrySubscribeLoopAsync(_cts.Token));
    }

    private async Task LoadInitialLocalDataAsync()
    {
        await Rules.RefreshRulesAsync();
        await EdgeOpt.RefreshPoolsListAsync();
        Dashboard.LoadedRuleCount = Rules.FilteredRules.Count;
        Dashboard.EnabledRuleCount = Rules.FilteredRules.Count(static r => r.Enabled);
    }

    public void NavigateToTag(string? tag)
    {
        CurrentPage = tag switch
        {
            "Dashboard" => Dashboard,
            "Rules" => Rules,
            "Workshop" => Workshop,
            "EdgeOpt" => EdgeOpt,
            "Telemetry" => Telemetry,
            "SettingsDoctor" => SettingsDoctor,
            "About" => About,
            _ => Dashboard
        };

        if (CurrentPage == Rules)
        {
            _ = Rules.RefreshRulesAsync();
        }
        else if (CurrentPage == Workshop)
        {
            _ = Workshop.EnsureLoadedAsync();
        }
        else if (CurrentPage == EdgeOpt)
        {
            _ = EdgeOpt.RefreshPoolsListAsync();
        }
        else if (CurrentPage == SettingsDoctor)
        {
            _ = SettingsDoctor.RunDoctorCheckAsync();
        }
    }

    [RelayCommand]
    private void InstallAndStartDaemon()
    {
        var (_, message) = _serviceLauncher.InstallAndStartService();
        DaemonBannerMessage = message;
    }

    private void FlushTelemetryToUi()
    {
        if (_pendingTelemetry.IsEmpty)
        {
            return;
        }

        var batch = new List<TelemetryEventDto>(64);
        while (batch.Count < 128 && _pendingTelemetry.TryDequeue(out var item))
        {
            batch.Add(item);
            Dashboard.RecordTelemetryEvent(item);
        }

        Telemetry.AppendBatch(batch);
    }

    private async Task StatusPollLoopAsync(CancellationToken ct)
    {
        var wasConnected = false;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var status = await _ipc.GetStatusAsync(ct).ConfigureAwait(false);
                if (status is not null)
                {
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        IsDaemonDisconnected = false;
                        Dashboard.ApplyStatus(status);
                    });

                    if (!wasConnected)
                    {
                        wasConnected = true;
                        await Dispatcher.UIThread.InvokeAsync(async () =>
                        {
                            await Rules.RefreshRulesAsync();
                            await EdgeOpt.RefreshPoolsListAsync();
                            await SettingsDoctor.RunDoctorCheckAsync();
                        });
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                wasConnected = false;
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    IsDaemonDisconnected = true;
                    Dashboard.MarkDisconnected();
                });
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task TelemetrySubscribeLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _ipc.StreamTelemetryAsync(batch =>
                {
                    foreach (var evt in batch.Events)
                    {
                        _pendingTelemetry.Enqueue(evt);
                    }
                }, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Auto-reconnect after short backoff
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public void Dispose()
    {
        _uiFlushTimer.Stop();
        _cts.Cancel();
        _cts.Dispose();
    }
}
