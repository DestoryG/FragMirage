using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.App.Services;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;

namespace FragMirage.App.ViewModels;

public sealed partial class DashboardViewModel : ObservableObject
{
    private readonly DaemonIpcClient _ipc;

    [ObservableProperty] private bool _isDaemonConnected;
    [ObservableProperty] private bool _isEngineRunning;
    [ObservableProperty] private IngressMode _selectedIngressMode = OperatingSystem.IsLinux() ? IngressMode.LinuxNfqueue : IngressMode.WinDivert;
    [ObservableProperty] private int _loadedRuleCount;
    [ObservableProperty] private int _enabledRuleCount;
    [ObservableProperty] private bool _rootCaInstalled;
    [ObservableProperty] private string _uptimeDisplay = "00:00:00";
    [ObservableProperty] private long _totalHits;
    [ObservableProperty] private long _fragHits;
    [ObservableProperty] private long _mirageHits;
    [ObservableProperty] private string _statusBannerText = LocalizationService.Instance["Dashboard_WaitingDaemon"];
    [ObservableProperty] private bool _isBusy;

    public DashboardViewModel(DaemonIpcClient ipc)
    {
        _ipc = ipc;
        LocalizationService.Instance.LanguageChanged += _ => RefreshLocalizedProperties();
    }

    public string EngineActionText => IsEngineRunning
        ? LocalizationService.Instance["Dashboard_Stop"]
        : LocalizationService.Instance["Dashboard_Start"];
    public string RootCaHealthText => RootCaInstalled
        ? LocalizationService.Instance["Dashboard_HealthCaTrusted"]
        : LocalizationService.Instance["Dashboard_HealthCaMissing"];
    public string DaemonHealthText => IsDaemonConnected
        ? LocalizationService.Instance["Dashboard_HealthConnected"]
        : LocalizationService.Instance["Dashboard_HealthDisconnected"];

    private void RefreshLocalizedProperties()
    {
        OnPropertyChanged(nameof(EngineActionText));
        OnPropertyChanged(nameof(RootCaHealthText));
        OnPropertyChanged(nameof(DaemonHealthText));
        StatusBannerText = IsDaemonConnected
            ? (IsEngineRunning
                ? LocalizationService.Instance.Format("Dashboard_StatusRunning", SelectedIngressMode, EnabledRuleCount, LoadedRuleCount)
                : LocalizationService.Instance["Dashboard_StatusPaused"])
            : LocalizationService.Instance["Dashboard_StatusDisconnected"];
    }

    partial void OnIsEngineRunningChanged(bool value) => OnPropertyChanged(nameof(EngineActionText));
    partial void OnRootCaInstalledChanged(bool value) => OnPropertyChanged(nameof(RootCaHealthText));
    partial void OnIsDaemonConnectedChanged(bool value) => OnPropertyChanged(nameof(DaemonHealthText));

    public void ApplyStatus(DaemonStatusDto status)
    {
        IsDaemonConnected = true;
        LoadedRuleCount = status.LoadedRuleCount;
        EnabledRuleCount = status.EnabledRuleCount;
        RootCaInstalled = status.RootCaInstalled;
        UptimeDisplay = TimeSpan.FromSeconds(status.UptimeSeconds).ToString(@"hh\:mm\:ss");

        // Do not overwrite user's in-progress mode switch or pre-start mode selection on 2s status polls
        if (IsBusy)
        {
            return;
        }

        IsEngineRunning = status.IsRunning;
        if (status.IsRunning)
        {
            SelectedIngressMode = status.ActiveMode;
        }

        StatusBannerText = status.IsRunning
            ? LocalizationService.Instance.Format("Dashboard_StatusRunning", status.ActiveMode, status.EnabledRuleCount, status.LoadedRuleCount)
            : LocalizationService.Instance["Dashboard_StatusPaused"];
    }

    public void MarkDisconnected()
    {
        IsDaemonConnected = false;
        IsEngineRunning = false;
        StatusBannerText = LocalizationService.Instance["Dashboard_StatusDisconnected"];
    }

    public void RecordTelemetryEvent(TelemetryEventDto evt)
    {
        TotalHits++;
        if (evt.Engine == ConnectionEngine.Frag)
        {
            FragHits++;
        }
        else if (evt.Engine == ConnectionEngine.Mirage)
        {
            MirageHits++;
        }
    }

    [RelayCommand]
    private async Task ToggleEngineAsync()
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var resp = await _ipc.SwitchEngineAsync(!IsEngineRunning, SelectedIngressMode);
            if (resp is not null)
            {
                IsEngineRunning = resp.IsRunning;
                SelectedIngressMode = resp.ActiveMode;
                StatusBannerText = resp.Success
                    ? (resp.IsRunning ? $"Running in {resp.ActiveMode} mode" : "Engine stopped cleanly")
                    : $"Switch failed: {resp.ErrorMessage}";
            }
        }
        catch (Exception ex)
        {
            StatusBannerText = $"IPC error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }
}
