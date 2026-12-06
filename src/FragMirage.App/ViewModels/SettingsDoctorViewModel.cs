using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net.Http.Headers;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.App.Services;
using FragMirage.Contracts.Ipc;

namespace FragMirage.App.ViewModels;

public sealed partial class DohEndpointItem : ObservableObject
{
    public required string Name { get; init; }
    public required string Url { get; init; }
    public bool IsCustom { get; init; }

    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private bool _isTested;
    [ObservableProperty] private bool _isReachable;
    [ObservableProperty] private double? _latencyMs;
    [ObservableProperty] private string _statusText = "—";
}

public sealed partial class SettingsDoctorViewModel : ObservableObject
{
    private static readonly (string Name, string Url)[] DefaultAuthoritativeDohs =
    [
        ("Cloudflare DNS", "https://cloudflare-dns.com/dns-query"),
        ("IIJ Public DNS (Japan)", "https://public.dns.iij.jp/dns-query"),
        ("Google Public DNS", "https://dns.google/dns-query"),
        ("Quad9 (ECS)", "https://dns11.quad9.net/dns-query"),
        ("AdGuard DNS", "https://dns.adguard-dns.com/dns-query")
    ];

    private readonly DaemonIpcClient _ipc;
    private readonly DaemonServiceLauncher _serviceLauncher;

    [ObservableProperty] private string _actionFeedback = string.Empty;
    [ObservableProperty] private int _daemonIpcPort = DaemonIpcClient.DefaultIpcPort;
    [ObservableProperty] private int _localProxyPort = 17890;
    [ObservableProperty] private string _dohUpstreamUrl = "https://cloudflare-dns.com/dns-query";
    [ObservableProperty] private string _customDohInput = string.Empty;
    [ObservableProperty] private bool _isBenchmarkingDoh;
    [ObservableProperty] private string _dohBenchmarkStatus = string.Empty;
    [ObservableProperty] private bool _allChecksPassed;
    [ObservableProperty] private LanguageOption? _selectedLanguage;

    private bool _suppressLanguageChange;

    public SettingsDoctorViewModel(DaemonIpcClient ipc, DaemonServiceLauncher serviceLauncher)
    {
        _ipc = ipc;
        _serviceLauncher = serviceLauncher;
        _daemonIpcPort = ipc.IpcPort;
        ReloadLanguageOptions();
        InitializeAuthoritativeDohList();
    }

    public ObservableCollection<DoctorCheckItemDto> DoctorItems { get; } = [];
    public ObservableCollection<LanguageOption> LanguageOptions { get; } = [];
    public ObservableCollection<DohEndpointItem> DohEndpoints { get; } = [];

    partial void OnDaemonIpcPortChanged(int value)
    {
        if (value is >= 1024 and <= 65535)
        {
            _ipc.UpdateIpcPort(value);
            LocalizationService.Instance.SaveDaemonIpcPort(value);
        }
    }

    partial void OnDohUpstreamUrlChanged(string value)
    {
        foreach (var item in DohEndpoints)
        {
            item.IsActive = string.Equals(item.Url, value, StringComparison.OrdinalIgnoreCase);
        }
    }

    partial void OnSelectedLanguageChanged(LanguageOption? value)
    {
        if (_suppressLanguageChange || value is null)
        {
            return;
        }

        LocalizationService.Instance.SetLanguage(value.Code, persist: true);
        UpdateAutoOptionDisplayName();
    }

    private void InitializeAuthoritativeDohList()
    {
        DohEndpoints.Clear();
        foreach (var (name, url) in DefaultAuthoritativeDohs)
        {
            DohEndpoints.Add(new DohEndpointItem
            {
                Name = name,
                Url = url,
                IsCustom = false,
                IsActive = string.Equals(url, DohUpstreamUrl, StringComparison.OrdinalIgnoreCase)
            });
        }
    }

    [RelayCommand]
    private void AddCustomDoh()
    {
        var raw = CustomDohInput.Trim();
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            DohBenchmarkStatus = LocalizationService.Instance["Settings_DohInvalidUrl"];
            return;
        }

        if (DohEndpoints.Any(e => string.Equals(e.Url, raw, StringComparison.OrdinalIgnoreCase)))
        {
            DohBenchmarkStatus = LocalizationService.Instance["Settings_DohAlreadyExists"];
            return;
        }

        DohEndpoints.Add(new DohEndpointItem
        {
            Name = $"Custom ({uri.Host})",
            Url = raw,
            IsCustom = true,
            IsActive = false
        });
        CustomDohInput = string.Empty;
        DohBenchmarkStatus = string.Format(LocalizationService.Instance["Settings_DohAdded"], uri.Host);
    }

    [RelayCommand]
    private void RemoveCustomDoh(DohEndpointItem? item)
    {
        if (item is null || !item.IsCustom)
        {
            return;
        }

        DohEndpoints.Remove(item);
        if (string.Equals(DohUpstreamUrl, item.Url, StringComparison.OrdinalIgnoreCase) && DohEndpoints.Count > 0)
        {
            DohUpstreamUrl = DohEndpoints[0].Url;
        }
    }

    [RelayCommand]
    private void SelectDohEndpoint(DohEndpointItem? item)
    {
        if (item is null)
        {
            return;
        }

        DohUpstreamUrl = item.Url;
        DohBenchmarkStatus = string.Format(LocalizationService.Instance["Settings_DohSelected"], item.Name, item.Url);
    }

    [RelayCommand]
    public async Task BenchmarkDohAsync()
    {
        if (IsBenchmarkingDoh || DohEndpoints.Count == 0)
        {
            return;
        }

        IsBenchmarkingDoh = true;
        DohBenchmarkStatus = LocalizationService.Instance["Settings_DohTesting"];

        try
        {
            var urls = DohEndpoints.Select(static e => e.Url).ToArray();
            DohBenchmarkResultDto? result = null;

            try
            {
                result = await _ipc.BenchmarkDohAsync(urls, applyBestToDaemon: true);
            }
            catch
            {
                // Daemon offline: run direct unprivileged DoH benchmark locally
                result = await BenchmarkDohLocallyAsync(urls);
            }

            if (result is null || result.Endpoints.Count == 0)
            {
                DohBenchmarkStatus = LocalizationService.Instance["Settings_DohNoResult"];
                return;
            }

            var customSet = DohEndpoints.Where(static e => e.IsCustom)
                .Select(static e => e.Url)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            DohEndpoints.Clear();
            foreach (var score in result.Endpoints)
            {
                DohEndpoints.Add(new DohEndpointItem
                {
                    Name = score.Name,
                    Url = score.Url,
                    IsCustom = score.IsCustom || customSet.Contains(score.Url),
                    IsTested = true,
                    IsReachable = score.Reachable,
                    LatencyMs = score.LatencyMs,
                    StatusText = score.Reachable && score.LatencyMs.HasValue
                        ? $"{score.LatencyMs.Value:F1} ms"
                        : (score.ErrorMessage ?? "Timeout"),
                    IsActive = string.Equals(score.Url, result.BestUrl ?? DohUpstreamUrl, StringComparison.OrdinalIgnoreCase)
                });
            }

            if (!string.IsNullOrWhiteSpace(result.BestUrl))
            {
                DohUpstreamUrl = result.BestUrl;
                var best = result.Endpoints.FirstOrDefault(e => string.Equals(e.Url, result.BestUrl, StringComparison.OrdinalIgnoreCase));
                DohBenchmarkStatus = string.Format(
                    LocalizationService.Instance["Settings_DohBestSelected"],
                    best?.Name ?? result.BestUrl,
                    best?.LatencyMs ?? 0);
            }
            else
            {
                DohBenchmarkStatus = LocalizationService.Instance["Settings_DohAllFailed"];
            }
        }
        catch (Exception ex)
        {
            DohBenchmarkStatus = $"DoH benchmark failed: {ex.Message}";
        }
        finally
        {
            IsBenchmarkingDoh = false;
        }
    }

    [RelayCommand]
    private async Task FlushDnsCacheAsync()
    {
        try
        {
            var res = await _ipc.FlushDnsCacheAsync();
            ActionFeedback = res?.Message ?? "Windows DNS cache flushed.";
        }
        catch (Exception ex)
        {
            ActionFeedback = $"DNS cache flush failed (Daemon unreachable): {ex.Message}";
        }
    }

    private static async Task<DohBenchmarkResultDto> BenchmarkDohLocallyAsync(IReadOnlyList<string> urls)
    {
        // Minimal RFC 1035 DNS A query for "cloudflare.com" (32 bytes)
        byte[] wireQuery =
        [
            0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0a, (byte)'c', (byte)'l', (byte)'o', (byte)'u', (byte)'d', (byte)'f', (byte)'l', (byte)'a', (byte)'r', (byte)'e',
            0x03, (byte)'c', (byte)'o', (byte)'m', 0x00,
            0x00, 0x01, 0x00, 0x01
        ];

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
        var presetMap = DefaultAuthoritativeDohs.ToDictionary(static p => p.Url, static p => p.Name, StringComparer.OrdinalIgnoreCase);

        var tasks = urls.Select(async url =>
        {
            var isPreset = presetMap.TryGetValue(url, out var presetName);
            var name = isPreset ? presetName! : (Uri.TryCreate(url, UriKind.Absolute, out var u) ? $"Custom ({u.Host})" : "Custom DoH");
            var sw = Stopwatch.StartNew();
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new ByteArrayContent(wireQuery)
                };
                req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

                using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseContentRead).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    return new DohEndpointScoreDto { Name = name, Url = url, IsCustom = !isPreset, Reachable = false, ErrorMessage = $"HTTP {(int)resp.StatusCode}" };
                }

                var payload = await resp.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                sw.Stop();
                var validDns = payload.Length >= 12 && (payload[2] & 0x80) != 0 && (payload[3] & 0x0F) == 0;
                return new DohEndpointScoreDto
                {
                    Name = name,
                    Url = url,
                    IsCustom = !isPreset,
                    Reachable = validDns,
                    LatencyMs = validDns ? Math.Round(sw.Elapsed.TotalMilliseconds, 1) : null,
                    ErrorMessage = validDns ? null : "Invalid DNS response"
                };
            }
            catch (Exception ex)
            {
                return new DohEndpointScoreDto { Name = name, Url = url, IsCustom = !isPreset, Reachable = false, ErrorMessage = ex.Message };
            }
        }).ToArray();

        var scored = (await Task.WhenAll(tasks).ConfigureAwait(false))
            .OrderByDescending(static r => r.Reachable)
            .ThenBy(static r => r.LatencyMs ?? double.MaxValue)
            .ToArray();

        return new DohBenchmarkResultDto
        {
            Endpoints = scored,
            BestUrl = scored.FirstOrDefault(static r => r.Reachable)?.Url,
            TestedAt = DateTimeOffset.UtcNow
        };
    }

    private void ReloadLanguageOptions()
    {
        _suppressLanguageChange = true;
        try
        {
            var currentCode = LocalizationService.Instance.SelectedLanguageCode;
            LanguageOptions.Clear();
            foreach (var option in LocalizationService.Instance.GetAvailableLanguages())
            {
                LanguageOptions.Add(option);
            }

            SelectedLanguage = LanguageOptions.FirstOrDefault(
                o => string.Equals(o.Code, currentCode, StringComparison.OrdinalIgnoreCase))
                ?? LanguageOptions.FirstOrDefault();
        }
        finally
        {
            _suppressLanguageChange = false;
        }
    }

    private void UpdateAutoOptionDisplayName()
    {
        var autoOption = LanguageOptions.FirstOrDefault(
            o => string.Equals(o.Code, LocalizationService.AutoLanguageCode, StringComparison.OrdinalIgnoreCase));
        if (autoOption is null)
        {
            return;
        }

        var updatedAuto = LocalizationService.Instance.GetAvailableLanguages()
            .FirstOrDefault(o => string.Equals(o.Code, LocalizationService.AutoLanguageCode, StringComparison.OrdinalIgnoreCase));
        if (updatedAuto is not null)
        {
            autoOption.DisplayName = updatedAuto.DisplayName;
        }
    }

    [RelayCommand]
    public async Task RunDoctorCheckAsync()
    {
        try
        {
            var report = await _ipc.GetDoctorReportAsync();
            if (report is not null)
            {
                AllChecksPassed = report.AllPassed;
                DoctorItems.Clear();
                foreach (var item in report.Items)
                {
                    DoctorItems.Add(item);
                }

                ActionFeedback = report.AllPassed
                    ? "All environment checks passed."
                    : "Some checks require attention (see details below).";
            }
        }
        catch (Exception ex)
        {
            ActionFeedback = $"Doctor check failed (Daemon unreachable): {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task InstallRootCaAsync()
    {
        try
        {
            var res = await _ipc.InstallRootCaAsync();
            ActionFeedback = res?.Message ?? "Install Root CA completed.";
            await RunDoctorCheckAsync();
        }
        catch (Exception ex)
        {
            ActionFeedback = $"Install Root CA failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task UninstallRootCaAsync()
    {
        try
        {
            var res = await _ipc.UninstallRootCaAsync();
            ActionFeedback = res?.Message ?? "Uninstall Root CA completed.";
            await RunDoctorCheckAsync();
        }
        catch (Exception ex)
        {
            ActionFeedback = $"Uninstall Root CA failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task EmergencyCleanupAsync()
    {
        try
        {
            await _ipc.SwitchEngineAsync(false, IngressMode.WinDivert);
            ActionFeedback = "Emergency stop completed: hosts block stripped, WinDivert closed, system proxy reset.";
        }
        catch (Exception ex)
        {
            ActionFeedback = $"Emergency cleanup IPC error: {ex.Message}";
        }
    }

    [RelayCommand]
    private void InstallAndStartService()
    {
        var (_, message) = _serviceLauncher.InstallAndStartService();
        ActionFeedback = message;
    }

    [RelayCommand]
    private void StartService()
    {
        var (_, message) = _serviceLauncher.StartService();
        ActionFeedback = message;
    }

    [RelayCommand]
    private void StopService()
    {
        var (_, message) = _serviceLauncher.StopService();
        ActionFeedback = message;
    }

    [RelayCommand]
    private void UninstallService()
    {
        var (_, message) = _serviceLauncher.UninstallService();
        ActionFeedback = message;
    }
}
