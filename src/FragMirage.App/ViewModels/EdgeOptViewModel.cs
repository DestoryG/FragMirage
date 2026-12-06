using System.Collections.ObjectModel;
using System.Net;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.App.Services;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;

namespace FragMirage.App.ViewModels;

public sealed partial class EdgeOptViewModel : ObservableObject
{
    private readonly DaemonIpcClient _ipc;
    private readonly LocalRulesStore _localStore;

    [ObservableProperty] private bool _isRefreshing;
    [ObservableProperty] private string _statusMessage = "Ready";
    [ObservableProperty] private bool _isAddPoolOpen;
    [ObservableProperty] private string _newPoolKey = string.Empty;
    [ObservableProperty] private string _newPoolIpsText = string.Empty;
    [ObservableProperty] private string _addPoolError = string.Empty;

    public event Action? PoolsChanged;

    public EdgeOptViewModel(DaemonIpcClient ipc, LocalRulesStore? localStore = null)
    {
        _ipc = ipc;
        _localStore = localStore ?? new LocalRulesStore();
    }

    public ObservableCollection<EdgePoolStatus> Pools { get; } = [];

    public bool HasAddPoolError => !string.IsNullOrEmpty(AddPoolError);

    partial void OnAddPoolErrorChanged(string value) => OnPropertyChanged(nameof(HasAddPoolError));

    [RelayCommand]
    private void ToggleAddPoolPanel()
    {
        IsAddPoolOpen = !IsAddPoolOpen;
        AddPoolError = string.Empty;
    }

    [RelayCommand]
    private async Task CreateCustomPoolAsync()
    {
        AddPoolError = string.Empty;
        var key = NewPoolKey.Trim();
        if (string.IsNullOrWhiteSpace(key))
        {
            AddPoolError = "请输入节点池标识（例如 my_custom_cf）。";
            return;
        }

        foreach (var ch in key)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch == '_' || ch == '-'))
            {
                AddPoolError = $"节点池标识包含非法字符 '{ch}'，仅支持英文字母、数字、下划线 '_' 或 '-'。";
                return;
            }
        }

        var rawEntries = SplitLinesAndCommas(NewPoolIpsText);
        if (rawEntries.Length == 0)
        {
            AddPoolError = "请至少填写一个 IP 地址或 CIDR 网段。";
            return;
        }

        var ips = new List<string>();
        var cidrs = new List<string>();
        foreach (var entry in rawEntries)
        {
            if (entry.Contains('/'))
            {
                if (!IsValidCidr(entry))
                {
                    AddPoolError = $"无效的 CIDR 网段：'{entry}'。";
                    return;
                }

                cidrs.Add(entry);
            }
            else
            {
                if (!IPAddress.TryParse(entry, out _))
                {
                    AddPoolError = $"无效的 IP 地址：'{entry}'。";
                    return;
                }

                ips.Add(entry);
            }
        }

        var provider = cidrs.Count > 0
            ? IpOptimizationProvider.CidrAnycast
            : IpOptimizationProvider.Static;

        var definition = new EdgePoolDefinition
        {
            PoolKey = key,
            Provider = provider,
            Cidrs = cidrs.ToArray(),
            SeedIps = ips.ToArray(),
            StaticFallbackIps = ips.ToArray()
        };

        IsRefreshing = true;
        StatusMessage = $"Saving and probing custom pool '{key}'...";
        try
        {
            var saved = await _ipc.SaveEdgePoolAsync(definition);
            IsAddPoolOpen = false;
            NewPoolKey = string.Empty;
            NewPoolIpsText = string.Empty;

            await RefreshPoolsListAsync();
            StatusMessage = saved is not null
                ? $"Custom pool '{key}' saved — Best IP: {saved.ActiveBestIp ?? "N/A"}"
                : $"Custom pool '{key}' saved.";
        }
        catch (Exception ex)
        {
            AddPoolError = $"保存失败：{ex.Message}";
            StatusMessage = AddPoolError;
        }
        finally
        {
            IsRefreshing = false;
        }
    }

    private static bool IsValidCidr(string cidr)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || !int.TryParse(parts[1], out var prefix))
        {
            return false;
        }

        var maxPrefix = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        return prefix >= 0 && prefix <= maxPrefix;
    }

    private static string[] SplitLinesAndCommas(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        return text
            .Split([',', ';', '\r', '\n', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    [RelayCommand]
    public async Task RefreshPoolsListAsync()
    {
        try
        {
            // Load pool definitions directly from local JSON rules first
            var localPools = await _localStore.LoadEdgePoolsFromRulesAsync();
            Pools.Clear();
            foreach (var p in localPools)
            {
                Pools.Add(p);
            }

            StatusMessage = $"Loaded {Pools.Count} CDN pool(s) from local rules.";

            // Overlay live RTT/TTFB probe scores if Daemon is connected
            try
            {
                var daemonPools = await _ipc.GetEdgePoolsAsync();
                if (daemonPools.Count > 0)
                {
                    Pools.Clear();
                    foreach (var p in daemonPools)
                    {
                        Pools.Add(p);
                    }

                    StatusMessage = $"Tracking {Pools.Count} live CDN endpoint pool(s).";
                }
            }
            catch
            {
                // Daemon offline: keep local JSON pool definitions cleanly
            }

            PoolsChanged?.Invoke();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Failed to load pools: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task RetestPoolAsync(string poolKey)
    {
        if (string.IsNullOrWhiteSpace(poolKey) || IsRefreshing)
        {
            return;
        }

        IsRefreshing = true;
        StatusMessage = $"Probing endpoints for '{poolKey}'...";
        try
        {
            var updated = await _ipc.RefreshEdgePoolAsync(poolKey);
            if (updated is not null)
            {
                StatusMessage = $"Pool '{poolKey}' updated — Best IP: {updated.ActiveBestIp ?? "N/A"}";
                await RefreshPoolsListAsync();
            }
        }
        catch (Exception ex)
        {
            StatusMessage = $"Probe error for '{poolKey}': {ex.Message}";
        }
        finally
        {
            IsRefreshing = false;
        }
    }

    [RelayCommand]
    private async Task RetestAllPoolsAsync()
    {
        if (IsRefreshing)
        {
            return;
        }

        IsRefreshing = true;
        try
        {
            var keys = Pools.Select(static p => p.PoolKey).ToArray();
            foreach (var key in keys)
            {
                StatusMessage = $"Probing '{key}'...";
                await _ipc.RefreshEdgePoolAsync(key);
            }

            await RefreshPoolsListAsync();
            StatusMessage = $"Completed full probe across {keys.Length} pool(s).";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Retest error: {ex.Message}";
        }
        finally
        {
            IsRefreshing = false;
        }
    }
}
