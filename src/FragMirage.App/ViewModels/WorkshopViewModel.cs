using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.App.Services;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Workshop;

namespace FragMirage.App.ViewModels;

public sealed class WorkshopRuleItemViewModel
{
    public WorkshopRuleItemViewModel(WorkshopRuleViewDto dto)
    {
        Dto = dto;
        PoolsDisplay = dto.PoolKeys.Count > 0 ? string.Join(", ", dto.PoolKeys) : "—";
        TagsDisplay = dto.Tags.Count > 0 ? string.Join(" · ", dto.Tags) : string.Empty;
    }

    public WorkshopRuleViewDto Dto { get; }
    public string Id => Dto.Id;
    public string Title => string.IsNullOrWhiteSpace(Dto.Title) ? Dto.Id : Dto.Title;
    public string Description => Dto.Description;
    public string? MutexGroup => Dto.MutexGroup;
    public ConnectionEngine Engine => Dto.Engine;
    public string EngineText => Dto.Engine.ToString();
    public string PoolsDisplay { get; }
    public string TagsDisplay { get; }
    public bool Installed => Dto.Installed;
    public bool NotInstalled => !Dto.Installed;
    public bool UpdateAvailable => Dto.UpdateAvailable;
    public bool InstalledUpToDate => Dto.Installed && !Dto.UpdateAvailable;
}

public sealed partial class WorkshopViewModel : ObservableObject
{
    private readonly DaemonIpcClient _ipc;
    private List<WorkshopRuleViewDto> _allRules = [];

    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _statusMessage = string.Empty;
    [ObservableProperty] private string _errorMessage = string.Empty;
    [ObservableProperty] private string _commitInfoText = string.Empty;
    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private string _selectedTag = "All";
    [ObservableProperty] private string _selectedEngineFilter = "All";

    public event Action? WorkshopChanged;

    public WorkshopViewModel(DaemonIpcClient ipc)
    {
        _ipc = ipc;
        StatusMessage = LocalizationService.Instance["Workshop_ReadyHint"];
    }

    public ObservableCollection<WorkshopPackViewDto> Packs { get; } = [];
    public ObservableCollection<WorkshopRuleItemViewModel> FilteredRules { get; } = [];
    public ObservableCollection<string> AvailableTags { get; } = ["All", "gaming", "developer", "acg", "cdn"];

    public bool HasError => !string.IsNullOrWhiteSpace(ErrorMessage);
    public bool HasPacks => Packs.Count > 0;

    partial void OnErrorMessageChanged(string value) => OnPropertyChanged(nameof(HasError));
    partial void OnSearchQueryChanged(string value) => ApplyFilter();
    partial void OnSelectedTagChanged(string value) => ApplyFilter();
    partial void OnSelectedEngineFilterChanged(string value) => ApplyFilter();

    [RelayCommand]
    public async Task RefreshIndexAsync()
    {
        if (IsBusy)
        {
            return;
        }

        await LoadIndexCoreAsync(refresh: true);
    }

    public async Task EnsureLoadedAsync()
    {
        if (IsBusy || _allRules.Count > 0)
        {
            return;
        }

        await LoadIndexCoreAsync(refresh: false);
    }

    private async Task LoadIndexCoreAsync(bool refresh)
    {
        IsBusy = true;
        ErrorMessage = string.Empty;
        StatusMessage = LocalizationService.Instance["Workshop_Loading"];
        try
        {
            var resp = await _ipc.GetWorkshopIndexAsync(refresh);
            if (resp is null || !resp.Success)
            {
                ErrorMessage = resp?.ErrorMessage ?? "Failed to fetch Workshop index from Daemon.";
                StatusMessage = ErrorMessage;
                return;
            }

            _allRules = resp.Rules.ToList();
            Packs.Clear();
            foreach (var p in resp.Packs)
            {
                Packs.Add(p);
            }

            OnPropertyChanged(nameof(HasPacks));

            var tags = new HashSet<string>(["gaming", "developer", "acg", "cdn"], StringComparer.OrdinalIgnoreCase);
            foreach (var r in _allRules)
            {
                foreach (var t in r.Tags)
                {
                    if (!string.IsNullOrWhiteSpace(t))
                    {
                        tags.Add(t.Trim());
                    }
                }
            }

            AvailableTags.Clear();
            AvailableTags.Add("All");
            foreach (var t in tags.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase))
            {
                AvailableTags.Add(t);
            }

            var shortSha = resp.CommitSha.Length > 8 ? resp.CommitSha[..8] : resp.CommitSha;
            CommitInfoText = $"Commit: {shortSha}  |  Mirror: {resp.SourceMirror ?? "cache"}  |  {resp.Rules.Count} rules, {resp.Pools.Count} pools";
            StatusMessage = CommitInfoText;
            ApplyFilter();
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            StatusMessage = $"Workshop error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void SelectTag(string tag)
    {
        SelectedTag = string.IsNullOrWhiteSpace(tag) ? "All" : tag;
    }

    [RelayCommand]
    private void SelectEngineFilter(string engine)
    {
        SelectedEngineFilter = string.IsNullOrWhiteSpace(engine) ? "All" : engine;
    }

    [RelayCommand]
    private async Task InstallPackAsync(string packId)
    {
        if (IsBusy || string.IsNullOrWhiteSpace(packId))
        {
            return;
        }

        IsBusy = true;
        ErrorMessage = string.Empty;
        StatusMessage = $"Installing pack '{packId}'...";
        try
        {
            var res = await _ipc.InstallWorkshopAsync(new WorkshopInstallRequestDto { PackId = packId });
            if (res is null || !res.Success)
            {
                ErrorMessage = res?.ErrorMessage ?? "Pack install failed.";
                return;
            }

            StatusMessage = res.Message ?? $"Installed pack '{packId}'.";
            WorkshopChanged?.Invoke();
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }

        await LoadIndexCoreAsync(refresh: false);
    }

    [RelayCommand]
    private async Task InstallRuleAsync(string ruleId)
    {
        if (IsBusy || string.IsNullOrWhiteSpace(ruleId))
        {
            return;
        }

        IsBusy = true;
        ErrorMessage = string.Empty;
        StatusMessage = $"Installing rule '{ruleId}'...";
        try
        {
            var res = await _ipc.InstallWorkshopAsync(new WorkshopInstallRequestDto { RuleId = ruleId });
            if (res is null || !res.Success)
            {
                ErrorMessage = res?.ErrorMessage ?? "Rule install failed.";
                return;
            }

            StatusMessage = res.Message ?? $"Installed rule '{ruleId}'.";
            WorkshopChanged?.Invoke();
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }

        await LoadIndexCoreAsync(refresh: false);
    }

    [RelayCommand]
    private async Task UninstallRuleAsync(string ruleId)
    {
        if (IsBusy || string.IsNullOrWhiteSpace(ruleId))
        {
            return;
        }

        IsBusy = true;
        ErrorMessage = string.Empty;
        StatusMessage = $"Uninstalling rule '{ruleId}'...";
        try
        {
            var res = await _ipc.UninstallWorkshopRuleAsync(ruleId);
            if (res is null || !res.Success)
            {
                ErrorMessage = res?.ErrorMessage ?? "Uninstall failed.";
                return;
            }

            StatusMessage = res.Message ?? $"Uninstalled '{ruleId}'.";
            WorkshopChanged?.Invoke();
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }

        await LoadIndexCoreAsync(refresh: false);
    }

    [RelayCommand]
    private async Task UpdateAllAsync()
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;
        ErrorMessage = string.Empty;
        StatusMessage = LocalizationService.Instance["Workshop_UpdatingAll"];
        try
        {
            var res = await _ipc.UpdateAllWorkshopAsync();
            if (res is null || !res.Success)
            {
                ErrorMessage = res?.ErrorMessage ?? "Update failed.";
                return;
            }

            StatusMessage = res.Message ?? "All Workshop rules updated.";
            WorkshopChanged?.Invoke();
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }

        await LoadIndexCoreAsync(refresh: false);
    }

    private void ApplyFilter()
    {
        var query = SearchQuery.Trim();
        FilteredRules.Clear();

        foreach (var r in _allRules)
        {
            if (!string.Equals(SelectedTag, "All", StringComparison.OrdinalIgnoreCase) &&
                !r.Tags.Any(t => string.Equals(t, SelectedTag, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (!string.Equals(SelectedEngineFilter, "All", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(r.Engine.ToString(), SelectedEngineFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(query) &&
                !r.Id.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !r.Title.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !r.Description.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                !r.PoolKeys.Any(p => p.Contains(query, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            FilteredRules.Add(new WorkshopRuleItemViewModel(r));
        }
    }
}
