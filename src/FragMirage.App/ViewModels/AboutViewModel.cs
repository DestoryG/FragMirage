using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.App.Services;

namespace FragMirage.App.ViewModels;

public sealed record UpdateChannelChoice(UpdateChannel Value, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed partial class AboutViewModel : ObservableObject, IDisposable
{
    private readonly GitHubUpdateService _updateService = new();

    [ObservableProperty] private string _currentVersion = FormatDisplayVersion(GitHubUpdateService.GetCurrentVersionString());
    [ObservableProperty] private UpdateChannel _selectedChannel = GitHubUpdateService.IsNightlyBuild() ? UpdateChannel.Nightly : UpdateChannel.Release;
    [ObservableProperty] private bool _isChecking;
    [ObservableProperty] private string _updateStatusMessage = string.Empty;
    [ObservableProperty] private string _releaseNotes = string.Empty;
    [ObservableProperty] private string _releaseDownloadUrl = string.Empty;
    [ObservableProperty] private bool _hasReleaseDownloadUrl;
    [ObservableProperty] private bool _hasReleaseNotes;

    public ObservableCollection<UpdateChannelChoice> ChannelChoices { get; } = [];

    public UpdateChannelChoice? SelectedChannelChoice
    {
        get => ChannelChoices.FirstOrDefault(c => c.Value == SelectedChannel);
        set
        {
            if (value is not null && SelectedChannel != value.Value)
            {
                SelectedChannel = value.Value;
            }
        }
    }

    public AboutViewModel()
    {
        RebuildLocalizedChoices();
        LocalizationService.Instance.LanguageChanged += _ => RebuildLocalizedChoices();
    }

    partial void OnSelectedChannelChanged(UpdateChannel value)
        => OnPropertyChanged(nameof(SelectedChannelChoice));

    private void RebuildLocalizedChoices()
    {
        var loc = LocalizationService.Instance;
        ChannelChoices.Clear();
        ChannelChoices.Add(new UpdateChannelChoice(UpdateChannel.Release, loc["About_ChannelRelease"]));
        ChannelChoices.Add(new UpdateChannelChoice(UpdateChannel.Nightly, loc["About_ChannelNightly"]));
        OnPropertyChanged(nameof(SelectedChannelChoice));
    }

    [RelayCommand]
    public async Task CheckForUpdatesAsync()
    {
        if (IsChecking)
        {
            return;
        }

        var loc = LocalizationService.Instance;
        IsChecking = true;
        UpdateStatusMessage = loc["About_Checking"];
        ReleaseNotes = string.Empty;
        ReleaseDownloadUrl = string.Empty;
        HasReleaseNotes = false;
        HasReleaseDownloadUrl = false;

        try
        {
            var res = await _updateService.CheckForUpdatesAsync(SelectedChannel);
            if (!res.Success)
            {
                UpdateStatusMessage = $"{loc["About_CheckFailed"]}{res.ErrorMessage}";
                return;
            }

            if (res.NotFound)
            {
                UpdateStatusMessage = loc["About_NoReleaseFound"];
                return;
            }

            var publishedSuffix = res.PublishedAt is { } dt
                ? $" ({dt.ToLocalTime():yyyy-MM-dd HH:mm})"
                : string.Empty;

            if (res.HasUpdate)
            {
                UpdateStatusMessage = $"{loc["About_UpdateAvailable"]}{res.ReleaseTitle}{publishedSuffix}";
            }
            else
            {
                UpdateStatusMessage = $"{loc["About_UpToDate"]} ({res.LatestTag}{publishedSuffix})";
            }

            if (!string.IsNullOrWhiteSpace(res.ReleaseUrl))
            {
                ReleaseDownloadUrl = res.ReleaseUrl;
                HasReleaseDownloadUrl = true;
            }

            if (!string.IsNullOrWhiteSpace(res.ReleaseNotes))
            {
                ReleaseNotes = res.ReleaseNotes;
                HasReleaseNotes = true;
            }
        }
        finally
        {
            IsChecking = false;
        }
    }

    [RelayCommand]
    private void OpenMainRepo() => OpenExternalUrl(GitHubUpdateService.MainRepoUrl);

    [RelayCommand]
    private void OpenCommunityRepo() => OpenExternalUrl(GitHubUpdateService.CommunityRepoUrl);

    [RelayCommand]
    private void OpenReleaseDownload()
    {
        if (!string.IsNullOrWhiteSpace(ReleaseDownloadUrl))
        {
            OpenExternalUrl(ReleaseDownloadUrl);
        }
    }

    private static void OpenExternalUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = url,
                UseShellExecute = true
            });
        }
        catch
        {
            // Ignore shell launch failures
        }
    }

    private static string FormatDisplayVersion(string raw)
        => raw.Length > 0 && char.IsAsciiDigit(raw[0]) ? $"v{raw}" : raw;

    public void Dispose() => _updateService.Dispose();
}
