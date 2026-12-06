using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.Contracts.Ipc;

namespace FragMirage.App.ViewModels;

public sealed record TelemetryRow(
    string TimeText,
    string KindText,
    string DomainText,
    string SummaryText,
    string RuleIdText);

public sealed partial class TelemetryViewModel : ObservableObject
{
    private const int MaxEntries = 500;
    private readonly List<TelemetryRow> _backingLog = [];

    [ObservableProperty] private string _filterText = string.Empty;
    [ObservableProperty] private bool _isPaused;

    public TelemetryViewModel()
    {
        Services.LocalizationService.Instance.LanguageChanged += _ => OnPropertyChanged(nameof(PauseButtonText));
    }

    public ObservableCollection<TelemetryRow> VisibleRows { get; } = [];

    public string PauseButtonText => IsPaused
        ? Services.LocalizationService.Instance["Telemetry_Resume"]
        : Services.LocalizationService.Instance["Telemetry_Pause"];

    partial void OnIsPausedChanged(bool value) => OnPropertyChanged(nameof(PauseButtonText));
    partial void OnFilterTextChanged(string value) => RebuildFilteredView();

    public void AppendBatch(IReadOnlyList<TelemetryEventDto> events)
    {
        if (IsPaused || events.Count == 0)
        {
            return;
        }

        foreach (var evt in events)
        {
            var row = FormatRow(evt);
            _backingLog.Insert(0, row);
            if (_backingLog.Count > MaxEntries)
            {
                _backingLog.RemoveAt(_backingLog.Count - 1);
            }

            if (MatchesFilter(row))
            {
                VisibleRows.Insert(0, row);
                if (VisibleRows.Count > MaxEntries)
                {
                    VisibleRows.RemoveAt(VisibleRows.Count - 1);
                }
            }
        }
    }

    [RelayCommand]
    private void TogglePause() => IsPaused = !IsPaused;

    [RelayCommand]
    private void ClearLogs()
    {
        _backingLog.Clear();
        VisibleRows.Clear();
    }

    private void RebuildFilteredView()
    {
        VisibleRows.Clear();
        foreach (var row in _backingLog)
        {
            if (MatchesFilter(row))
            {
                VisibleRows.Add(row);
            }
        }
    }

    private bool MatchesFilter(TelemetryRow row)
    {
        if (string.IsNullOrWhiteSpace(FilterText))
        {
            return true;
        }

        var q = FilterText.Trim();
        return row.DomainText.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               row.SummaryText.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               row.RuleIdText.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               row.KindText.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private static TelemetryRow FormatRow(TelemetryEventDto evt)
    {
        var time = evt.Timestamp.ToLocalTime().ToString("HH:mm:ss.fff");
        var domain = evt.Domain ?? "-";
        var ruleId = evt.RuleId ?? "-";

        string summary;
        if (!string.IsNullOrWhiteSpace(evt.Message))
        {
            summary = evt.Message;
        }
        else
        {
            var enginePart = evt.Engine.HasValue ? evt.Engine.Value.ToString() : "Direct";
            var strategyPart = evt.Strategy.HasValue ? $":{evt.Strategy.Value}" : string.Empty;
            var ipPart = !string.IsNullOrWhiteSpace(evt.TargetIp) ? $" -> {evt.TargetIp}" : string.Empty;
            var rttPart = evt.RttMs.HasValue ? $" ({evt.RttMs.Value:F1}ms)" : string.Empty;
            summary = $"{enginePart}{strategyPart}{ipPart}{rttPart}";
        }

        return new TelemetryRow(time, evt.Kind.ToString(), domain, summary, ruleId);
    }
}
