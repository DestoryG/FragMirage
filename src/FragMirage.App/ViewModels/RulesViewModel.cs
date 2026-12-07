using System.Collections.ObjectModel;
using System.Net;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FragMirage.App.Services;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;

namespace FragMirage.App.ViewModels;

public sealed partial class RulesViewModel : ObservableObject
{
    private readonly DaemonIpcClient _ipc;
    private readonly LocalRulesStore _localStore;
    private readonly GeositeImporterService _geositeImporter;
    private List<RuleDocument> _allRules = [];

    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private string _selectedTag = "All";
    [ObservableProperty] private RuleDocument? _selectedRule;
    [ObservableProperty] private bool _isDetailOpen;
    [ObservableProperty] private bool _isCreatingNewRule;
    [ObservableProperty] private string _manifestUrl = "https://raw.githubusercontent.com/fragmirage/rules/main/manifest.json";
    [ObservableProperty] private string _statusMessage = string.Empty;
    [ObservableProperty] private string _validationError = string.Empty;
    [ObservableProperty] private bool _isAutoTuning;
    [ObservableProperty] private string _autoTuneStatusMessage = string.Empty;

    // Editable fields for both Create New Rule and Edit Existing Rule
    [ObservableProperty] private string _editId = string.Empty;
    [ObservableProperty] private string _editTitle = string.Empty;
    [ObservableProperty] private string _editMutexGroup = string.Empty;
    [ObservableProperty] private string _editWarning = string.Empty;
    [ObservableProperty] private bool _editCaptureHttp80;
    [ObservableProperty] private string _editTagsText = string.Empty;
    [ObservableProperty] private string _editDomainsText = string.Empty;
    [ObservableProperty] private string _editGeositeCodesText = string.Empty;
    [ObservableProperty] private string _geositeImportCode = string.Empty;
    [ObservableProperty] private bool _isImportingGeosite;
    [ObservableProperty] private string _geositeImportStatus = string.Empty;
    [ObservableProperty] private string _editProcessesText = string.Empty;
    [ObservableProperty] private bool _editEnabled = true;
    [ObservableProperty] private int _editPriority = 150;
    [ObservableProperty] private ConnectionEngine _editEngine = ConnectionEngine.Frag;
    [ObservableProperty] private FragStrategy _editFragStrategy = FragStrategy.L3_TcpDisorderSni;
    [ObservableProperty] private FakePacketMode _editFakePacketMode = FakePacketMode.BadSum;
    [ObservableProperty] private bool _editFallbackToMirage = true;
    [ObservableProperty] private string _editSniOverride = string.Empty;
    [ObservableProperty] private string _editAllowedCertDomainsText = string.Empty;
    [ObservableProperty] private bool _editVerifyUpstreamCert = true;
    [ObservableProperty] private QuicPolicy _editQuicPolicy = QuicPolicy.RejectIcmp;
    [ObservableProperty] private bool _editIpOptEnabled;
    [ObservableProperty] private IpOptimizationProvider _editIpOptProvider = IpOptimizationProvider.None;
    [ObservableProperty] private string _editPoolKey = string.Empty;
    [ObservableProperty] private string _editProbeCname = string.Empty;
    [ObservableProperty] private string _editStaticFallbackIpsText = string.Empty;

    public event Action? RulesChanged;

    public RulesViewModel(
        DaemonIpcClient ipc,
        LocalRulesStore? localStore = null,
        GeositeImporterService? geositeImporter = null)
    {
        _ipc = ipc;
        _localStore = localStore ?? new LocalRulesStore();
        _geositeImporter = geositeImporter ?? new GeositeImporterService();
        LocalizationService.Instance.LanguageChanged += _ =>
        {
            OnPropertyChanged(nameof(EditorHeaderText));
            OnPropertyChanged(nameof(SaveButtonText));
            RebuildLocalizedEnumChoices();
            OnPropertyChanged(nameof(SelectedIpOptProviderHint));
            OnPropertyChanged(nameof(StaticIpsFieldLabel));
        };

        RebuildLocalizedEnumChoices();
    }

    public ObservableCollection<RuleDocument> FilteredRules { get; } = [];
    public ObservableCollection<string> AvailableTags { get; } = ["All"];
    public ObservableCollection<string> AvailablePoolKeys { get; } = [];

    public void SyncAvailablePoolKeys(IEnumerable<string> poolKeys)
    {
        var merged = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var k in poolKeys)
        {
            if (!string.IsNullOrWhiteSpace(k))
            {
                merged.Add(k.Trim());
            }
        }

        if (!string.IsNullOrWhiteSpace(EditPoolKey))
        {
            merged.Add(EditPoolKey.Trim());
        }

        var sorted = merged.OrderBy(static k => k, StringComparer.OrdinalIgnoreCase).ToArray();
        var current = EditPoolKey;

        AvailablePoolKeys.Clear();
        foreach (var key in sorted)
        {
            AvailablePoolKeys.Add(key);
        }

        if (!string.IsNullOrWhiteSpace(current) && AvailablePoolKeys.Contains(current))
        {
            EditPoolKey = current;
        }
    }

    public IReadOnlyList<string> PopularGeositeCodes { get; } = GeositeImporterService.PopularGeositeCodes;
    public IReadOnlyList<string> QuickGeositeChips { get; } = ["wikipedia", "github", "pixiv", "ehentai", "discord", "reddit"];

    public IReadOnlyList<ConnectionEngine> EngineChoices { get; } = Enum.GetValues<ConnectionEngine>();
    public ObservableCollection<FragStrategyChoice> FragStrategyChoices { get; } = [];
    public ObservableCollection<FakePacketModeChoice> FakePacketModeChoices { get; } = [];
    public ObservableCollection<QuicPolicyChoice> QuicPolicyChoices { get; } = [];
    public ObservableCollection<IpOptProviderChoice> IpOptProviderChoices { get; } = [];

    public FragStrategyChoice? SelectedFragStrategyChoice
    {
        get => FragStrategyChoices.FirstOrDefault(c => c.Value == EditFragStrategy);
        set
        {
            if (value is not null && EditFragStrategy != value.Value)
            {
                EditFragStrategy = value.Value;
            }
        }
    }

    public FakePacketModeChoice? SelectedFakePacketModeChoice
    {
        get => FakePacketModeChoices.FirstOrDefault(c => c.Value == EditFakePacketMode);
        set
        {
            if (value is not null && EditFakePacketMode != value.Value)
            {
                EditFakePacketMode = value.Value;
            }
        }
    }

    public QuicPolicyChoice? SelectedQuicPolicyChoice
    {
        get => QuicPolicyChoices.FirstOrDefault(c => c.Value == EditQuicPolicy);
        set
        {
            if (value is not null && EditQuicPolicy != value.Value)
            {
                EditQuicPolicy = value.Value;
            }
        }
    }

    public bool IsL4FragSelected => EditFragStrategy == FragStrategy.L4_FakePacketDisorder;

    partial void OnEditFragStrategyChanged(FragStrategy value)
    {
        OnPropertyChanged(nameof(SelectedFragStrategyChoice));
        OnPropertyChanged(nameof(IsL4FragSelected));
    }

    partial void OnEditFakePacketModeChanged(FakePacketMode value)
        => OnPropertyChanged(nameof(SelectedFakePacketModeChoice));

    partial void OnEditQuicPolicyChanged(QuicPolicy value)
        => OnPropertyChanged(nameof(SelectedQuicPolicyChoice));

    public IpOptProviderChoice? SelectedIpOptProviderChoice
    {
        get => IpOptProviderChoices.FirstOrDefault(c => c.Value == EditIpOptProvider);
        set
        {
            if (value is not null && EditIpOptProvider != value.Value)
            {
                EditIpOptProvider = value.Value;
            }
        }
    }

    public bool ShowPoolKeyField => EditIpOptProvider != IpOptimizationProvider.None;
    public bool ShowProbeDomainField => EditIpOptProvider is IpOptimizationProvider.CidrAnycast
        or IpOptimizationProvider.GeoDnsEcs
        or IpOptimizationProvider.CleanDoh;
    public bool ShowStaticIpsField => EditIpOptProvider != IpOptimizationProvider.None;

    public string SelectedIpOptProviderHint => EditIpOptProvider switch
    {
        IpOptimizationProvider.CidrAnycast => LocalizationService.Instance["Rules_IpOptHint_CidrAnycast"],
        IpOptimizationProvider.GeoDnsEcs => LocalizationService.Instance["Rules_IpOptHint_GeoDnsEcs"],
        IpOptimizationProvider.CleanDoh => LocalizationService.Instance["Rules_IpOptHint_CleanDoh"],
        IpOptimizationProvider.Static => LocalizationService.Instance["Rules_IpOptHint_Static"],
        _ => LocalizationService.Instance["Rules_IpOptHint_None"]
    };

    public string StaticIpsFieldLabel => EditIpOptProvider == IpOptimizationProvider.Static
        ? LocalizationService.Instance["Rules_StaticOnlyIps"]
        : LocalizationService.Instance["Rules_StaticFallbackIps"];

    partial void OnEditIpOptProviderChanged(IpOptimizationProvider value)
    {
        OnPropertyChanged(nameof(SelectedIpOptProviderChoice));
        OnPropertyChanged(nameof(ShowPoolKeyField));
        OnPropertyChanged(nameof(ShowProbeDomainField));
        OnPropertyChanged(nameof(ShowStaticIpsField));
        OnPropertyChanged(nameof(SelectedIpOptProviderHint));
        OnPropertyChanged(nameof(StaticIpsFieldLabel));
    }

    private void RebuildLocalizedEnumChoices()
    {
        var loc = LocalizationService.Instance;

        FragStrategyChoices.Clear();
        FragStrategyChoices.Add(new FragStrategyChoice(FragStrategy.L1_TlsRecordSplit, loc["Rules_FragStrategy_L1"]));
        FragStrategyChoices.Add(new FragStrategyChoice(FragStrategy.L1_MultiRecordChunk, loc["Rules_FragStrategy_L1Multi"]));
        FragStrategyChoices.Add(new FragStrategyChoice(FragStrategy.L2_TcpSplitSni, loc["Rules_FragStrategy_L2"]));
        FragStrategyChoices.Add(new FragStrategyChoice(FragStrategy.L3_TcpDisorderSni, loc["Rules_FragStrategy_L3"]));
        FragStrategyChoices.Add(new FragStrategyChoice(FragStrategy.L4_FakePacketDisorder, loc["Rules_FragStrategy_L4"]));
        OnPropertyChanged(nameof(SelectedFragStrategyChoice));

        FakePacketModeChoices.Clear();
        FakePacketModeChoices.Add(new FakePacketModeChoice(FakePacketMode.AutoTtl, loc["Rules_FakePacketMode_AutoTtl"]));
        FakePacketModeChoices.Add(new FakePacketModeChoice(FakePacketMode.BadSum, loc["Rules_FakePacketMode_BadSum"]));
        FakePacketModeChoices.Add(new FakePacketModeChoice(FakePacketMode.WrongSeq, loc["Rules_FakePacketMode_WrongSeq"]));
        FakePacketModeChoices.Add(new FakePacketModeChoice(FakePacketMode.Md5Sig, loc["Rules_FakePacketMode_Md5Sig"]));
        OnPropertyChanged(nameof(SelectedFakePacketModeChoice));

        QuicPolicyChoices.Clear();
        QuicPolicyChoices.Add(new QuicPolicyChoice(QuicPolicy.RejectIcmp, loc["Rules_QuicPolicy_RejectIcmp"]));
        QuicPolicyChoices.Add(new QuicPolicyChoice(QuicPolicy.Pass, loc["Rules_QuicPolicy_Pass"]));
        QuicPolicyChoices.Add(new QuicPolicyChoice(QuicPolicy.FragInitial, loc["Rules_QuicPolicy_FragInitial"]));
        OnPropertyChanged(nameof(SelectedQuicPolicyChoice));

        IpOptProviderChoices.Clear();
        IpOptProviderChoices.Add(new IpOptProviderChoice(IpOptimizationProvider.None, loc["Rules_IpOptProvider_None"]));
        IpOptProviderChoices.Add(new IpOptProviderChoice(IpOptimizationProvider.CidrAnycast, loc["Rules_IpOptProvider_CidrAnycast"]));
        IpOptProviderChoices.Add(new IpOptProviderChoice(IpOptimizationProvider.GeoDnsEcs, loc["Rules_IpOptProvider_GeoDnsEcs"]));
        IpOptProviderChoices.Add(new IpOptProviderChoice(IpOptimizationProvider.CleanDoh, loc["Rules_IpOptProvider_CleanDoh"]));
        IpOptProviderChoices.Add(new IpOptProviderChoice(IpOptimizationProvider.Static, loc["Rules_IpOptProvider_Static"]));
        OnPropertyChanged(nameof(SelectedIpOptProviderChoice));
    }

    public bool IsFragSelected => EditEngine == ConnectionEngine.Frag;
    public bool IsMirageSelected => EditEngine == ConnectionEngine.Mirage;
    public bool CanResetExisting => !IsCreatingNewRule && SelectedRule is not null;
    public bool HasValidationError => !string.IsNullOrEmpty(ValidationError);
    public bool HasRuleWarning => !string.IsNullOrWhiteSpace(EditWarning);
    public bool HasGeositeImportStatus => !string.IsNullOrEmpty(GeositeImportStatus);

    public string EditorHeaderText => IsCreatingNewRule
        ? LocalizationService.Instance["Rules_NewRuleHeader"]
        : EditId;

    public string SaveButtonText => IsCreatingNewRule
        ? LocalizationService.Instance["Rules_CreateSave"]
        : LocalizationService.Instance["Rules_SaveOverride"];

    partial void OnSearchQueryChanged(string value) => ApplyFilter();
    partial void OnSelectedTagChanged(string value) => ApplyFilter();
    partial void OnValidationErrorChanged(string value) => OnPropertyChanged(nameof(HasValidationError));
    partial void OnEditWarningChanged(string value) => OnPropertyChanged(nameof(HasRuleWarning));
    partial void OnGeositeImportStatusChanged(string value) => OnPropertyChanged(nameof(HasGeositeImportStatus));

    partial void OnIsCreatingNewRuleChanged(bool value)
    {
        OnPropertyChanged(nameof(EditorHeaderText));
        OnPropertyChanged(nameof(SaveButtonText));
        OnPropertyChanged(nameof(CanResetExisting));
    }

    partial void OnEditIdChanged(string value) => OnPropertyChanged(nameof(EditorHeaderText));

    partial void OnEditEngineChanged(ConnectionEngine value)
    {
        OnPropertyChanged(nameof(IsFragSelected));
        OnPropertyChanged(nameof(IsMirageSelected));
    }

    partial void OnSelectedRuleChanged(RuleDocument? value)
    {
        if (value is null)
        {
            if (!IsCreatingNewRule)
            {
                IsDetailOpen = false;
            }

            OnPropertyChanged(nameof(CanResetExisting));
            return;
        }

        IsCreatingNewRule = false;
        ValidationError = string.Empty;
        AutoTuneStatusMessage = string.Empty;

        var meta = value.Metadata ?? new RuleMetadata();
        var match = value.Match ?? new RuleMatch();
        var conn = value.Connection ?? new ConnectionConfig();
        var frag = conn.FragOptions ?? new FragOptions();
        var mirage = conn.MirageOptions ?? new MirageOptions();
        var ipOpt = value.IpOptimization ?? new IpOptimizationConfig();

        EditId = value.Id ?? string.Empty;
        EditTitle = meta.Title ?? string.Empty;
        EditMutexGroup = value.MutexGroup ?? string.Empty;
        EditWarning = meta.Warning ?? string.Empty;
        EditCaptureHttp80 = match.CaptureHttp80;
        EditTagsText = string.Join(", ", meta.Tags ?? []);
        EditDomainsText = string.Join(Environment.NewLine, match.Domains ?? []);
        EditGeositeCodesText = string.Join(", ", match.GeositeCodes ?? []);
        GeositeImportCode = string.Empty;
        GeositeImportStatus = string.Empty;
        EditProcessesText = string.Join(", ", match.Processes ?? []);
        EditEnabled = value.Enabled;
        EditPriority = value.Priority;
        EditEngine = conn.Engine;
        EditFragStrategy = frag.LockedStrategy;
        EditFakePacketMode = frag.FakePacketMode;
        EditFallbackToMirage = frag.FallbackToMirage;
        EditSniOverride = mirage.SniOverride ?? string.Empty;
        EditAllowedCertDomainsText = string.Join(", ", mirage.AllowedCertDomains ?? []);
        EditVerifyUpstreamCert = mirage.VerifyUpstreamCert;
        EditQuicPolicy = value.QuicPolicy;
        EditIpOptEnabled = ipOpt.Enabled;
        EditIpOptProvider = ipOpt.Provider;
        var poolKey = ipOpt.PoolKey ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(poolKey) &&
            !AvailablePoolKeys.Any(k => string.Equals(k, poolKey, StringComparison.OrdinalIgnoreCase)))
        {
            AvailablePoolKeys.Add(poolKey);
        }

        EditPoolKey = poolKey;
        EditProbeCname = ipOpt.ProbeCname ?? string.Empty;
        EditStaticFallbackIpsText = string.Join(", ", ipOpt.StaticFallbackIps ?? []);

        IsDetailOpen = true;
        OnPropertyChanged(nameof(CanResetExisting));
    }

    [RelayCommand]
    public void StartNewRule()
    {
        SelectedRule = null;
        IsCreatingNewRule = true;
        ValidationError = string.Empty;
        AutoTuneStatusMessage = string.Empty;

        EditId = GenerateNextRuleId();
        EditTitle = string.Empty;
        EditMutexGroup = string.Empty;
        EditWarning = string.Empty;
        EditCaptureHttp80 = false;
        EditTagsText = "custom";
        EditDomainsText = string.Empty;
        EditGeositeCodesText = string.Empty;
        GeositeImportCode = string.Empty;
        GeositeImportStatus = string.Empty;
        EditProcessesText = string.Empty;
        EditEnabled = true;
        EditPriority = 150;
        EditEngine = ConnectionEngine.Frag;
        EditFragStrategy = FragStrategy.L3_TcpDisorderSni;
        EditFakePacketMode = FakePacketMode.BadSum;
        EditFallbackToMirage = true;
        EditSniOverride = string.Empty;
        EditAllowedCertDomainsText = string.Empty;
        EditVerifyUpstreamCert = true;
        EditQuicPolicy = QuicPolicy.RejectIcmp;
        EditIpOptEnabled = false;
        EditIpOptProvider = IpOptimizationProvider.None;
        EditPoolKey = string.Empty;
        EditProbeCname = string.Empty;
        EditStaticFallbackIpsText = string.Empty;

        IsDetailOpen = true;
    }

    [RelayCommand]
    public async Task ImportGeositeDomainsAsync(string? codeOverride = null)
    {
        if (IsImportingGeosite)
        {
            return;
        }

        var targetCode = !string.IsNullOrWhiteSpace(codeOverride)
            ? codeOverride.Trim()
            : GeositeImportCode.Trim();

        if (string.IsNullOrWhiteSpace(targetCode))
        {
            GeositeImportStatus = LocalizationService.Instance["Rules_GeositeImportEmpty"];
            return;
        }

        GeositeImportCode = targetCode;
        IsImportingGeosite = true;
        GeositeImportStatus = string.Format(LocalizationService.Instance["Rules_GeositeImporting"], targetCode);

        try
        {
            var result = await _geositeImporter.FetchDomainsAsync(targetCode);
            if (!result.Success)
            {
                GeositeImportStatus = result.ErrorMessage ?? $"Failed to import geosite '{targetCode}'.";
                return;
            }

            var existing = ParseTokens(EditDomainsText);
            var merged = new List<string>(existing.Length + result.Domains.Count);
            var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var d in existing)
            {
                if (dedup.Add(d))
                {
                    merged.Add(d);
                }
            }

            var addedCount = 0;
            foreach (var d in result.Domains)
            {
                if (dedup.Add(d))
                {
                    merged.Add(d);
                    addedCount++;
                }
            }

            EditDomainsText = string.Join(Environment.NewLine, merged);

            if (string.IsNullOrWhiteSpace(EditTitle))
            {
                EditTitle = char.ToUpperInvariant(result.Code[0]) + result.Code[1..];
            }

            var tags = ParseTokens(EditTagsText).ToList();
            if (!tags.Contains(result.Code, StringComparer.OrdinalIgnoreCase))
            {
                tags.Add(result.Code);
                EditTagsText = string.Join(", ", tags);
            }

            GeositeImportStatus = string.Format(
                LocalizationService.Instance["Rules_GeositeImportSuccess"],
                result.Code,
                addedCount,
                result.Domains.Count,
                result.SkippedRegexpCount);
        }
        catch (Exception ex)
        {
            GeositeImportStatus = $"Geosite import error: {ex.Message}";
        }
        finally
        {
            IsImportingGeosite = false;
        }
    }

    [RelayCommand]
    private void ApplyPreset(string presetKey)
    {
        ValidationError = string.Empty;
        switch (presetKey)
        {
            case "Cloudflare":
                EditTitle = string.IsNullOrWhiteSpace(EditTitle) ? "Custom Cloudflare Site" : EditTitle;
                EditTagsText = "custom, cloudflare";
                EditEngine = ConnectionEngine.Frag;
                EditFragStrategy = FragStrategy.L3_TcpDisorderSni;
                EditFakePacketMode = FakePacketMode.BadSum;
                EditQuicPolicy = QuicPolicy.RejectIcmp;
                EditIpOptEnabled = true;
                EditIpOptProvider = IpOptimizationProvider.CidrAnycast;
                EditPoolKey = "cloudflare_anycast_edge";
                EditProbeCname = string.Empty;
                break;

            case "Fastly":
                EditTitle = string.IsNullOrWhiteSpace(EditTitle) ? "Custom Fastly Site" : EditTitle;
                EditTagsText = "custom, fastly";
                EditEngine = ConnectionEngine.Frag;
                EditFragStrategy = FragStrategy.L2_TcpSplitSni;
                EditFakePacketMode = FakePacketMode.BadSum;
                EditQuicPolicy = QuicPolicy.RejectIcmp;
                EditIpOptEnabled = true;
                EditIpOptProvider = IpOptimizationProvider.CidrAnycast;
                EditPoolKey = "fastly_github_edge";
                EditProbeCname = string.Empty;
                break;

            case "Akamai":
                EditTitle = string.IsNullOrWhiteSpace(EditTitle) ? "Custom Akamai Site" : EditTitle;
                EditTagsText = "custom, akamai";
                EditEngine = ConnectionEngine.Mirage;
                EditSniOverride = string.Empty;
                EditVerifyUpstreamCert = true;
                EditQuicPolicy = QuicPolicy.RejectIcmp;
                EditIpOptEnabled = true;
                EditIpOptProvider = IpOptimizationProvider.GeoDnsEcs;
                EditPoolKey = "akamai_steam_edge";
                EditProbeCname = "steamcommunity-a.akamaihd.net";
                break;

            case "CloudFront":
                EditTitle = string.IsNullOrWhiteSpace(EditTitle) ? "Custom CloudFront Site" : EditTitle;
                EditTagsText = "custom, cloudfront";
                EditEngine = ConnectionEngine.Frag;
                EditFragStrategy = FragStrategy.L3_TcpDisorderSni;
                EditFakePacketMode = FakePacketMode.BadSum;
                EditQuicPolicy = QuicPolicy.FragInitial;
                EditIpOptEnabled = true;
                EditIpOptProvider = IpOptimizationProvider.GeoDnsEcs;
                EditPoolKey = "cloudfront_global_edge";
                EditProbeCname = "d111111abcdef8.cloudfront.net";
                break;
        }
    }

    [RelayCommand]
    public async Task RefreshRulesAsync()
    {
        try
        {
            var localRules = await _localStore.LoadRulesAsync();
            _allRules = localRules.ToList();
            RebuildTags();
            ApplyFilter();
            StatusMessage = $"Loaded {_allRules.Count} rule(s) from local JSON.";

            try
            {
                var daemonRules = await _ipc.GetRulesAsync();
                if (daemonRules.Count > 0)
                {
                    _allRules = daemonRules.ToList();
                    RebuildTags();
                    ApplyFilter();
                    StatusMessage = $"Loaded {_allRules.Count} rule(s) (Daemon live).";
                }
            }
            catch
            {
                // Daemon offline: keep local JSON rules cleanly
            }
        }
        catch (Exception ex)
        {
            StatusMessage = $"Failed to load rules: {ex.Message}";
        }
    }

    [RelayCommand]
    private void SelectTag(string tag)
    {
        SelectedTag = tag;
    }

    [RelayCommand]
    private void CloseDetail()
    {
        IsCreatingNewRule = false;
        SelectedRule = null;
        ValidationError = string.Empty;
        IsDetailOpen = false;
    }

    [RelayCommand]
    public async Task SaveSelectedRuleAsync()
    {
        ValidationError = string.Empty;

        var id = EditId.Trim();
        if (!IsValidRuleId(id))
        {
            ValidationError = "Rule ID must be non-empty ASCII letters, digits, '_' or '-' (e.g. rule_0007).";
            return;
        }

        if (IsCreatingNewRule && _allRules.Any(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase)))
        {
            ValidationError = $"Rule ID '{id}' already exists. Choose a different ID.";
            return;
        }

        var domains = ParseTokens(EditDomainsText);
        var geositeCodes = ParseTokens(EditGeositeCodesText);
        if (domains.Length == 0 && geositeCodes.Length == 0)
        {
            ValidationError = "Please enter at least one match domain (e.g. example.com or *.example.com) or geosite code.";
            return;
        }

        var fallbackIps = ParseTokens(EditStaticFallbackIpsText);
        foreach (var rawIp in fallbackIps)
        {
            if (!IPAddress.TryParse(rawIp, out _))
            {
                ValidationError = $"Invalid fallback IP address: '{rawIp}'.";
                return;
            }
        }

        var tags = ParseTokens(EditTagsText);
        var processes = ParseTokens(EditProcessesText);
        var allowedCertDomains = ParseTokens(EditAllowedCertDomainsText);
        var fallbackTitle = domains.Length > 0 ? domains[0] : geositeCodes[0];
        var title = string.IsNullOrWhiteSpace(EditTitle) ? fallbackTitle : EditTitle.Trim();

        var existing = IsCreatingNewRule ? null : SelectedRule;
        var baseMeta = existing?.Metadata ?? new RuleMetadata();
        var baseFrag = existing?.Connection?.FragOptions ?? new FragOptions();
        var baseMirage = existing?.Connection?.MirageOptions ?? new MirageOptions();

        var ruleToSave = new RuleDocument
        {
            SchemaVersion = existing?.SchemaVersion ?? 1,
            Id = id,
            Priority = EditPriority,
            Enabled = EditEnabled,
            MutexGroup = string.IsNullOrWhiteSpace(EditMutexGroup) ? null : EditMutexGroup.Trim(),
            Metadata = baseMeta with
            {
                Title = title,
                Tags = tags,
                Author = IsCreatingNewRule ? "user" : (existing?.Metadata?.Author ?? "user"),
                Warning = string.IsNullOrWhiteSpace(EditWarning) ? null : EditWarning.Trim(),
                UpdatedAt = DateTimeOffset.UtcNow
            },
            Dependencies = existing?.Dependencies,
            Match = new RuleMatch
            {
                Domains = domains,
                GeositeCodes = geositeCodes,
                Processes = processes,
                CaptureHttp80 = EditCaptureHttp80
            },
            QuicPolicy = EditQuicPolicy,
            IpOptimization = new IpOptimizationConfig
            {
                Enabled = EditIpOptEnabled,
                Provider = EditIpOptEnabled ? EditIpOptProvider : IpOptimizationProvider.None,
                PoolKey = EditPoolKey.Trim(),
                ProbeCname = string.IsNullOrWhiteSpace(EditProbeCname) ? null : EditProbeCname.Trim(),
                StaticFallbackIps = fallbackIps
            },
            Connection = new ConnectionConfig
            {
                Engine = EditEngine,
                FragOptions = baseFrag with
                {
                    Mode = FragMode.Manual,
                    LockedStrategy = EditFragStrategy,
                    FakePacketMode = EditFakePacketMode,
                    FallbackToMirage = EditFallbackToMirage
                },
                MirageOptions = baseMirage with
                {
                    SniOverride = EditSniOverride.Trim(),
                    AllowedCertDomains = allowedCertDomains,
                    VerifyUpstreamCert = EditVerifyUpstreamCert
                }
            }
        };

        try
        {
            var saved = await _localStore.SaveUserOverrideAsync(ruleToSave);
            try
            {
                await _ipc.SaveRuleAsync(saved);
            }
            catch
            {
                // Daemon offline: local JSON override is already persisted
            }

            IsCreatingNewRule = false;
            StatusMessage = $"Saved '{saved.Id}' ({saved.Metadata.Title}) into rules/user/.";
            await RefreshRulesAsync();
            SelectedRule = _allRules.FirstOrDefault(r => string.Equals(r.Id, saved.Id, StringComparison.OrdinalIgnoreCase));
            RulesChanged?.Invoke();
        }
        catch (Exception ex)
        {
            ValidationError = $"Save failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task ResetSelectedRuleAsync()
    {
        if (SelectedRule is null || IsCreatingNewRule)
        {
            return;
        }

        try
        {
            var id = SelectedRule.Id;
            _localStore.DeleteUserOverride(id);
            try
            {
                await _ipc.DeleteRuleOverrideAsync(id);
            }
            catch
            {
                // Daemon offline: local override already removed
            }

            StatusMessage = $"Reset/deleted user rule '{id}'.";
            await RefreshRulesAsync();
            SelectedRule = _allRules.FirstOrDefault(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
            RulesChanged?.Invoke();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Reset failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task AutoTuneSelectedRuleAsync()
    {
        if (SelectedRule is null || IsAutoTuning || IsCreatingNewRule)
        {
            return;
        }

        IsAutoTuning = true;
        AutoTuneStatusMessage = $"Probing L1 -> L4 ladder for {SelectedRule.Id}...";
        try
        {
            var res = await _ipc.AutoTuneRuleAsync(SelectedRule.Id);
            if (res is not null && res.Success)
            {
                AutoTuneStatusMessage = $"Locked {res.SelectedStrategy} ({res.SelectedFakePacketMode}) — median TTFB {res.MedianTtfbMs:F1}ms";
                await RefreshRulesAsync();
                SelectedRule = _allRules.FirstOrDefault(r => string.Equals(r.Id, res.RuleId, StringComparison.OrdinalIgnoreCase));
            }
            else
            {
                AutoTuneStatusMessage = $"Auto-Tune failed: {res?.ErrorMessage ?? "Unknown error"}";
            }
        }
        catch (Exception ex)
        {
            AutoTuneStatusMessage = $"Auto-Tune error: {ex.Message}";
        }
        finally
        {
            IsAutoTuning = false;
        }
    }

    [RelayCommand]
    private async Task SyncBuiltinRulesAsync()
    {
        try
        {
            StatusMessage = "Synchronizing builtin rules...";
            var res = await _ipc.SyncRulesAsync(ManifestUrl);
            if (res is not null)
            {
                StatusMessage = res.Success
                    ? $"Synced: +{res.AddedCount} added, {res.UpdatedCount} updated, {res.UnchangedCount} unchanged."
                    : $"Sync finished with warnings: {res.ErrorMessage}";
                await RefreshRulesAsync();
                RulesChanged?.Invoke();
            }
        }
        catch (Exception ex)
        {
            StatusMessage = $"Sync error: {ex.Message}";
        }
    }

    public async Task ImportRuleFileAsync(string filePath)
    {
        if (!File.Exists(filePath) || !filePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
        {
            StatusMessage = "Please drop a valid .json rule file.";
            return;
        }

        try
        {
            var json = await File.ReadAllTextAsync(filePath);
            var rule = JsonSerializer.Deserialize(json, FragMirageJsonContext.Default.RuleDocument);
            if (rule is null || string.IsNullOrWhiteSpace(rule.Id))
            {
                StatusMessage = "Invalid rule JSON (missing required 'id' field).";
                return;
            }

            await _localStore.SaveUserOverrideAsync(rule);
            try
            {
                await _ipc.SaveRuleAsync(rule);
            }
            catch
            {
                // Daemon offline: saved locally
            }

            StatusMessage = $"Imported rule '{rule.Id}' into rules/user/.";
            await RefreshRulesAsync();
            RulesChanged?.Invoke();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Import failed: {ex.Message}";
        }
    }

    public string GenerateNextRuleId()
    {
        var maxNum = 0;
        foreach (var r in _allRules)
        {
            if (r.Id.StartsWith("rule_", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(r.Id[5..], out var num) &&
                num > maxNum)
            {
                maxNum = num;
            }
        }

        return $"rule_{maxNum + 1:D4}";
    }

    private static bool IsValidRuleId(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return false;
        }

        foreach (var ch in id)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch == '_' || ch == '-'))
            {
                return false;
            }
        }

        return true;
    }

    private static string[] ParseTokens(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return [];
        }

        return raw
            .Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private void RebuildTags()
    {
        var tags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in _allRules)
        {
            foreach (var t in r.Metadata.Tags)
            {
                if (!string.IsNullOrWhiteSpace(t))
                {
                    tags.Add(t);
                }
            }
        }

        AvailableTags.Clear();
        AvailableTags.Add("All");
        foreach (var tag in tags.OrderBy(static t => t, StringComparer.OrdinalIgnoreCase))
        {
            AvailableTags.Add(tag);
        }
    }

    private void ApplyFilter()
    {
        FilteredRules.Clear();
        var query = SearchQuery.Trim();

        foreach (var rule in _allRules)
        {
            if (!string.Equals(SelectedTag, "All", StringComparison.OrdinalIgnoreCase) &&
                !rule.Metadata.Tags.Contains(SelectedTag, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(query))
            {
                var matchesId = rule.Id.Contains(query, StringComparison.OrdinalIgnoreCase);
                var matchesTitle = rule.Metadata.Title.Contains(query, StringComparison.OrdinalIgnoreCase);
                var matchesDomain = rule.Match.Domains.Any(d => d.Contains(query, StringComparison.OrdinalIgnoreCase));
                if (!matchesId && !matchesTitle && !matchesDomain)
                {
                    continue;
                }
            }

            FilteredRules.Add(rule);
        }
    }
}

public sealed record IpOptProviderChoice(IpOptimizationProvider Value, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed record FragStrategyChoice(FragStrategy Value, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed record FakePacketModeChoice(FakePacketMode Value, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed record QuicPolicyChoice(QuicPolicy Value, string DisplayName)
{
    public override string ToString() => DisplayName;
}
