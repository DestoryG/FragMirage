using System.ComponentModel;
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FragMirage.App.Services;

public sealed class LanguageOption : INotifyPropertyChanged
{
    private string _displayName;

    public LanguageOption(string code, string displayName)
    {
        Code = code;
        _displayName = displayName;
    }

    public string Code { get; }

    public string DisplayName
    {
        get => _displayName;
        set
        {
            if (!string.Equals(_displayName, value, StringComparison.Ordinal))
            {
                _displayName = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(DisplayName)));
            }
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public override string ToString() => DisplayName;
}

public sealed record UiPreferences
{
    public string Language { get; init; } = LocalizationService.AutoLanguageCode;
    public int DaemonIpcPort { get; init; } = DaemonIpcClient.DefaultIpcPort;
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true)]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(UiPreferences))]
internal sealed partial class AppLocalizationJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Extensible i18n localization service supporting built-in JSON locale packs (en-US, zh-CN, zh-TW)
/// plus external drop-in locales/*.json files. Defaults to OS UI language (Windows / Linux) with
/// instant zero-restart language switching and user preference persistence.
/// </summary>
public sealed class LocalizationService : INotifyPropertyChanged
{
    public const string AutoLanguageCode = "auto";
    public const string FallbackLocaleCode = "en-US";

    private readonly Dictionary<string, Dictionary<string, string>> _packs = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _settingsFilePath;
    private readonly List<string> _externalLocaleDirs;

    private string _selectedLanguageCode = AutoLanguageCode;
    private string _activeLocaleCode = FallbackLocaleCode;
    private Dictionary<string, string> _activeStrings = new(StringComparer.Ordinal);
    private Dictionary<string, string> _fallbackStrings = new(StringComparer.Ordinal);

    public static LocalizationService Instance { get; } = new();

    public event PropertyChangedEventHandler? PropertyChanged;
    public event Action<string>? LanguageChanged;

    public LocalizationService(string? settingsFilePath = null, IEnumerable<string>? externalLocaleDirs = null)
    {
        _settingsFilePath = settingsFilePath ?? GetDefaultSettingsPath();
        _externalLocaleDirs = externalLocaleDirs?.ToList() ?? GetDefaultExternalLocaleDirs();

        LoadEmbeddedPacks();
        LoadExternalPacks();

        if (_packs.TryGetValue(FallbackLocaleCode, out var fallback))
        {
            _fallbackStrings = fallback;
        }

        var saved = LoadSavedLanguagePreference();
        SetLanguage(saved, persist: false);
    }

    public string SelectedLanguageCode => _selectedLanguageCode;
    public string ActiveLocaleCode => _activeLocaleCode;

    public string this[string key] => GetString(key);

    public string GetString(string key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return string.Empty;
        }

        if (_activeStrings.TryGetValue(key, out var value))
        {
            return value;
        }

        if (_fallbackStrings.TryGetValue(key, out var fallbackValue))
        {
            return fallbackValue;
        }

        return key;
    }

    public string Format(string key, params object[] args)
    {
        var template = GetString(key);
        try
        {
            return string.Format(CultureInfo.CurrentCulture, template, args);
        }
        catch (FormatException)
        {
            return template;
        }
    }

    public IReadOnlyList<LanguageOption> GetAvailableLanguages()
    {
        var options = new List<LanguageOption>(_packs.Count + 1)
        {
            new(AutoLanguageCode, $"{GetString("Settings_LanguageAuto")} ({ResolveSystemLocale(null, _packs.Keys)})")
        };

        foreach (var (code, dict) in _packs.OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            var displayName = dict.TryGetValue("_displayName", out var name) && !string.IsNullOrWhiteSpace(name)
                ? $"{name} ({code})"
                : code;
            options.Add(new LanguageOption(code, displayName));
        }

        return options;
    }

    public void SetLanguage(string? languageCodeOrAuto, bool persist = true, CultureInfo? systemCultureOverride = null)
    {
        var requested = string.IsNullOrWhiteSpace(languageCodeOrAuto)
            ? AutoLanguageCode
            : languageCodeOrAuto.Trim();

        string resolved;
        if (string.Equals(requested, AutoLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            _selectedLanguageCode = AutoLanguageCode;
            resolved = ResolveSystemLocale(systemCultureOverride, _packs.Keys);
        }
        else if (_packs.ContainsKey(requested))
        {
            _selectedLanguageCode = _packs.Keys.First(k => string.Equals(k, requested, StringComparison.OrdinalIgnoreCase));
            resolved = _selectedLanguageCode;
        }
        else
        {
            _selectedLanguageCode = AutoLanguageCode;
            resolved = ResolveSystemLocale(systemCultureOverride, _packs.Keys);
        }

        _activeLocaleCode = resolved;
        _activeStrings = _packs.TryGetValue(resolved, out var dict) ? dict : _fallbackStrings;

        if (persist)
        {
            SaveLanguagePreference(_selectedLanguageCode);
        }

        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(SelectedLanguageCode)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(ActiveLocaleCode)));
        LanguageChanged?.Invoke(_activeLocaleCode);
    }

    /// <summary>
    /// Maps an OS CultureInfo (Windows GetUserDefaultUILanguage / Linux LANG/LC_MESSAGES)
    /// to the best available locale pack code, distinguishing Simplified vs Traditional Chinese.
    /// </summary>
    public static string ResolveSystemLocale(CultureInfo? culture, IReadOnlyCollection<string> availableCodes)
    {
        var effective = culture ?? CultureInfo.CurrentUICulture;
        var name = effective.Name;

        // 1. Exact match (e.g. zh-CN, zh-TW, ja-JP)
        foreach (var code in availableCodes)
        {
            if (string.Equals(code, name, StringComparison.OrdinalIgnoreCase))
            {
                return code;
            }
        }

        // 2. Chinese script / region disambiguation (Traditional vs Simplified)
        if (name.StartsWith("zh", StringComparison.OrdinalIgnoreCase))
        {
            var isTraditional =
                name.Contains("Hant", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("-TW", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("-HK", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("-MO", StringComparison.OrdinalIgnoreCase);

            var preferredZh = isTraditional ? "zh-TW" : "zh-CN";
            foreach (var code in availableCodes)
            {
                if (string.Equals(code, preferredZh, StringComparison.OrdinalIgnoreCase))
                {
                    return code;
                }
            }
        }

        // 3. Two-letter ISO language prefix match (e.g. en-GB -> en-US, fr-CA -> fr-FR)
        var twoLetter = effective.TwoLetterISOLanguageName;
        if (!string.IsNullOrWhiteSpace(twoLetter))
        {
            foreach (var code in availableCodes)
            {
                if (code.StartsWith(twoLetter + "-", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(code, twoLetter, StringComparison.OrdinalIgnoreCase))
                {
                    return code;
                }
            }
        }

        return FallbackLocaleCode;
    }

    private void LoadEmbeddedPacks()
    {
        var assembly = Assembly.GetExecutingAssembly();
        const string marker = ".Assets.Locales.";

        foreach (var resourceName in assembly.GetManifestResourceNames())
        {
            var idx = resourceName.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx < 0 || !resourceName.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var localeCode = resourceName[(idx + marker.Length)..^5];
            using var stream = assembly.GetManifestResourceStream(resourceName);
            if (stream is null)
            {
                continue;
            }

            var parsed = JsonSerializer.Deserialize(stream, AppLocalizationJsonContext.Default.DictionaryStringString);
            if (parsed is not null)
            {
                _packs[localeCode] = new Dictionary<string, string>(parsed, StringComparer.Ordinal);
            }
        }
    }

    private void LoadExternalPacks()
    {
        foreach (var dir in _externalLocaleDirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            {
                continue;
            }

            foreach (var file in Directory.GetFiles(dir, "*.json", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var localeCode = Path.GetFileNameWithoutExtension(file);
                    if (string.IsNullOrWhiteSpace(localeCode))
                    {
                        continue;
                    }

                    var json = File.ReadAllText(file);
                    var parsed = JsonSerializer.Deserialize(json, AppLocalizationJsonContext.Default.DictionaryStringString);
                    if (parsed is null)
                    {
                        continue;
                    }

                    if (_packs.TryGetValue(localeCode, out var existing))
                    {
                        foreach (var kv in parsed)
                        {
                            existing[kv.Key] = kv.Value;
                        }
                    }
                    else
                    {
                        _packs[localeCode] = new Dictionary<string, string>(parsed, StringComparer.Ordinal);
                    }
                }
                catch
                {
                    // Skip malformed external locale file cleanly
                }
            }
        }
    }

    private string LoadSavedLanguagePreference()
    {
        try
        {
            if (File.Exists(_settingsFilePath))
            {
                var json = File.ReadAllText(_settingsFilePath);
                var prefs = JsonSerializer.Deserialize(json, AppLocalizationJsonContext.Default.UiPreferences);
                if (!string.IsNullOrWhiteSpace(prefs?.Language))
                {
                    return prefs.Language;
                }
            }
        }
        catch
        {
            // Fall back to auto
        }

        return AutoLanguageCode;
    }

    public int LoadDaemonIpcPort()
    {
        try
        {
            if (File.Exists(_settingsFilePath))
            {
                var json = File.ReadAllText(_settingsFilePath);
                var prefs = JsonSerializer.Deserialize(json, AppLocalizationJsonContext.Default.UiPreferences);
                if (prefs is not null && prefs.DaemonIpcPort is >= 1024 and <= 65535)
                {
                    return prefs.DaemonIpcPort;
                }
            }
        }
        catch
        {
            // Fall back to default high port
        }

        return DaemonIpcClient.DefaultIpcPort;
    }

    public void SaveDaemonIpcPort(int port)
    {
        if (port is < 1024 or > 65535)
        {
            return;
        }

        try
        {
            var dir = Path.GetDirectoryName(_settingsFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var prefs = new UiPreferences
            {
                Language = _selectedLanguageCode,
                DaemonIpcPort = port
            };
            var json = JsonSerializer.Serialize(prefs, AppLocalizationJsonContext.Default.UiPreferences);
            File.WriteAllText(_settingsFilePath, json);
        }
        catch
        {
            // Best-effort persistence
        }
    }

    private void SaveLanguagePreference(string languageCode)
    {
        try
        {
            var dir = Path.GetDirectoryName(_settingsFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var prefs = new UiPreferences
            {
                Language = languageCode,
                DaemonIpcPort = LoadDaemonIpcPort()
            };
            var json = JsonSerializer.Serialize(prefs, AppLocalizationJsonContext.Default.UiPreferences);
            File.WriteAllText(_settingsFilePath, json);
        }
        catch
        {
            // Best-effort persistence
        }
    }

    private static string GetDefaultSettingsPath()
    {
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(appData))
        {
            appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        }

        return Path.Combine(appData, "FragMirage", "ui-settings.json");
    }

    private static List<string> GetDefaultExternalLocaleDirs()
    {
        var dirs = new List<string>
        {
            Path.Combine(AppContext.BaseDirectory, "locales")
        };

        var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(appData))
        {
            dirs.Add(Path.Combine(appData, "FragMirage", "locales"));
        }

        return dirs;
    }
}
