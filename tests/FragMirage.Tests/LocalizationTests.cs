using System.Globalization;
using FragMirage.App.Services;
using Xunit;

namespace FragMirage.Tests;

public sealed class LocalizationTests : IDisposable
{
    private readonly string _tempDir;

    public LocalizationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"FragMirageI18nTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Theory]
    [InlineData("zh-CN", "zh-CN")]
    [InlineData("zh-SG", "zh-CN")]
    [InlineData("zh-Hans", "zh-CN")]
    [InlineData("zh-TW", "zh-TW")]
    [InlineData("zh-HK", "zh-TW")]
    [InlineData("zh-MO", "zh-TW")]
    [InlineData("zh-Hant", "zh-TW")]
    [InlineData("en-US", "en-US")]
    [InlineData("en-GB", "en-US")]
    [InlineData("de-DE", "en-US")]
    public void ResolveSystemLocale_MapsSimplifiedTraditionalAndFallbackCorrectly(string osCultureName, string expectedLocale)
    {
        var available = new[] { "en-US", "zh-CN", "zh-TW" };
        var resolved = LocalizationService.ResolveSystemLocale(CultureInfo.GetCultureInfo(osCultureName), available);
        Assert.Equal(expectedLocale, resolved);
    }

    [Fact]
    public void LocalizationService_SwitchesLive_PersistsPreference_AndLoadsExternalLocalePacks()
    {
        var settingsPath = Path.Combine(_tempDir, "ui-settings.json");
        var extLocalesDir = Path.Combine(_tempDir, "locales");
        Directory.CreateDirectory(extLocalesDir);

        // Drop a future external community locale pack (ja-JP.json)
        File.WriteAllText(
            Path.Combine(extLocalesDir, "ja-JP.json"),
            """
            {
              "_displayName": "日本語",
              "Nav_Dashboard": "ダッシュボード"
            }
            """);

        var loc = new LocalizationService(settingsPath, [extLocalesDir]);
        var langs = loc.GetAvailableLanguages();
        Assert.Contains(langs, l => l.Code == "auto");
        Assert.Contains(langs, l => l.Code == "en-US");
        Assert.Contains(langs, l => l.Code == "zh-CN");
        Assert.Contains(langs, l => l.Code == "zh-TW");
        Assert.Contains(langs, l => l.Code == "ja-JP");

        var changedEvents = new List<string>();
        loc.LanguageChanged += code => changedEvents.Add(code);

        // Switch to Simplified Chinese
        loc.SetLanguage("zh-CN");
        Assert.Equal("zh-CN", loc.ActiveLocaleCode);
        Assert.Equal("总览仪表盘", loc["Nav_Dashboard"]);

        // Switch to Traditional Chinese
        loc.SetLanguage("zh-TW");
        Assert.Equal("zh-TW", loc.ActiveLocaleCode);
        Assert.Equal("總覽儀表板", loc["Nav_Dashboard"]);

        // Switch to external ja-JP pack (translated key works, missing key falls back cleanly to en-US)
        loc.SetLanguage("ja-JP");
        Assert.Equal("ja-JP", loc.ActiveLocaleCode);
        Assert.Equal("ダッシュボード", loc["Nav_Dashboard"]);
        Assert.Equal("Atomic Rules", loc["Nav_Rules"]);

        Assert.Equal(["zh-CN", "zh-TW", "ja-JP"], changedEvents);

        // Reloading from disk restores the persisted user choice
        var reloaded = new LocalizationService(settingsPath, [extLocalesDir]);
        Assert.Equal("ja-JP", reloaded.SelectedLanguageCode);
        Assert.Equal("ダッシュボード", reloaded["Nav_Dashboard"]);
    }
}
