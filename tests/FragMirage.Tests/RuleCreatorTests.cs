using System.Net;
using System.Text;
using FragMirage.App.Services;
using FragMirage.App.ViewModels;
using FragMirage.Contracts.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class RuleCreatorTests : IDisposable
{
    private readonly string _tempDir;

    public RuleCreatorTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"FragMirageRuleCreator_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task GraphicalRuleCreator_GeneratesNextId_ValidatesInputs_AndPersistsNewRuleJson()
    {
        var builtinDir = Path.Combine(_tempDir, "builtin");
        var userDir = Path.Combine(_tempDir, "user");
        Directory.CreateDirectory(builtinDir);
        Directory.CreateDirectory(userDir);

        var store = new LocalRulesStore([builtinDir], userDir);
        using var ipc = new DaemonIpcClient(ipcPort: 28499, pipeName: $"FragMirage.Test.{Guid.NewGuid():N}");
        var vm = new RulesViewModel(ipc, store);

        // Seed rule_0001
        await store.SaveUserOverrideAsync(new RuleDocument
        {
            Id = "rule_0001",
            Priority = 100,
            Match = new RuleMatch { Domains = ["existing.example.com"] }
        });

        await vm.RefreshRulesAsync();
        Assert.Single(vm.FilteredRules);

        // Start creating a new rule -> auto-generates rule_0002
        vm.StartNewRule();
        Assert.True(vm.IsCreatingNewRule);
        Assert.True(vm.IsDetailOpen);
        Assert.Equal("rule_0002", vm.EditId);

        // Missing domains should fail validation cleanly
        await vm.SaveSelectedRuleAsync();
        Assert.True(vm.HasValidationError);

        // Apply Cloudflare preset + fill domains + invalid IP -> should reject invalid IP
        vm.ApplyPresetCommand.Execute("Cloudflare");
        vm.EditTitle = "NexusMods Custom";
        vm.EditDomainsText = "nexusmods.com\n*.nexusmods.com";
        vm.EditStaticFallbackIpsText = "not-an-ip";
        await vm.SaveSelectedRuleAsync();
        Assert.True(vm.HasValidationError);

        // Fix fallback IP and save -> creates rule_0002.json in user dir
        vm.EditStaticFallbackIpsText = "104.16.10.1, 104.16.10.2";
        await vm.SaveSelectedRuleAsync();

        Assert.False(vm.HasValidationError);
        Assert.False(vm.IsCreatingNewRule);
        Assert.True(File.Exists(Path.Combine(userDir, "rule_0002.json")));

        var reloaded = await store.LoadRulesAsync();
        var created = Assert.Single(reloaded, r => r.Id == "rule_0002");
        Assert.Equal("NexusMods Custom", created.Metadata.Title);
        Assert.Equal(["nexusmods.com", "*.nexusmods.com"], created.Match.Domains);
        Assert.Equal(IpOptimizationProvider.CidrAnycast, created.IpOptimization.Provider);
        Assert.Equal("cloudflare_anycast_edge", created.IpOptimization.PoolKey);
        Assert.Equal(["104.16.10.1", "104.16.10.2"], created.IpOptimization.StaticFallbackIps);
    }

    [Fact]
    public async Task RuleCreator_ImportFromGeositeWikipedia_FillsDomainsTitleTagsAndPersists()
    {
        var builtinDir = Path.Combine(_tempDir, "builtin");
        var userDir = Path.Combine(_tempDir, "user");
        var cacheDir = Path.Combine(_tempDir, "cache");
        Directory.CreateDirectory(builtinDir);
        Directory.CreateDirectory(userDir);

        const string wikipediaList = """
            # wikipedia geosite
            +.wikipedia.org
            +.wikimedia.org
            wikisource.org
            regexp:^test[0-9]+\.wikipedia\.org$
            """;

        using var httpClient = new HttpClient(new StubGeositeHandler(wikipediaList));
        using var importer = new GeositeImporterService(
            httpClient,
            mirrorBaseUrls: ["https://mirror.local/meta"],
            daemonCacheDir: Path.Combine(_tempDir, "daemon_cache"),
            userCacheDir: cacheDir);

        var store = new LocalRulesStore([builtinDir], userDir);
        using var ipc = new DaemonIpcClient(ipcPort: 28498, pipeName: $"FragMirage.Test.{Guid.NewGuid():N}");
        var vm = new RulesViewModel(ipc, store, importer);

        vm.StartNewRule();
        await vm.ImportGeositeDomainsAsync("wikipedia");

        Assert.Equal("Wikipedia", vm.EditTitle);
        Assert.Contains("wikipedia", vm.EditTagsText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("wikipedia.org", vm.EditDomainsText);
        Assert.Contains("*.wikipedia.org", vm.EditDomainsText);
        Assert.Contains("wikimedia.org", vm.EditDomainsText);
        Assert.Contains("*.wikimedia.org", vm.EditDomainsText);
        Assert.Contains("wikisource.org", vm.EditDomainsText);
        Assert.DoesNotContain("regexp:", vm.EditDomainsText);
        Assert.True(vm.HasGeositeImportStatus);

        vm.EditGeositeCodesText = "wikipedia";
        await vm.SaveSelectedRuleAsync();

        Assert.False(vm.HasValidationError);
        var saved = Assert.Single(await store.LoadRulesAsync(), r => r.Id == "rule_0001");
        Assert.Equal(["wikipedia"], saved.Match.GeositeCodes);
        Assert.Contains("*.wikipedia.org", saved.Match.Domains);
    }

    private sealed class StubGeositeHandler(string listContent) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(listContent, Encoding.UTF8, "text/plain")
            });
        }
    }
}
