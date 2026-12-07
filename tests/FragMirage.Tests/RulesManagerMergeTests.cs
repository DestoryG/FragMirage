using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;
using FragMirage.Ingress.Linux;
using FragMirage.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class RulesManagerMergeTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly string _builtinDir;
    private readonly string _userDir;

    public RulesManagerMergeTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"FragMirageTests_{Guid.NewGuid():N}");
        _builtinDir = Path.Combine(_tempRoot, "rules", "builtin");
        _userDir = Path.Combine(_tempRoot, "rules", "user");
        Directory.CreateDirectory(_builtinDir);
        Directory.CreateDirectory(_userDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task UserOverride_ReplacesBuiltinWithSameId_AndAtomicSnapshotIncrements()
    {
        var builtinRule = new RuleDocument
        {
            Id = "rule_0001",
            Priority = 100,
            Enabled = true,
            Metadata = new RuleMetadata { Title = "Builtin Steam", Author = "builtin" },
            Match = new RuleMatch { Domains = ["steamcommunity.com", "*.steamcommunity.com"] },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Mirage }
        };

        var userRule = builtinRule with
        {
            Priority = 250,
            Metadata = builtinRule.Metadata with { Title = "User Custom Steam", Author = "user" },
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Frag,
                FragOptions = new FragOptions
                {
                    Mode = FragMode.Manual,
                    LockedStrategy = FragStrategy.L4_FakePacketDisorder,
                    FakePacketMode = FakePacketMode.AutoTtl
                }
            }
        };

        await File.WriteAllBytesAsync(
            Path.Combine(_builtinDir, "rule_0001.json"),
            JsonSerializer.SerializeToUtf8Bytes(builtinRule, FragMirageJsonContext.Default.RuleDocument));

        await File.WriteAllBytesAsync(
            Path.Combine(_userDir, "rule_0001.json"),
            JsonSerializer.SerializeToUtf8Bytes(userRule, FragMirageJsonContext.Default.RuleDocument));

        using var manager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = _builtinDir,
            UserDirectory = _userDir
        });

        var snap1 = await manager.ReloadAsync();
        Assert.Equal(1, snap1.Version);
        Assert.Single(snap1.Rules);

        Assert.True(manager.TryMatchDomain("media.steamcommunity.com", out var matched));
        Assert.Equal(250, matched.Priority);
        Assert.Equal(ConnectionEngine.Frag, matched.Connection.Engine);
        Assert.Equal("User Custom Steam", matched.Metadata.Title);

        // Deleting user override restores builtin rule atomically
        var deleted = await manager.DeleteUserOverrideAsync("rule_0001");
        Assert.True(deleted);
        Assert.Equal(2, manager.CurrentSnapshot.Version);

        Assert.True(manager.TryMatchDomain("steamcommunity.com", out var reverted));
        Assert.Equal(100, reverted.Priority);
        Assert.Equal(ConnectionEngine.Mirage, reverted.Connection.Engine);
        Assert.Equal("Builtin Steam", reverted.Metadata.Title);
    }

    [Fact]
    public async Task SaveUserOverrideAsync_WritesOnlyToUserDirectory_AndHotSwapsSnapshot()
    {
        var builtinRule = new RuleDocument
        {
            Id = "rule_0002",
            Priority = 100,
            Enabled = true,
            Match = new RuleMatch { Domains = ["github.com"] }
        };

        var builtinPath = Path.Combine(_builtinDir, "rule_0002.json");
        var builtinBytes = JsonSerializer.SerializeToUtf8Bytes(builtinRule, FragMirageJsonContext.Default.RuleDocument);
        await File.WriteAllBytesAsync(builtinPath, builtinBytes);

        using var manager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = _builtinDir,
            UserDirectory = _userDir
        });

        await manager.ReloadAsync();
        Assert.True(manager.TryMatchDomain("github.com", out _));

        // Disable via user override
        await manager.SaveUserOverrideAsync(builtinRule with { Enabled = false, Priority = 200 });

        Assert.False(manager.TryMatchDomain("github.com", out _));
        Assert.True(File.Exists(Path.Combine(_userDir, "rule_0002.json")));
        // Builtin file must remain completely untouched
        Assert.Equal(builtinBytes, await File.ReadAllBytesAsync(builtinPath));
    }

    [Fact]
    public async Task RuleSubscriptionUpdater_UpdatesBuiltinBySha256_AndNeverTouchesUserDirectory()
    {
        var ruleV1 = new RuleDocument
        {
            Id = "rule_0001",
            Priority = 100,
            Enabled = true,
            Metadata = new RuleMetadata { Title = "V1" },
            Match = new RuleMatch { Domains = ["example.com"] }
        };
        var ruleV2 = ruleV1 with { Metadata = ruleV1.Metadata with { Title = "V2" } };
        var ruleNew = new RuleDocument
        {
            Id = "rule_0009",
            Priority = 120,
            Enabled = true,
            Metadata = new RuleMetadata { Title = "New Rule" },
            Match = new RuleMatch { Domains = ["new.example.org"] }
        };

        var v1Bytes = JsonSerializer.SerializeToUtf8Bytes(ruleV1, FragMirageJsonContext.Default.RuleDocument);
        var v2Bytes = JsonSerializer.SerializeToUtf8Bytes(ruleV2, FragMirageJsonContext.Default.RuleDocument);
        var newBytes = JsonSerializer.SerializeToUtf8Bytes(ruleNew, FragMirageJsonContext.Default.RuleDocument);

        await File.WriteAllBytesAsync(Path.Combine(_builtinDir, "rule_0001.json"), v1Bytes);

        var userCustomPath = Path.Combine(_userDir, "rule_0001.json");
        var userSentinelBytes = Encoding.UTF8.GetBytes("{\"id\":\"rule_0001\",\"priority\":999}");
        await File.WriteAllBytesAsync(userCustomPath, userSentinelBytes);

        var manifest = new ManifestDocument
        {
            SchemaVersion = 1,
            Version = "2026.12.05",
            Rules =
            [
                new ManifestRuleEntry
                {
                    Id = "rule_0001",
                    Sha256 = Convert.ToHexString(SHA256.HashData(v2Bytes)),
                    DownloadUrl = "https://rules.test/rule_0001.json"
                },
                new ManifestRuleEntry
                {
                    Id = "rule_0009",
                    Sha256 = Convert.ToHexString(SHA256.HashData(newBytes)),
                    DownloadUrl = "https://rules.test/rule_0009.json"
                }
            ]
        };
        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, FragMirageJsonContext.Default.ManifestDocument);

        var handler = new FakeHttpMessageHandler(new Dictionary<string, byte[]>
        {
            ["https://rules.test/manifest.json"] = manifestBytes,
            ["https://rules.test/rule_0001.json"] = v2Bytes,
            ["https://rules.test/rule_0009.json"] = newBytes
        });

        using var httpClient = new HttpClient(handler);
        using var updater = new RuleSubscriptionUpdater(_builtinDir, httpClient);

        var firstSync = await updater.SyncAsync("https://rules.test/manifest.json");
        Assert.True(firstSync.Success);
        Assert.Equal(1, firstSync.AddedCount);
        Assert.Equal(1, firstSync.UpdatedCount);
        Assert.Equal(0, firstSync.UnchangedCount);
        Assert.Equal(0, firstSync.FailedCount);

        // Second sync with same manifest should skip all downloads as unchanged
        var secondSync = await updater.SyncAsync("https://rules.test/manifest.json");
        Assert.True(secondSync.Success);
        Assert.Equal(0, secondSync.AddedCount);
        Assert.Equal(0, secondSync.UpdatedCount);
        Assert.Equal(2, secondSync.UnchangedCount);

        // Verify user directory file was never modified
        Assert.Equal(userSentinelBytes, await File.ReadAllBytesAsync(userCustomPath));
    }

    [Fact]
    public void JsonSourceGen_RoundTripsRuleDocument_WithExactSchemaFieldNames()
    {
        var original = new RuleDocument
        {
            SchemaVersion = 1,
            Id = "rule_0001",
            Priority = 100,
            Enabled = true,
            Metadata = new RuleMetadata
            {
                Title = "Steam Community",
                Tags = ["gaming", "steam"],
                Author = "builtin",
                UpdatedAt = DateTimeOffset.Parse("2026-12-05T00:00:00Z")
            },
            Match = new RuleMatch
            {
                Domains = ["steamcommunity.com", "*.steamcommunity.com"],
                Processes = []
            },
            QuicPolicy = QuicPolicy.RejectIcmp,
            IpOptimization = new IpOptimizationConfig
            {
                Enabled = true,
                Provider = IpOptimizationProvider.GeoDnsEcs,
                PoolKey = "akamai_steam_edge",
                ProbeCname = "steamcommunity-a.akamaihd.net",
                StaticFallbackIps = []
            },
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Mirage,
                FragOptions = new FragOptions
                {
                    Mode = FragMode.AutoTuned,
                    LockedStrategy = FragStrategy.L3_TcpDisorderSni,
                    FakePacketMode = FakePacketMode.BadSum,
                    FallbackToMirage = true
                },
                MirageOptions = new MirageOptions
                {
                    SniOverride = "",
                    AllowedCertDomains = ["*.steamcommunity.com", "steamcommunity.com"],
                    VerifyUpstreamCert = true
                }
            }
        };

        var json = JsonSerializer.Serialize(original, FragMirageJsonContext.Default.RuleDocument);

        Assert.Contains("\"quicPolicy\": \"reject_icmp\"", json);
        Assert.Contains("\"provider\": \"geodns_ecs\"", json);
        Assert.Contains("\"engine\": \"mirage\"", json);
        Assert.Contains("\"mode\": \"auto_tuned\"", json);
        Assert.Contains("\"lockedStrategy\": \"L3_TcpDisorderSni\"", json);
        Assert.Contains("\"fakePacketMode\": \"badsum\"", json);

        var deserialized = JsonSerializer.Deserialize(json, FragMirageJsonContext.Default.RuleDocument);
        Assert.NotNull(deserialized);
        Assert.Equal(original.Id, deserialized.Id);
        Assert.Equal(original.QuicPolicy, deserialized.QuicPolicy);
        Assert.Equal(original.IpOptimization.Provider, deserialized.IpOptimization.Provider);
        Assert.Equal(original.Connection.Engine, deserialized.Connection.Engine);
        Assert.Equal(original.Connection.FragOptions.LockedStrategy, deserialized.Connection.FragOptions.LockedStrategy);
        Assert.Equal(original.Connection.FragOptions.FakePacketMode, deserialized.Connection.FragOptions.FakePacketMode);
    }

    [Fact]
    public async Task SeedBuiltinRules_AllSixFiles_LoadAndMatchCorrectly()
    {
        var repoRoot = FindRepoRoot();
        var seedDir = Path.Combine(repoRoot, "assets", "rules", "builtin");
        Assert.True(Directory.Exists(seedDir), $"Seed directory not found: {seedDir}");

        using var manager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = seedDir,
            UserDirectory = _userDir
        });

        var snapshot = await manager.ReloadAsync();
        Assert.Equal(12, snapshot.Rules.Count);
        Assert.Equal(12, snapshot.EnabledRuleCount);

        Assert.True(manager.TryMatchDomain("steamcommunity.com", out var steam));
        Assert.Equal("rule_0001", steam.Id);

        Assert.True(manager.TryMatchDomain("raw.githubusercontent.com", out var github));
        Assert.Equal("rule_0002", github.Id);

        Assert.True(manager.TryMatchDomain("gateway.discord.com", out var discord));
        Assert.Equal("rule_0003", discord.Id);

        Assert.True(manager.TryMatchDomain("d1234.cloudfront.net", out var cloudfront));
        Assert.Equal("rule_0004", cloudfront.Id);

        Assert.True(manager.TryMatchDomain("www.twitch.tv", out var twitch));
        Assert.Equal("rule_0012", twitch.Id);
        Assert.Equal(ConnectionEngine.Mirage, twitch.Connection.Engine);

        Assert.True(manager.TryMatchDomain("www.pixiv.net", out var pixiv));
        Assert.Equal("rule_0007", pixiv.Id);
        Assert.Equal(ConnectionEngine.Frag, pixiv.Connection.Engine);

        Assert.True(manager.TryMatchDomain("i.pximg.net", out var pximg));
        Assert.Equal("rule_0008", pximg.Id);
        Assert.Equal(IpOptimizationProvider.CleanDoh, pximg.IpOptimization.Provider);
        Assert.True(pximg.Priority > pixiv.Priority);

        Assert.True(manager.TryMatchDomain("exhentai.org", out var exhentai));
        Assert.Equal("rule_0009", exhentai.Id);
        Assert.Equal(ConnectionEngine.Frag, exhentai.Connection.Engine);
        Assert.False(exhentai.Connection.FragOptions.FallbackToMirage);

        Assert.True(manager.TryMatchDomain("e-hentai.org", out var ehentai));
        Assert.Equal("rule_0011", ehentai.Id);
        Assert.Equal(ConnectionEngine.Frag, ehentai.Connection.Engine);

        Assert.True(manager.TryMatchDomain("abc.hath.network", out var hath));
        Assert.Equal("rule_0010", hath.Id);
        Assert.False(hath.IpOptimization.Enabled);
        Assert.Equal(ConnectionEngine.Frag, hath.Connection.Engine);
    }

    [Fact]
    public async Task LinuxNfqueueInterceptor_ThrowsExplicitPlatformNotSupported()
    {
        var interceptor = new LinuxNfqueueInterceptor();
        Assert.False(interceptor.IsSupported);
        Assert.False(interceptor.IsRunning);

        var ex = await Assert.ThrowsAsync<PlatformNotSupportedException>(
            () => interceptor.StartAsync(new TransparentInterceptorOptions()));
        Assert.Equal("Linux nfqueue scheduled for v1.1", ex.Message);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "FragMirage.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate FragMirage.sln from test output directory.");
    }

    private sealed class FakeHttpMessageHandler(Dictionary<string, byte[]> responses) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri?.ToString() ?? string.Empty;
            if (responses.TryGetValue(url, out var payload))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(payload)
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}
