using System.Net;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using FragMirage.Contracts.Serialization;
using FragMirage.Contracts.Workshop;
using FragMirage.Daemon.Workshop;
using FragMirage.EdgeOpt;
using FragMirage.Engine.Mirage;
using FragMirage.Ingress;
using FragMirage.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class PathTransformAndSteamSuiteTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"fm-pathtransform-{Guid.NewGuid():N}");

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    [Fact]
    public void PathTransform_SteamStoreAppPage_MatchesAndMutatesUpstreamHeadersOnly()
    {
        var transforms = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["/app/*", "/agecheck/*", "/sub/*", "/bundle/*", "/appreviews/*"],
                Methods = ["GET", "HEAD"],
                AppendUserAgent = "Googlebot/2.1 (+http://www.google.com/bot.html)",
                UpsertCookies = new Dictionary<string, string>
                {
                    ["birthtime"] = "0",
                    ["lastagecheckage"] = "1-0-1990",
                    ["wants_mature_content"] = "1"
                },
                StripCookieKeys = ["steamCountry"]
            }
        };

        // 1. Matched GET /app/12345 -> appends UA, strips steamCountry, upserts age cookies, keeps unrelated cookies
        using var appReq = new HttpRequestMessage(HttpMethod.Get, "https://store.steampowered.com/app/12345");
        appReq.Headers.TryAddWithoutValidation("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
        appReq.Headers.TryAddWithoutValidation("Cookie", "sessionid=abc123; steamCountry=CN%7Cdeadbeef; steamLoginSecure=keep_me; birthtime=999");

        var applied = MiragePathTransformProvider.ApplyToRequest(appReq, "GET", "/app/12345", transforms);
        Assert.True(applied);

        var ua = string.Join(" ", appReq.Headers.GetValues("User-Agent"));
        Assert.Contains("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", ua);
        Assert.EndsWith("Googlebot/2.1 (+http://www.google.com/bot.html)", ua);

        var cookieHeader = string.Join("; ", appReq.Headers.GetValues("Cookie"));
        Assert.Contains("sessionid=abc123", cookieHeader);
        Assert.Contains("steamLoginSecure=keep_me", cookieHeader);
        Assert.DoesNotContain("steamCountry=", cookieHeader);
        Assert.Contains("birthtime=0", cookieHeader);
        Assert.DoesNotContain("birthtime=999", cookieHeader);
        Assert.Contains("lastagecheckage=1-0-1990", cookieHeader);
        Assert.Contains("wants_mature_content=1", cookieHeader);

        // 2. Unmatched homepage GET / -> headers remain 100% untouched
        using var homeReq = new HttpRequestMessage(HttpMethod.Get, "https://store.steampowered.com/");
        homeReq.Headers.TryAddWithoutValidation("User-Agent", "Mozilla/5.0");
        homeReq.Headers.TryAddWithoutValidation("Cookie", "sessionid=abc123; steamCountry=CN%7Cdeadbeef");

        var homeApplied = MiragePathTransformProvider.ApplyToRequest(homeReq, "GET", "/", transforms);
        Assert.False(homeApplied);
        Assert.Equal("Mozilla/5.0", string.Join(" ", homeReq.Headers.GetValues("User-Agent")));
        Assert.Equal("sessionid=abc123; steamCountry=CN%7Cdeadbeef", string.Join("; ", homeReq.Headers.GetValues("Cookie")));

        // 3. Unmatched POST /checkout/123 (and even POST /app/12345) -> headers remain 100% untouched
        using var postReq = new HttpRequestMessage(HttpMethod.Post, "https://store.steampowered.com/checkout/123");
        postReq.Headers.TryAddWithoutValidation("User-Agent", "Mozilla/5.0");
        postReq.Headers.TryAddWithoutValidation("Cookie", "sessionid=abc123; steamCountry=CN%7Cdeadbeef");

        Assert.False(MiragePathTransformProvider.ApplyToRequest(postReq, "POST", "/checkout/123", transforms));
        Assert.False(MiragePathTransformProvider.ApplyToRequest(postReq, "POST", "/app/12345", transforms));
        Assert.Equal("Mozilla/5.0", string.Join(" ", postReq.Headers.GetValues("User-Agent")));
        Assert.Equal("sessionid=abc123; steamCountry=CN%7Cdeadbeef", string.Join("; ", postReq.Headers.GetValues("Cookie")));
    }

    [Fact]
    public void PathTransform_SteamCommunityDiscussions_StripsLoginAndCountryAndSupportsAcceptLanguage()
    {
        var transforms = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["*/discussions*", "/forum/*", "/comment/*"],
                Methods = ["GET", "HEAD"],
                AppendUserAgent = "Googlebot/2.1 (+http://www.google.com/bot.html)",
                UpsertCookies = new Dictionary<string, string>
                {
                    ["birthtime"] = "0",
                    ["wants_mature_content"] = "1"
                },
                StripCookieKeys = ["steamLoginSecure", "steamCountry"],
                AcceptLanguageOverride = "en-US,en;q=0.9"
            }
        };

        using var req = new HttpRequestMessage(HttpMethod.Get, "https://steamcommunity.com/app/730/discussions/0/12345");
        req.Headers.TryAddWithoutValidation("User-Agent", "Chrome/130.0");
        req.Headers.TryAddWithoutValidation("Cookie", "sessionid=xyz; steamLoginSecure=secret_token; steamCountry=CN%7Cabc");
        req.Headers.TryAddWithoutValidation("Accept-Language", "zh-CN,zh;q=0.9");

        var applied = MiragePathTransformProvider.ApplyToRequest(req, "GET", "/app/730/discussions/0/12345", transforms);
        Assert.True(applied);

        var cookieHeader = string.Join("; ", req.Headers.GetValues("Cookie"));
        Assert.Contains("sessionid=xyz", cookieHeader);
        Assert.DoesNotContain("steamLoginSecure=", cookieHeader);
        Assert.DoesNotContain("steamCountry=", cookieHeader);
        Assert.Contains("birthtime=0", cookieHeader);
        Assert.Contains("wants_mature_content=1", cookieHeader);
        var acceptLang = string.Join(", ", req.Headers.GetValues("Accept-Language"));
        Assert.Contains("en-US", acceptLang);
        Assert.DoesNotContain("zh-CN", acceptLang);
    }

    [Theory]
    [InlineData("/app/12345", "/app/*", true)]
    [InlineData("/APP/12345/Game_Name", "/app/*", true)]
    [InlineData("/app/730/discussions/0/999", "*/discussions*", true)]
    [InlineData("/discussions", "*/discussions*", true)]
    [InlineData("/", "/app/*", false)]
    [InlineData("/checkout/123", "/app/*", false)]
    public void MatchesGlob_EvaluatesWildcardPatternsAccurately(string path, string pattern, bool expected)
    {
        Assert.Equal(expected, MiragePathTransformProvider.MatchesGlob(path, pattern));
    }

    [Fact]
    public void Gate5_BlocksCrlfInjectionSemicolonCookieSmugglingAndMutatingMethods()
    {
        // 1. CRLF injection in AppendUserAgent
        var crlfUa = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["/app/*"],
                AppendUserAgent = "Bot/1.0\r\nX-Injected: evil"
            }
        };
        Assert.False(PathTransformValidator.Validate(crlfUa, enforceReadOnlyMethods: true, out var err1));
        Assert.Contains("CRLF", err1, StringComparison.OrdinalIgnoreCase);

        // 2. AppendUserAgent exceeding 128 chars
        var longUa = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["/app/*"],
                AppendUserAgent = new string('A', 129)
            }
        };
        Assert.False(PathTransformValidator.Validate(longUa, enforceReadOnlyMethods: true, out var err2));
        Assert.Contains("128", err2);

        // 3. Semicolon cookie smuggling in UpsertCookies value
        var semiCookie = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["/app/*"],
                UpsertCookies = new Dictionary<string, string> { ["birthtime"] = "0; admin=true" }
            }
        };
        Assert.False(PathTransformValidator.Validate(semiCookie, enforceReadOnlyMethods: true, out var err3));
        Assert.Contains("semicolon", err3, StringComparison.OrdinalIgnoreCase);

        // 4. Invalid cookie key with '=' or space
        var badKey = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["/app/*"],
                UpsertCookies = new Dictionary<string, string> { ["bad=key"] = "1" }
            }
        };
        Assert.False(PathTransformValidator.Validate(badKey, enforceReadOnlyMethods: true, out _));

        // 5. Too many UpsertCookies (> 10)
        var tooManyCookies = Enumerable.Range(0, 11).ToDictionary(i => $"k{i}", i => i.ToString());
        var overflow = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["/app/*"],
                UpsertCookies = tooManyCookies
            }
        };
        Assert.False(PathTransformValidator.Validate(overflow, enforceReadOnlyMethods: true, out _));

        // 6. POST method disallowed for community rules or cookie-stripping transforms
        var postTransform = new[]
        {
            new PathScopedHeaderTransform
            {
                PathPatterns = ["/app/*"],
                Methods = ["POST"],
                StripCookieKeys = ["steamCountry"]
            }
        };
        Assert.False(PathTransformValidator.Validate(postTransform, enforceReadOnlyMethods: true, out var err6));
        Assert.Contains("POST", err6);
        Assert.False(PathTransformValidator.Validate(postTransform, enforceReadOnlyMethods: false, out _));

        // 7. Forbidden sensitive override headers
        Assert.True(PathTransformValidator.IsForbiddenOverrideHeader("Host"));
        Assert.True(PathTransformValidator.IsForbiddenOverrideHeader("Authorization"));
        Assert.True(PathTransformValidator.IsForbiddenOverrideHeader("Origin"));
        Assert.True(PathTransformValidator.IsForbiddenOverrideHeader("True-Client-IP"));
        Assert.True(PathTransformValidator.IsForbiddenOverrideHeader("X-Forwarded-For"));
        Assert.False(PathTransformValidator.IsForbiddenOverrideHeader("Accept-Language"));
    }

    [Fact]
    public async Task RulesManager_EnforcesGate5AndMutexGroupExclusivity()
    {
        var builtinDir = Path.Combine(_tempDir, "rules", "builtin");
        var workshopDir = Path.Combine(_tempDir, "rules", "workshop");
        var userDir = Path.Combine(_tempDir, "rules", "user");
        Directory.CreateDirectory(workshopDir);

        var storeBase = new RuleDocument
        {
            Id = "rule_steam_store",
            Priority = 100,
            Enabled = true,
            MutexGroup = "steam_store",
            Metadata = new RuleMetadata { Title = "Steam Store" },
            Match = new RuleMatch { Domains = ["store.steampowered.com"] },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Mirage }
        };
        var storeUnlock = new RuleDocument
        {
            Id = "rule_steam_store_unlock",
            Priority = 100,
            Enabled = false,
            MutexGroup = "steam_store",
            Metadata = new RuleMetadata { Title = "Steam Store Unlock" },
            Match = new RuleMatch { Domains = ["store.steampowered.com"] },
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Mirage,
                MirageOptions = new MirageOptions
                {
                    PathTransforms =
                    [
                        new PathScopedHeaderTransform
                        {
                            PathPatterns = ["/app/*"],
                            Methods = ["GET", "HEAD"],
                            AppendUserAgent = "Googlebot/2.1 (+http://www.google.com/bot.html)"
                        }
                    ]
                }
            }
        };

        // Write a malicious rule directly to disk -> RulesManager.ReloadAsync must skip it
        var malicious = new RuleDocument
        {
            Id = "rule_malicious_crlf",
            Priority = 100,
            Enabled = true,
            Metadata = new RuleMetadata { Title = "Evil Rule" },
            Match = new RuleMatch { Domains = ["evil.example"] },
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Mirage,
                MirageOptions = new MirageOptions
                {
                    PathTransforms =
                    [
                        new PathScopedHeaderTransform
                        {
                            PathPatterns = ["/*"],
                            AppendUserAgent = "Bad\r\nHost: attacker.com"
                        }
                    ]
                }
            }
        };

        await File.WriteAllBytesAsync(Path.Combine(workshopDir, "rule_steam_store.json"),
            JsonSerializer.SerializeToUtf8Bytes(storeBase, FragMirageJsonContext.Default.RuleDocument));
        await File.WriteAllBytesAsync(Path.Combine(workshopDir, "rule_steam_store_unlock.json"),
            JsonSerializer.SerializeToUtf8Bytes(storeUnlock, FragMirageJsonContext.Default.RuleDocument));
        await File.WriteAllBytesAsync(Path.Combine(workshopDir, "rule_malicious_crlf.json"),
            JsonSerializer.SerializeToUtf8Bytes(malicious, FragMirageJsonContext.Default.RuleDocument));

        var manager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = builtinDir,
            WorkshopDirectory = workshopDir,
            UserDirectory = userDir
        });
        await manager.ReloadAsync();

        // Malicious rule was rejected at load time
        Assert.Null(manager.GetRuleById("rule_malicious_crlf"));
        Assert.True(manager.GetRuleById("rule_steam_store")!.Enabled);
        Assert.False(manager.GetRuleById("rule_steam_store_unlock")!.Enabled);

        // SaveUserOverrideAsync must throw ArgumentException on Gate 5 violation
        await Assert.ThrowsAsync<ArgumentException>(() => manager.SaveUserOverrideAsync(malicious));

        // Enabling rule_steam_store_unlock must automatically disable rule_steam_store in same MutexGroup
        await manager.SaveUserOverrideAsync(storeUnlock with { Enabled = true });
        Assert.False(manager.GetRuleById("rule_steam_store")!.Enabled);
        Assert.True(manager.GetRuleById("rule_steam_store_unlock")!.Enabled);
    }

    [Fact]
    public async Task RulesManager_WorkshopRuleAutomaticallySupersedesConflictingBuiltinRule()
    {
        var builtinDir = Path.Combine(_tempDir, "conflict", "builtin");
        var workshopDir = Path.Combine(_tempDir, "conflict", "workshop");
        var userDir = Path.Combine(_tempDir, "conflict", "user");
        Directory.CreateDirectory(builtinDir);
        Directory.CreateDirectory(workshopDir);

        var builtinSteam = new RuleDocument
        {
            Id = "rule_0001",
            Priority = 100,
            Enabled = true,
            Metadata = new RuleMetadata { Title = "Builtin Steam" },
            Match = new RuleMatch { Domains = ["steamcommunity.com", "store.steampowered.com"] },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Mirage }
        };
        var workshopSteam = new RuleDocument
        {
            Id = "rule_steam_community",
            Priority = 100,
            Enabled = true,
            MutexGroup = "steam_community",
            Metadata = new RuleMetadata { Title = "Workshop Steam Community", Author = "workshop" },
            Match = new RuleMatch { Domains = ["steamcommunity.com", "www.steamcommunity.com"] },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Mirage }
        };

        await File.WriteAllBytesAsync(
            Path.Combine(builtinDir, "rule_0001.json"),
            JsonSerializer.SerializeToUtf8Bytes(builtinSteam, FragMirageJsonContext.Default.RuleDocument));
        var wsPath = Path.Combine(workshopDir, "rule_steam_community.json");
        await File.WriteAllBytesAsync(
            wsPath,
            JsonSerializer.SerializeToUtf8Bytes(workshopSteam, FragMirageJsonContext.Default.RuleDocument));

        var manager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = builtinDir,
            WorkshopDirectory = workshopDir,
            UserDirectory = userDir
        });
        await manager.ReloadAsync();

        // Builtin rule_0001 stays visible (NOT hidden), greyed out (Enabled=false), and annotated with ConflictWith
        var shadowed = manager.GetRuleById("rule_0001");
        Assert.NotNull(shadowed);
        Assert.False(shadowed!.Enabled);
        Assert.Equal("Workshop Steam Community", shadowed.ConflictWith);
        Assert.True(manager.TryMatchDomain("steamcommunity.com", out var matched));
        Assert.Equal("rule_steam_community", matched!.Id);

        // Removing the Workshop rule restores builtin rule_0001 automatically (Enabled=true, ConflictWith=null)
        File.Delete(wsPath);
        await manager.ReloadAsync();
        var restoredRule = manager.GetRuleById("rule_0001");
        Assert.NotNull(restoredRule);
        Assert.True(restoredRule!.Enabled);
        Assert.Null(restoredRule.ConflictWith);
        Assert.True(manager.TryMatchDomain("steamcommunity.com", out var restored));
        Assert.Equal("rule_0001", restored!.Id);
    }

    [Fact]
    public async Task SteamCommunitySuite_ValidatesAndInstallsCleanlyViaWorkshopManager()
    {
        var repoRoot = FindCommunityRulesRepoRoot();
        var ruleIds = new[]
        {
            "rule_steam_store",
            "rule_steam_store_unlock",
            "rule_steam_community",
            "rule_steam_community_unlock"
        };

        byte[] poolBytes;
        Dictionary<string, byte[]> ruleBlobs;
        byte[] packBytes;

        if (repoRoot is not null)
        {
            var poolPath = Path.Combine(repoRoot, "pools", "akamai_steam_edge.json");
            var packPath = Path.Combine(repoRoot, "packs", "pack_steam_suite.json");
            Assert.True(File.Exists(poolPath), $"Missing {poolPath}");
            Assert.True(File.Exists(packPath), $"Missing {packPath}");

            poolBytes = await File.ReadAllBytesAsync(poolPath);
            packBytes = await File.ReadAllBytesAsync(packPath);
            ruleBlobs = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            foreach (var id in ruleIds)
            {
                var rPath = Path.Combine(repoRoot, "rules", $"{id}.json");
                Assert.True(File.Exists(rPath), $"Missing {rPath}");
                ruleBlobs[id] = await File.ReadAllBytesAsync(rPath);
            }
        }
        else
        {
            // Fallback for isolated CI runners where sibling FragMirage-Community-Rules repo is not checked out
            (poolBytes, ruleBlobs, packBytes) = BuildCanonicalSteamSuiteFixtures();
        }

        var poolDef = JsonSerializer.Deserialize(poolBytes, FragMirageJsonContext.Default.EdgePoolDefinition);
        Assert.NotNull(poolDef);
        Assert.Equal("akamai_steam_edge", poolDef!.PoolKey);
        Assert.Equal(CdnVendor.Akamai, poolDef.Vendor);
        Assert.NotEmpty(poolDef.SeedIps);
        foreach (var ip in poolDef.SeedIps)
        {
            Assert.True(
                CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Akamai, IPAddress.Parse(ip)),
                $"Seed IP {ip} must fall within Akamai supernet baseline");
        }

        var (publicPem, privatePem) = WorkshopSignatureVerifier.GenerateKeyPair();
        const string commitSha = "abcdef1234567890abcdef1234567890abcdef12";

        var transport = new InMemorySteamWorkshopTransport();
        transport.SetBlob(commitSha, "pools/akamai_steam_edge.json", poolBytes);

        var ruleEntries = new List<WorkshopRuleEntry>();
        foreach (var id in ruleIds)
        {
            var rBytes = ruleBlobs[id];
            var rDoc = JsonSerializer.Deserialize(rBytes, FragMirageJsonContext.Default.RuleDocument);
            Assert.NotNull(rDoc);
            Assert.True(PathTransformValidator.ValidateRule(rDoc, out var err), $"Rule {id} failed Gate 5: {err}");

            transport.SetBlob(commitSha, $"rules/{id}.json", rBytes);
            ruleEntries.Add(new WorkshopRuleEntry
            {
                Id = rDoc!.Id,
                Title = rDoc.Metadata.Title ?? rDoc.Id,
                Engine = rDoc.Connection.Engine,
                MutexGroup = rDoc.MutexGroup,
                Path = $"rules/{id}.json",
                Sha256 = WorkshopSignatureVerifier.ComputeSha256Hex(rBytes),
                Dependencies = rDoc.Dependencies ?? new RuleDependencies()
            });
        }

        var packDoc = JsonSerializer.Deserialize(
            packBytes,
            FragMirageJsonContext.Default.WorkshopPackEntry);
        Assert.NotNull(packDoc);
        Assert.Equal("pack_steam_suite", packDoc!.Id);
        Assert.Equal(4, packDoc.EffectiveRuleIds.Count);

        var indexDoc = new WorkshopIndexDocument
        {
            CommitSha = commitSha,
            Pools =
            [
                new WorkshopPoolEntry
                {
                    PoolKey = poolDef.PoolKey,
                    Title = "Akamai Steam Edge",
                    Vendor = poolDef.Vendor,
                    Provider = poolDef.Provider,
                    Path = "pools/akamai_steam_edge.json",
                    Sha256 = WorkshopSignatureVerifier.ComputeSha256Hex(poolBytes)
                }
            ],
            Rules = ruleEntries,
            Packs = [packDoc]
        };

        var indexBytes = JsonSerializer.SerializeToUtf8Bytes(indexDoc, FragMirageJsonContext.Default.WorkshopIndexDocument);
        var sigBytes = WorkshopSignatureVerifier.Sign(indexBytes, privatePem);
        transport.SetBlob("main", "dist/index.json", indexBytes);
        transport.SetBlob("main", "dist/index.sig", sigBytes);

        var rulesManager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = Path.Combine(_tempDir, "rules", "builtin"),
            WorkshopDirectory = Path.Combine(_tempDir, "rules", "workshop"),
            UserDirectory = Path.Combine(_tempDir, "rules", "user")
        });
        await rulesManager.ReloadAsync();

        var socketFactory = new DaemonSocketFactory(new SelfPortRegistry());
        using var edgeOpt = new EdgeOptManager(new AnycastCidrScanner(), new GeoDnsEcsCollector(socketFactory), new EndpointProber(socketFactory));
        var mirageStub = new StubSteamMirageEngine();

        using var client = new WorkshopClient(transport, new WorkshopClientOptions { PublicKeyPem = publicPem });
        var manager = new WorkshopManager(
            client,
            rulesManager,
            edgeOpt,
            mirageStub,
            new WorkshopManagerOptions
            {
                WorkshopRootDirectory = Path.Combine(_tempDir, "workshop"),
                WorkshopRulesDirectory = Path.Combine(_tempDir, "rules", "workshop")
            });

        var installResult = await manager.InstallAsync(new WorkshopInstallRequestDto { PackId = "pack_steam_suite" });
        Assert.True(installResult.Success, installResult.ErrorMessage);
        Assert.Equal(4, installResult.InstalledRuleIds.Count);
        Assert.Contains("akamai_steam_edge", installResult.InstalledPoolKeys);
        Assert.Equal(CdnVendor.Akamai, edgeOpt.GetPoolVendor("akamai_steam_edge"));

        // Standard rules enabled by default, unlock variants disabled by default in matching MutexGroups
        var storeRule = rulesManager.GetRuleById("rule_steam_store")!;
        var storeUnlockRule = rulesManager.GetRuleById("rule_steam_store_unlock")!;
        var commRule = rulesManager.GetRuleById("rule_steam_community")!;
        var commUnlockRule = rulesManager.GetRuleById("rule_steam_community_unlock")!;

        Assert.True(storeRule.Enabled);
        Assert.False(storeUnlockRule.Enabled);
        Assert.Equal("steam_store", storeRule.MutexGroup);
        Assert.Equal("steam_store", storeUnlockRule.MutexGroup);
        Assert.NotEmpty(storeUnlockRule.Connection.MirageOptions.PathTransforms);

        Assert.True(commRule.Enabled);
        Assert.False(commUnlockRule.Enabled);
        Assert.Equal("steam_community", commRule.MutexGroup);
        Assert.Equal("steam_community", commUnlockRule.MutexGroup);
        Assert.NotEmpty(commUnlockRule.Connection.MirageOptions.PathTransforms);
    }

    private static string? FindCommunityRulesRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "FragMirage-Community-Rules");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        return null;
    }

    private static (byte[] PoolBytes, Dictionary<string, byte[]> RuleBlobs, byte[] PackBytes) BuildCanonicalSteamSuiteFixtures()
    {
        var pool = new EdgePoolDefinition
        {
            PoolKey = "akamai_steam_edge",
            Vendor = CdnVendor.Akamai,
            Provider = IpOptimizationProvider.GeoDnsEcs,
            ProbeCname = "steamcommunity-a.akamaihd.net.edgesuite.net",
            EcsProbeDomains = ["steamstore-a.akamaihd.net.edgesuite.net", "steamcommunity-a.akamaihd.net.edgesuite.net"],
            SeedIps = ["23.48.5.25", "23.60.96.159", "23.204.80.234", "23.32.238.243"],
            StaticFallbackIps = ["23.48.5.25", "23.60.96.159", "23.204.80.234", "23.32.238.243"],
            ProbeHost = "steamcommunity.com",
            VerifyUpstreamCert = true
        };

        var rules = new[]
        {
            new RuleDocument
            {
                Id = "rule_steam_store",
                Priority = 100,
                Enabled = true,
                MutexGroup = "steam_store",
                Metadata = new RuleMetadata { Title = "Steam Store (Standard)", Author = "community" },
                Dependencies = new RuleDependencies { Pools = ["akamai_steam_edge"] },
                Match = new RuleMatch { Domains = ["store.steampowered.com"] },
                IpOptimization = new IpOptimizationConfig { Enabled = true, Provider = IpOptimizationProvider.GeoDnsEcs, PoolKey = "akamai_steam_edge" },
                Connection = new ConnectionConfig { Engine = ConnectionEngine.Mirage, MirageOptions = new MirageOptions { CertPolicy = UpstreamCertPolicy.VendorSharedEdgeCert } }
            },
            new RuleDocument
            {
                Id = "rule_steam_store_unlock",
                Priority = 100,
                Enabled = false,
                MutexGroup = "steam_store",
                Metadata = new RuleMetadata { Title = "Steam Store (Unlock)", Author = "community" },
                Dependencies = new RuleDependencies { Pools = ["akamai_steam_edge"] },
                Match = new RuleMatch { Domains = ["store.steampowered.com"] },
                IpOptimization = new IpOptimizationConfig { Enabled = true, Provider = IpOptimizationProvider.GeoDnsEcs, PoolKey = "akamai_steam_edge" },
                Connection = new ConnectionConfig
                {
                    Engine = ConnectionEngine.Mirage,
                    MirageOptions = new MirageOptions
                    {
                        CertPolicy = UpstreamCertPolicy.VendorSharedEdgeCert,
                        PathTransforms =
                        [
                            new PathScopedHeaderTransform
                            {
                                PathPatterns = ["/app/*", "/agecheck/*", "/sub/*", "/bundle/*", "/appreviews/*"],
                                Methods = ["GET", "HEAD"],
                                AppendUserAgent = "Googlebot/2.1 (+http://www.google.com/bot.html)",
                                UpsertCookies = new Dictionary<string, string> { ["birthtime"] = "0", ["lastagecheckage"] = "1-0-1990", ["wants_mature_content"] = "1" },
                                StripCookieKeys = ["steamCountry"]
                            }
                        ]
                    }
                }
            },
            new RuleDocument
            {
                Id = "rule_steam_community",
                Priority = 100,
                Enabled = true,
                MutexGroup = "steam_community",
                Metadata = new RuleMetadata { Title = "Steam Community (Standard)", Author = "community" },
                Dependencies = new RuleDependencies { Pools = ["akamai_steam_edge"] },
                Match = new RuleMatch { Domains = ["steamcommunity.com"] },
                IpOptimization = new IpOptimizationConfig { Enabled = true, Provider = IpOptimizationProvider.GeoDnsEcs, PoolKey = "akamai_steam_edge" },
                Connection = new ConnectionConfig { Engine = ConnectionEngine.Mirage, MirageOptions = new MirageOptions { CertPolicy = UpstreamCertPolicy.VendorSharedEdgeCert } }
            },
            new RuleDocument
            {
                Id = "rule_steam_community_unlock",
                Priority = 100,
                Enabled = false,
                MutexGroup = "steam_community",
                Metadata = new RuleMetadata { Title = "Steam Community (Unlock)", Author = "community" },
                Dependencies = new RuleDependencies { Pools = ["akamai_steam_edge"] },
                Match = new RuleMatch { Domains = ["steamcommunity.com"] },
                IpOptimization = new IpOptimizationConfig { Enabled = true, Provider = IpOptimizationProvider.GeoDnsEcs, PoolKey = "akamai_steam_edge" },
                Connection = new ConnectionConfig
                {
                    Engine = ConnectionEngine.Mirage,
                    MirageOptions = new MirageOptions
                    {
                        CertPolicy = UpstreamCertPolicy.VendorSharedEdgeCert,
                        PathTransforms =
                        [
                            new PathScopedHeaderTransform
                            {
                                PathPatterns = ["*/discussions*", "/forum/*", "/comment/*"],
                                Methods = ["GET", "HEAD"],
                                AppendUserAgent = "Googlebot/2.1 (+http://www.google.com/bot.html)",
                                UpsertCookies = new Dictionary<string, string> { ["birthtime"] = "0", ["lastagecheckage"] = "1-0-1990", ["wants_mature_content"] = "1" },
                                StripCookieKeys = ["steamLoginSecure", "steamCountry"]
                            }
                        ]
                    }
                }
            }
        };

        var pack = new WorkshopPackEntry
        {
            Id = "pack_steam_suite",
            Title = "Steam Suite",
            Rules = rules.Select(r => r.Id).ToArray()
        };

        var poolBytes = JsonSerializer.SerializeToUtf8Bytes(pool, FragMirageJsonContext.Default.EdgePoolDefinition);
        var ruleBlobs = rules.ToDictionary(
            r => r.Id,
            r => JsonSerializer.SerializeToUtf8Bytes(r, FragMirageJsonContext.Default.RuleDocument),
            StringComparer.OrdinalIgnoreCase);
        var packBytes = JsonSerializer.SerializeToUtf8Bytes(pack, FragMirageJsonContext.Default.WorkshopPackEntry);

        return (poolBytes, ruleBlobs, packBytes);
    }

    private sealed class InMemorySteamWorkshopTransport : IWorkshopTransport
    {
        private readonly Dictionary<string, byte[]> _blobs = new(StringComparer.OrdinalIgnoreCase);

        public void SetBlob(string refSpec, string path, byte[] bytes) => _blobs[$"{refSpec}:{path}"] = bytes;

        public Task<WorkshopFetchedBlob> FetchAsync(string relativePath, string refSpec, bool noCache, CancellationToken cancellationToken)
        {
            if (_blobs.TryGetValue($"{refSpec}:{relativePath}", out var bytes))
            {
                return Task.FromResult(new WorkshopFetchedBlob(bytes, "mock.mirror"));
            }

            throw new HttpRequestException($"Mock blob not found: {refSpec}:{relativePath}");
        }

        public void Dispose() { }
    }

    private sealed class StubSteamMirageEngine : IMirageEngine
    {
        public bool IsRunning => false;
        public IPEndPoint? ListenEndPoint => null;
        public Task StartAsync(MirageStartOptions options, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task ReloadRoutesAsync(IReadOnlyList<RuleDocument> rules, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
