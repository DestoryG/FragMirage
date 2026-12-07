using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using FragMirage.Contracts.Serialization;
using FragMirage.Contracts.Workshop;
using FragMirage.Daemon.Workshop;
using FragMirage.EdgeOpt;
using FragMirage.Engine.Frag;
using FragMirage.Engine.Mirage;
using FragMirage.Ingress;
using FragMirage.Ingress.Windows;
using FragMirage.Rules;
using Xunit;

namespace FragMirage.Tests;

public sealed class WorkshopAndAntiMitmTests : IDisposable
{
    private readonly string _tempDir;

    public WorkshopAndAntiMitmTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"fragmirage_ws_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    // (a) ECDSA P-256 normal verification & tamper rejection
    [Fact]
    public async Task WorkshopSignatureVerifier_AcceptsValidSignature_AndRejectsTamperedIndex()
    {
        var (publicPem, privatePem) = WorkshopSignatureVerifier.GenerateKeyPair();
        var indexDoc = new WorkshopIndexDocument
        {
            CommitSha = "abcdef1234567890abcdef1234567890abcdef12",
            Pools = [],
            Rules = [],
            Packs = []
        };

        var indexBytes = JsonSerializer.SerializeToUtf8Bytes(indexDoc, FragMirageJsonContext.Default.WorkshopIndexDocument);
        var sigBytes = WorkshopSignatureVerifier.Sign(indexBytes, privatePem);

        Assert.True(WorkshopSignatureVerifier.VerifySignature(indexBytes, sigBytes, publicPem));

        // Base64-encoded signature in index.sig must also verify cleanly
        var base64SigBytes = Encoding.ASCII.GetBytes(Convert.ToBase64String(sigBytes));
        Assert.True(WorkshopSignatureVerifier.VerifyRawOrBase64Signature(indexBytes, base64SigBytes, publicPem));

        // Tamper 1 byte of index.json -> verification MUST fail
        var tamperedBytes = (byte[])indexBytes.Clone();
        tamperedBytes[tamperedBytes.Length / 2] ^= 0x01;
        Assert.False(WorkshopSignatureVerifier.VerifySignature(tamperedBytes, sigBytes, publicPem));

        // Verify WorkshopClient end-to-end accepts valid and throws on tampered
        var transport = new InMemoryWorkshopTransport();
        transport.SetBlob("main", "dist/index.json", indexBytes);
        transport.SetBlob("main", "dist/index.sig", sigBytes);

        using var client = new WorkshopClient(transport, new WorkshopClientOptions { PublicKeyPem = publicPem });
        var (fetched, mirror) = await client.FetchVerifiedIndexAsync();
        Assert.Equal(indexDoc.CommitSha, fetched.CommitSha);
        Assert.Equal("mock.mirror", mirror);

        // Now tamper index.json on the mirror -> must throw InvalidOperationException
        transport.SetBlob("main", "dist/index.json", tamperedBytes);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.FetchVerifiedIndexAsync());
    }

    // (b) CdnVendorTrustBaseline ASN Supernet Fence (Gate 3)
    [Fact]
    public void CdnVendorTrustBaseline_AllowsLegitCdnIps_AndBlocksForgedPrivateVpsIps()
    {
        // Legitimate official CDN IPs
        Assert.True(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Cloudflare, IPAddress.Parse("104.18.42.239")));
        Assert.True(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Cloudflare, IPAddress.Parse("172.64.145.17")));
        Assert.True(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Fastly, IPAddress.Parse("151.101.1.229")));
        Assert.True(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Akamai, IPAddress.Parse("23.48.5.25")));
        Assert.True(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.CloudFront, IPAddress.Parse("18.65.219.109")));

        // Forged private VPS / attacker IPs MUST be blocked
        Assert.False(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Cloudflare, IPAddress.Parse("45.33.32.156")));
        Assert.False(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Fastly, IPAddress.Parse("198.51.100.7")));
        Assert.False(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.Akamai, IPAddress.Parse("1.2.3.4")));
        Assert.False(CdnVendorTrustBaseline.IsIpAllowedForVendor(CdnVendor.CloudFront, IPAddress.Parse("104.18.42.239")));

        // CIDR fence check
        Assert.True(CdnVendorTrustBaseline.IsCidrAllowedForVendor(CdnVendor.Cloudflare, "104.18.0.0/16"));
        Assert.False(CdnVendorTrustBaseline.IsCidrAllowedForVendor(CdnVendor.Cloudflare, "45.33.0.0/16"));
        Assert.False(CdnVendorTrustBaseline.IsCidrAllowedForVendor(CdnVendor.Cloudflare, "0.0.0.0/0"));

        // EdgeOptManager.RegisterPool must drop out-of-fence SeedIps automatically
        var socketFactory = new DaemonSocketFactory(new SelfPortRegistry());
        using var edgeOpt = new EdgeOptManager(new AnycastCidrScanner(), new GeoDnsEcsCollector(socketFactory), new EndpointProber(socketFactory));
        edgeOpt.RegisterPool(new EdgePoolDefinition
        {
            PoolKey = "test_cf_fenced",
            Vendor = CdnVendor.Cloudflare,
            Provider = IpOptimizationProvider.Static,
            SeedIps = ["45.33.32.156", "104.18.42.239"],
            StaticFallbackIps = ["198.51.100.7", "172.64.145.17"]
        });

        // First seed IP (45.33.32.156) was stripped by Gate 3, so cold-start GetBestIp serves 104.18.42.239
        Assert.Equal(IPAddress.Parse("104.18.42.239"), edgeOpt.GetBestIp("test_cf_fenced"));

        // A pool containing ONLY forged private VPS IPs for Cloudflare must yield null
        edgeOpt.RegisterPool(new EdgePoolDefinition
        {
            PoolKey = "test_cf_all_forged",
            Vendor = CdnVendor.Cloudflare,
            Provider = IpOptimizationProvider.Static,
            SeedIps = ["45.33.32.156"],
            StaticFallbackIps = ["198.51.100.7"]
        });
        Assert.Null(edgeOpt.GetBestIp("test_cf_all_forged"));
    }

    // (c) Mirage Gate 1 (Self-CA Blacklist) + Gate 2 (UpstreamCertPolicy) + Gate 4 (Redirect302 / StaticRespond)
    [Fact]
    public void MirageAntiMitmGates_BlockSelfCaLoopback_EnforceUpstreamCertPolicy_AndRestrictActions()
    {
        using var localCa = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, "local_ca"),
            RootCaCommonName = "FragMirage Local Root CA"
        });
        var localRoot = localCa.GetOrCreateRootCa();
        var localThumbprint = localRoot.Thumbprint;
        var selfSignedLeaf = localCa.GetOrCreateLeafCertificate("store.steampowered.com");

        // Gate 1: Certificate signed by FragMirage Local Root CA MUST be rejected even if trusted root matches,
        // AND community rules cannot bypass via VerifyUpstreamCert = false
        var bypassAttemptOpts = new MirageOptions
        {
            VerifyUpstreamCert = false,
            SniOverride = "",
            UpstreamCertPolicy = UpstreamCertPolicy.StrictTargetDomain
        };
        Assert.False(UpstreamCertificateValidator.Validate(
            selfSignedLeaf,
            chain: null,
            SslPolicyErrors.None,
            bypassAttemptOpts,
            ["store.steampowered.com"],
            additionalTrustedRoot: localRoot,
            blacklistedLocalRootThumbprint: localThumbprint,
            isCommunityRule: true,
            poolVendor: CdnVendor.Akamai,
            targetHost: "store.steampowered.com"));

        // Create an independent legitimate upstream CA for Gate 2 policy tests
        using var publicCa = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, "public_ca"),
            RootCaCommonName = "Mock Public WebPKI CA"
        });
        var publicRoot = publicCa.GetOrCreateRootCa();
        var akamaiSharedCert = publicCa.GetOrCreateLeafCertificate("a248.e.akamai.net");
        var attackerWorkerCert = publicCa.GetOrCreateLeafCertificate("evil-mitm.workers.dev");
        var targetCert = publicCa.GetOrCreateLeafCertificate("store.steampowered.com");

        // Gate 2a: Community StrictTargetDomain rejects attacker SAN even if AllowedCertDomains tries to whitelist it
        var strictOpts = new MirageOptions
        {
            VerifyUpstreamCert = true,
            SniOverride = "",
            UpstreamCertPolicy = UpstreamCertPolicy.StrictTargetDomain,
            AllowedCertDomains = ["evil-mitm.workers.dev"]
        };
        Assert.False(UpstreamCertificateValidator.Validate(
            attackerWorkerCert, null, SslPolicyErrors.None, strictOpts, ["store.steampowered.com"],
            additionalTrustedRoot: publicRoot, blacklistedLocalRootThumbprint: localThumbprint,
            isCommunityRule: true, poolVendor: CdnVendor.Cloudflare, targetHost: "store.steampowered.com"));

        Assert.True(UpstreamCertificateValidator.Validate(
            targetCert, null, SslPolicyErrors.None, strictOpts, ["store.steampowered.com"],
            additionalTrustedRoot: publicRoot, blacklistedLocalRootThumbprint: localThumbprint,
            isCommunityRule: true, poolVendor: CdnVendor.Cloudflare, targetHost: "store.steampowered.com"));

        // Gate 2b: VendorSharedEdgeCert accepts Akamai shared edge cert with empty SNI,
        // rejects Cloudflare (not supported for VendorSharedEdgeCert), and rejects non-empty SNI
        var sharedEdgeOpts = new MirageOptions
        {
            VerifyUpstreamCert = true,
            SniOverride = "",
            UpstreamCertPolicy = UpstreamCertPolicy.VendorSharedEdgeCert
        };
        Assert.True(UpstreamCertificateValidator.Validate(
            akamaiSharedCert, null, SslPolicyErrors.None, sharedEdgeOpts, ["store.steampowered.com"],
            additionalTrustedRoot: publicRoot, blacklistedLocalRootThumbprint: localThumbprint,
            isCommunityRule: true, poolVendor: CdnVendor.Akamai, targetHost: "store.steampowered.com"));

        Assert.False(UpstreamCertificateValidator.Validate(
            akamaiSharedCert, null, SslPolicyErrors.None, sharedEdgeOpts, ["store.steampowered.com"],
            additionalTrustedRoot: publicRoot, blacklistedLocalRootThumbprint: localThumbprint,
            isCommunityRule: true, poolVendor: CdnVendor.Cloudflare, targetHost: "store.steampowered.com"));

        var nonEmptySniSharedOpts = sharedEdgeOpts with { SniOverride = "front.example.com" };
        Assert.False(UpstreamCertificateValidator.Validate(
            akamaiSharedCert, null, SslPolicyErrors.None, nonEmptySniSharedOpts, ["store.steampowered.com"],
            additionalTrustedRoot: publicRoot, blacklistedLocalRootThumbprint: localThumbprint,
            isCommunityRule: true, poolVendor: CdnVendor.Akamai, targetHost: "store.steampowered.com"));

        // Gate 4: Redirect302 & StaticRespond restrictions
        Assert.True(CdnVendorTrustBaseline.IsTrustedRedirectHost("cdn.akamaihd.net"));
        Assert.True(CdnVendorTrustBaseline.IsTrustedRedirectHost("dl.steamstatic.com"));
        Assert.False(CdnVendorTrustBaseline.IsTrustedRedirectHost("phishing-evil.com"));

        Assert.True(CdnVendorTrustBaseline.IsAllowedStaticRespond(new MirageOptions
        {
            StaticBody = "{\"ok\":true}",
            StaticHeaders = new Dictionary<string, string> { ["Content-Type"] = "application/json; charset=utf-8" }
        }, out _));

        Assert.False(CdnVendorTrustBaseline.IsAllowedStaticRespond(new MirageOptions
        {
            StaticBody = "<script>alert(1)</script>",
            StaticHeaders = new Dictionary<string, string> { ["Content-Type"] = "text/html" }
        }, out _));

        Assert.False(CdnVendorTrustBaseline.IsAllowedStaticRespond(new MirageOptions
        {
            StaticBody = new string('A', 5000),
            StaticHeaders = new Dictionary<string, string> { ["Content-Type"] = "text/plain" }
        }, out _));
    }

    // (d) Shared pool deduplication, reference counting GC, and user override preservation
    [Fact]
    public async Task WorkshopManager_DeduplicatesSharedPool_GcOnZeroRefCount_AndPreservesUserOverrides()
    {
        var (publicPem, privatePem) = WorkshopSignatureVerifier.GenerateKeyPair();
        const string commitSha = "1111222233334444555566667777888899990000";

        var sharedPool = new EdgePoolDefinition
        {
            PoolKey = "ws_shared_cf",
            Vendor = CdnVendor.Cloudflare,
            Provider = IpOptimizationProvider.Static,
            SeedIps = ["104.18.42.239"],
            StaticFallbackIps = ["172.64.145.17"]
        };
        var poolBytes = JsonSerializer.SerializeToUtf8Bytes(sharedPool, FragMirageJsonContext.Default.EdgePoolDefinition);
        var poolSha = WorkshopSignatureVerifier.ComputeSha256Hex(poolBytes);

        var ruleA = new RuleDocument
        {
            Id = "rule_ws_a",
            Priority = 100,
            Enabled = true,
            Metadata = new RuleMetadata { Title = "Workshop Rule A" },
            Dependencies = new RuleDependencies { Pools = ["ws_shared_cf"] },
            Match = new RuleMatch { Domains = ["site-a.example"] },
            IpOptimization = new IpOptimizationConfig { Enabled = true, Provider = IpOptimizationProvider.Static, PoolKey = "ws_shared_cf" },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Frag, FragOptions = new FragOptions { LockedStrategy = FragStrategy.L2_TcpSplitSni } }
        };
        var ruleABytes = JsonSerializer.SerializeToUtf8Bytes(ruleA, FragMirageJsonContext.Default.RuleDocument);
        var ruleASha = WorkshopSignatureVerifier.ComputeSha256Hex(ruleABytes);

        var ruleB = new RuleDocument
        {
            Id = "rule_ws_b",
            Priority = 100,
            Enabled = true,
            Metadata = new RuleMetadata { Title = "Workshop Rule B" },
            Dependencies = new RuleDependencies { Pools = ["ws_shared_cf"] },
            Match = new RuleMatch { Domains = ["site-b.example"] },
            IpOptimization = new IpOptimizationConfig { Enabled = true, Provider = IpOptimizationProvider.Static, PoolKey = "ws_shared_cf" },
            Connection = new ConnectionConfig { Engine = ConnectionEngine.Frag }
        };
        var ruleBBytes = JsonSerializer.SerializeToUtf8Bytes(ruleB, FragMirageJsonContext.Default.RuleDocument);
        var ruleBSha = WorkshopSignatureVerifier.ComputeSha256Hex(ruleBBytes);

        var indexDoc = new WorkshopIndexDocument
        {
            CommitSha = commitSha,
            Pools =
            [
                new WorkshopPoolEntry
                {
                    PoolKey = "ws_shared_cf",
                    Title = "Shared CF",
                    Vendor = CdnVendor.Cloudflare,
                    Provider = IpOptimizationProvider.Static,
                    Path = "pools/ws_shared_cf.json",
                    Sha256 = poolSha
                }
            ],
            Rules =
            [
                new WorkshopRuleEntry
                {
                    Id = "rule_ws_a",
                    Title = "Workshop Rule A",
                    Engine = ConnectionEngine.Frag,
                    Path = "rules/rule_ws_a.json",
                    Sha256 = ruleASha,
                    Dependencies = new RuleDependencies { Pools = ["ws_shared_cf"] }
                },
                new WorkshopRuleEntry
                {
                    Id = "rule_ws_b",
                    Title = "Workshop Rule B",
                    Engine = ConnectionEngine.Frag,
                    Path = "rules/rule_ws_b.json",
                    Sha256 = ruleBSha,
                    Dependencies = new RuleDependencies { Pools = ["ws_shared_cf"] }
                }
            ],
            Packs =
            [
                new WorkshopPackEntry { Id = "starter", Title = "Starter", RuleIds = ["rule_ws_a", "rule_ws_b"] }
            ]
        };

        var indexBytes = JsonSerializer.SerializeToUtf8Bytes(indexDoc, FragMirageJsonContext.Default.WorkshopIndexDocument);
        var sigBytes = WorkshopSignatureVerifier.Sign(indexBytes, privatePem);

        var transport = new InMemoryWorkshopTransport();
        transport.SetBlob("main", "dist/index.json", indexBytes);
        transport.SetBlob("main", "dist/index.sig", sigBytes);
        transport.SetBlob(commitSha, "pools/ws_shared_cf.json", poolBytes);
        transport.SetBlob(commitSha, "rules/rule_ws_a.json", ruleABytes);
        transport.SetBlob(commitSha, "rules/rule_ws_b.json", ruleBBytes);

        var rulesManager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = Path.Combine(_tempDir, "rules", "builtin"),
            WorkshopDirectory = Path.Combine(_tempDir, "rules", "workshop"),
            UserDirectory = Path.Combine(_tempDir, "rules", "user")
        });
        await rulesManager.ReloadAsync();

        var socketFactory = new DaemonSocketFactory(new SelfPortRegistry());
        using var edgeOpt = new EdgeOptManager(new AnycastCidrScanner(), new GeoDnsEcsCollector(socketFactory), new EndpointProber(socketFactory));
        var mirageStub = new StubMirageEngine();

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

        // 1. Install rule A -> fetches pool once
        var resA = await manager.InstallAsync(new WorkshopInstallRequestDto { RuleId = "rule_ws_a" });
        Assert.True(resA.Success);
        Assert.Contains("ws_shared_cf", resA.InstalledPoolKeys);
        Assert.Equal(1, transport.GetFetchCount("pools/ws_shared_cf.json"));
        Assert.NotNull(edgeOpt.GetBestIp("ws_shared_cf"));

        // 2. Install rule B (shares ws_shared_cf) -> pool is deduplicated (still fetched only once)
        var resB = await manager.InstallAsync(new WorkshopInstallRequestDto { RuleId = "rule_ws_b" });
        Assert.True(resB.Success);
        Assert.Empty(resB.InstalledPoolKeys);
        Assert.Equal(1, transport.GetFetchCount("pools/ws_shared_cf.json"));

        // 3. Save user AutoTuner override for rule_ws_a (L4_FakePacketDisorder), then re-install/update rule_ws_a -> user override preserved!
        var userOverride = rulesManager.GetRuleById("rule_ws_a")! with
        {
            Connection = new ConnectionConfig
            {
                Engine = ConnectionEngine.Frag,
                FragOptions = new FragOptions { LockedStrategy = FragStrategy.L4_FakePacketDisorder }
            }
        };
        await rulesManager.SaveUserOverrideAsync(userOverride);
        await manager.InstallAsync(new WorkshopInstallRequestDto { RuleId = "rule_ws_a" });
        Assert.Equal(FragStrategy.L4_FakePacketDisorder, rulesManager.GetRuleById("rule_ws_a")!.Connection.FragOptions.LockedStrategy);

        // Clean up user override so rule_ws_a doesn't pin ws_shared_cf as a user rule during uninstall GC check
        await rulesManager.DeleteUserOverrideAsync("rule_ws_a");

        // 4. Uninstall rule A -> RefCount drops 2 -> 1, shared pool MUST remain registered
        var unA = await manager.UninstallRuleAsync("rule_ws_a");
        Assert.True(unA.Success);
        Assert.Empty(unA.RemovedPoolKeys);
        Assert.NotNull(edgeOpt.GetBestIp("ws_shared_cf"));

        // 5. Uninstall rule B -> RefCount drops 1 -> 0, shared pool MUST be unregistered & deleted
        var unB = await manager.UninstallRuleAsync("rule_ws_b");
        Assert.True(unB.Success);
        Assert.Contains("ws_shared_cf", unB.RemovedPoolKeys);
        Assert.Null(edgeOpt.GetBestIp("ws_shared_cf"));
        Assert.False(File.Exists(Path.Combine(_tempDir, "workshop", "pools", "ws_shared_cf.json")));
    }

    // (e) Fastly multi-level shared cert SANs (*.a.ssl.fastly.net, *.global.ssl.fastly.net, default.ssl.fastly.net)
    [Theory]
    [InlineData("*.a.ssl.fastly.net", true)]
    [InlineData("*.global.ssl.fastly.net", true)]
    [InlineData("default.ssl.fastly.net", true)]
    [InlineData("edge.us.fastly.net", true)]
    [InlineData("evil-notfastly.net", false)]
    [InlineData("ssl.fastly.net.evil.com", false)]
    public void FastlyMultiLevelSharedCert_MatchesOfficialSuffixesOnly(string certSan, bool expectedAllowed)
    {
        Assert.Equal(expectedAllowed, CdnVendorTrustBaseline.IsVendorSharedCertNameAllowed(CdnVendor.Fastly, certSan));

        using var publicCa = new CertificateAuthorityService(new CertificateAuthorityOptions
        {
            CertDirectory = Path.Combine(_tempDir, $"fastly_ca_{Guid.NewGuid():N}"),
            RootCaCommonName = "Mock Fastly WebPKI CA"
        });
        var publicRoot = publicCa.GetOrCreateRootCa();
        var cert = publicCa.GetOrCreateLeafCertificate(certSan);

        var opts = new MirageOptions
        {
            SniOverride = "",
            CertPolicy = UpstreamCertPolicy.VendorSharedEdgeCert
        };

        var result = UpstreamCertificateValidator.Validate(
            cert, null, SslPolicyErrors.None, opts, ["imgur.com"],
            additionalTrustedRoot: publicRoot,
            blacklistedLocalRootThumbprint: null,
            isCommunityRule: true,
            poolVendor: CdnVendor.Fastly,
            targetHost: "imgur.com");

        Assert.Equal(expectedAllowed, result);
    }

    // (f) FakeIP non-443 dynamic TCP port preservation (:8443, :28500) + Frag ClientHello manipulation
    [Theory]
    [InlineData((ushort)8443)]
    [InlineData((ushort)28500)]
    public void FakeIpNon443DynamicPort_PreservesOriginalDstPortAcrossNatAndFrag(ushort dynamicPort)
    {
        var nat = new NatSessionTable();
        var clientIp = FakeIpTable.ToHostOrderUInt32(IPAddress.Parse("192.168.1.50"));
        var fakeIp = FakeIpTable.ToHostOrderUInt32(IPAddress.Parse("198.18.0.42"));
        var volunteerIp = FakeIpTable.ToHostOrderUInt32(IPAddress.Parse("203.0.113.77"));

        var session = nat.GetOrCreate(
            clientIp, 55123, fakeIp, dynamicPort, volunteerIp, dynamicPort,
            "node123.hath.network", "rule_ehentai_hath", ConnectionEngine.Frag);

        Assert.Equal(dynamicPort, session.OriginalDstPort);
        Assert.Equal(dynamicPort, session.TargetPort);
        Assert.True(nat.TryGetInboundMatch(volunteerIp, dynamicPort, 55123, out var matched));
        Assert.Equal(dynamicPort, matched.OriginalDstPort);

        // Build IPv4+TCP packet carrying TLS ClientHello on dynamicPort and verify L3_TcpDisorderSni preserves DstPort
        var clientHello = BuildSimpleClientHello("node123.hath.network");
        var pkt = new byte[20 + 20 + clientHello.Length];
        pkt[0] = 0x45;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)pkt.Length);
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), clientIp);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), volunteerIp);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), 55123);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dynamicPort);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(24, 4), 1000);
        pkt[32] = 0x50; // 20-byte TCP header
        pkt[33] = 0x18; // PSH + ACK
        clientHello.CopyTo(pkt.AsSpan(40));

        var out0 = new byte[pkt.Length + 64];
        var out1 = new byte[pkt.Length + 64];
        var out2 = new byte[pkt.Length + 64];

        var ok = PacketFragManipulator.TryManipulate(
            pkt, FragStrategy.L3_TcpDisorderSni, FakePacketMode.AutoTtl,
            out0, out1, out2, out var fragResult);

        Assert.True(ok);
        Assert.Equal(2, fragResult.PacketCount);
        Assert.Equal(dynamicPort, System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(out0.AsSpan(22, 2)));
        Assert.Equal(dynamicPort, System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(out1.AsSpan(22, 2)));
    }

    // (g) End-to-end integration test against real FragMirage-Community-Rules/ sample repository
    [Fact]
    public async Task CommunityRepoSamples_InstallImgurCivitaiAndEhentaiSuite_RefCount3_AndProtectedLocalPool()
    {
        var repoRoot = FindCommunityRepoRoot();
        if (repoRoot is null)
        {
            // Sibling FragMirage-Community-Rules repo not checked out in standalone build
            return;
        }

        var (publicPem, privatePem) = WorkshopSignatureVerifier.GenerateKeyPair();
        const string commitSha = "aabbccddeeff00112233445566778899aabbccdd";

        var transport = new InMemoryWorkshopTransport();
        var poolEntries = new List<WorkshopPoolEntry>();
        foreach (var poolFile in Directory.EnumerateFiles(Path.Combine(repoRoot!, "pools"), "*.json").OrderBy(p => p))
        {
            var raw = await File.ReadAllBytesAsync(poolFile);
            var def = JsonSerializer.Deserialize(raw, FragMirageJsonContext.Default.EdgePoolDefinition)!;
            var relPath = $"pools/{Path.GetFileName(poolFile)}";
            transport.SetBlob(commitSha, relPath, raw);
            poolEntries.Add(new WorkshopPoolEntry
            {
                PoolKey = def.PoolKey,
                Title = def.PoolKey,
                Vendor = def.Vendor,
                Provider = def.Provider,
                Path = relPath,
                Sha256 = WorkshopSignatureVerifier.ComputeSha256Hex(raw)
            });
        }

        var ruleEntries = new List<WorkshopRuleEntry>();
        foreach (var ruleFile in Directory.EnumerateFiles(Path.Combine(repoRoot!, "rules"), "*.json").OrderBy(r => r))
        {
            var raw = await File.ReadAllBytesAsync(ruleFile);
            var doc = JsonSerializer.Deserialize(raw, FragMirageJsonContext.Default.RuleDocument)!;
            var relPath = $"rules/{Path.GetFileName(ruleFile)}";
            transport.SetBlob(commitSha, relPath, raw);
            var deps = doc.Dependencies?.Pools ?? [];
            ruleEntries.Add(new WorkshopRuleEntry
            {
                Id = doc.Id,
                Title = doc.Metadata.Title,
                Engine = doc.Connection.Engine,
                Tags = doc.Metadata.Tags,
                Path = relPath,
                Sha256 = WorkshopSignatureVerifier.ComputeSha256Hex(raw),
                PoolDependencies = deps
            });
        }

        var packEntries = new List<WorkshopPackEntry>();
        foreach (var packFile in Directory.EnumerateFiles(Path.Combine(repoRoot!, "packs"), "*.json").OrderBy(p => p))
        {
            var raw = await File.ReadAllBytesAsync(packFile);
            var pack = JsonSerializer.Deserialize(raw, FragMirageJsonContext.Default.WorkshopPackEntry)!;
            packEntries.Add(pack);
        }

        var indexDoc = new WorkshopIndexDocument
        {
            CommitSha = commitSha,
            Pools = poolEntries,
            Rules = ruleEntries,
            Packs = packEntries
        };
        var indexBytes = JsonSerializer.SerializeToUtf8Bytes(indexDoc, FragMirageJsonContext.Default.WorkshopIndexDocument);
        var sigBase64 = Encoding.ASCII.GetBytes(Convert.ToBase64String(WorkshopSignatureVerifier.Sign(indexBytes, privatePem)));
        transport.SetBlob("main", "dist/index.json", indexBytes);
        transport.SetBlob("main", "dist/index.sig", sigBase64);

        var rulesManager = new RulesManager(new RulesManagerOptions
        {
            BuiltinDirectory = Path.Combine(_tempDir, "c_rules", "builtin"),
            WorkshopDirectory = Path.Combine(_tempDir, "c_rules", "workshop"),
            UserDirectory = Path.Combine(_tempDir, "c_rules", "user")
        });
        await rulesManager.ReloadAsync();

        var socketFactory = new DaemonSocketFactory(new SelfPortRegistry());
        using var edgeOpt = new EdgeOptManager(new AnycastCidrScanner(), new GeoDnsEcsCollector(socketFactory), new EndpointProber(socketFactory));
        using var client = new WorkshopClient(transport, new WorkshopClientOptions { PublicKeyPem = publicPem });
        var wsRoot = Path.Combine(_tempDir, "c_workshop");
        var manager = new WorkshopManager(
            client,
            rulesManager,
            edgeOpt,
            new StubMirageEngine(),
            new WorkshopManagerOptions
            {
                WorkshopRootDirectory = wsRoot,
                WorkshopRulesDirectory = Path.Combine(_tempDir, "c_rules", "workshop")
            });

        // Install rule_imgur, rule_civitai, and pack_ehentai_suite
        var rImgur = await manager.InstallAsync(new WorkshopInstallRequestDto { RuleId = "rule_imgur" });
        Assert.True(rImgur.Success, rImgur.ErrorMessage);
        Assert.Equal(CdnVendor.Fastly, edgeOpt.GetPoolVendor("fastly_slice_d"));
        Assert.Equal(UpstreamCertPolicy.VendorSharedEdgeCert, rulesManager.GetRuleById("rule_imgur")!.Connection.MirageOptions.EffectiveCertPolicy);

        var rCivitai = await manager.InstallAsync(new WorkshopInstallRequestDto { RuleId = "rule_civitai" });
        Assert.True(rCivitai.Success, rCivitai.ErrorMessage);

        var rPack = await manager.InstallAsync(new WorkshopInstallRequestDto { PackId = "pack_ehentai_suite" });
        Assert.True(rPack.Success, rPack.ErrorMessage);
        Assert.Equal(4, rPack.InstalledRuleIds.Count);

        // Verify cloudflare_anycast_edge RefCount == 3 (rule_civitai + rule_ehentai_front + rule_exhentai)
        var stateJson = await File.ReadAllBytesAsync(Path.Combine(wsRoot, "state.json"));
        var state = JsonSerializer.Deserialize(stateJson, FragMirageJsonContext.Default.WorkshopStateDocument)!;
        Assert.Equal(3, state.InstalledPools["cloudflare_anycast_edge"].RefCount);
        Assert.Equal(1, state.InstalledPools["fastly_slice_d"].RefCount);

        // Uninstall sequentially: RefCount 3 -> 2 -> 1 -> 0 (GC triggers only at 0)
        var u1 = await manager.UninstallRuleAsync("rule_civitai");
        Assert.True(u1.Success);
        Assert.Empty(u1.RemovedPoolKeys);

        var u2 = await manager.UninstallRuleAsync("rule_ehentai_front");
        Assert.True(u2.Success);
        Assert.Empty(u2.RemovedPoolKeys);

        var u3 = await manager.UninstallRuleAsync("rule_exhentai");
        Assert.True(u3.Success);
        Assert.Contains("cloudflare_anycast_edge", u3.RemovedPoolKeys);
        Assert.Null(edgeOpt.GetBestIp("cloudflare_anycast_edge"));

        // Verify ProtectedLocalPoolDirectories prevents GC deletion of pre-existing local pools
        var localPoolsDir = Path.Combine(_tempDir, "protected_local_pools");
        Directory.CreateDirectory(localPoolsDir);
        File.Copy(Path.Combine(repoRoot!, "pools", "cloudflare_anycast_edge.json"), Path.Combine(localPoolsDir, "cloudflare_anycast_edge.json"));

        var protectedManager = new WorkshopManager(
            client,
            rulesManager,
            edgeOpt,
            new StubMirageEngine(),
            new WorkshopManagerOptions
            {
                WorkshopRootDirectory = Path.Combine(_tempDir, "p_workshop"),
                WorkshopRulesDirectory = Path.Combine(_tempDir, "c_rules", "workshop"),
                ProtectedLocalPoolDirectories = [localPoolsDir]
            });

        await protectedManager.InstallAsync(new WorkshopInstallRequestDto { RuleId = "rule_civitai" });
        Assert.NotNull(edgeOpt.GetBestIp("cloudflare_anycast_edge"));
        var uProtected = await protectedManager.UninstallRuleAsync("rule_civitai");
        Assert.True(uProtected.Success);
        Assert.DoesNotContain("cloudflare_anycast_edge", uProtected.RemovedPoolKeys);
        Assert.NotNull(edgeOpt.GetBestIp("cloudflare_anycast_edge"));
    }

    private static string? FindCommunityRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "FragMirage-Community-Rules");
            if (Directory.Exists(Path.Combine(candidate, "pools")) &&
                Directory.Exists(Path.Combine(candidate, "rules")))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        return null;
    }

    private static byte[] BuildSimpleClientHello(string sniHost)
    {
        var sniBytes = Encoding.ASCII.GetBytes(sniHost);
        var sniExtLen = 2 + 1 + 2 + sniBytes.Length;
        var sniExt = new byte[4 + sniExtLen];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(0, 2), 0x0000);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(2, 2), (ushort)sniExtLen);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(4, 2), (ushort)(1 + 2 + sniBytes.Length));
        sniExt[6] = 0x00;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(sniExt.AsSpan(7, 2), (ushort)sniBytes.Length);
        sniBytes.CopyTo(sniExt.AsSpan(9));

        using var hs = new MemoryStream();
        hs.Write([0x03, 0x03]);
        hs.Write(new byte[32]);
        hs.WriteByte(0);
        hs.Write([0x00, 0x02, 0x13, 0x01]);
        hs.Write([0x01, 0x00]);
        var extLenBuf = new byte[2];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(extLenBuf, (ushort)sniExt.Length);
        hs.Write(extLenBuf);
        hs.Write(sniExt);

        var body = hs.ToArray();
        var rec = new byte[5 + 4 + body.Length];
        rec[0] = 0x16; rec[1] = 0x03; rec[2] = 0x01;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(3, 2), (ushort)(4 + body.Length));
        rec[5] = 0x01;
        rec[6] = (byte)((body.Length >> 16) & 0xFF);
        rec[7] = (byte)((body.Length >> 8) & 0xFF);
        rec[8] = (byte)(body.Length & 0xFF);
        body.CopyTo(rec.AsSpan(9));
        return rec;
    }

    private sealed class InMemoryWorkshopTransport : IWorkshopTransport
    {
        private readonly Dictionary<string, byte[]> _blobs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _fetchCounts = new(StringComparer.OrdinalIgnoreCase);

        public void SetBlob(string refSpec, string path, byte[] bytes) => _blobs[$"{refSpec}:{path}"] = bytes;
        public int GetFetchCount(string path) => _fetchCounts.GetValueOrDefault(path);

        public Task<WorkshopFetchedBlob> FetchAsync(string relativePath, string refSpec, bool noCache, CancellationToken cancellationToken)
        {
            _fetchCounts[relativePath] = _fetchCounts.GetValueOrDefault(relativePath) + 1;
            if (_blobs.TryGetValue($"{refSpec}:{relativePath}", out var bytes))
            {
                return Task.FromResult(new WorkshopFetchedBlob(bytes, "mock.mirror"));
            }

            throw new HttpRequestException($"Mock blob not found: {refSpec}:{relativePath}");
        }

        public void Dispose() { }
    }

    private sealed class StubMirageEngine : IMirageEngine
    {
        public bool IsRunning => false;
        public IPEndPoint? ListenEndPoint => null;
        public Task StartAsync(MirageStartOptions options, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task ReloadRoutesAsync(IReadOnlyList<RuleDocument> rules, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
